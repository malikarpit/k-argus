#!/usr/bin/env python3
"""Reconcile one bounded D06/M1 signed-capture bundle against its trial facts.

Bundle files: producer.ndjson (one EvidenceObject mirror per line),
receiver.log (D06_RECEIPT lines), observer.stderr, public.key (raw Ed25519
32-byte public key), trial.json (retained D05 trial receipt), and expected.json.
The expected file has schema kargus.d06.expected.v1 and contains `recipe`,
the enrolled `signer_key_id`,
`guest` (host_boot_uuid, cgroup_id, clock_tick_hz, loopback_port, marker_path,
marker_before_sha256, marker_after_sha256), plus `expected_events`: entries
with `type`, `role`, `count` and any exact payload fields to match. Roles are
`parent` and optionally `child`, witnessed by trial.json preflight/sink reads.

This is a local prototype reconciler for pre-collected fixed-trial input, not
an upload service, a runtime capture driver, or a general evidence oracle.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from functools import lru_cache

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 100_000
MAX_SANE_NS = 10_000_000_000_000_000_000
PAYLOAD_TYPE = "application/vnd.kargus.observation.v1+proto"
ROOT = Path(__file__).resolve().parents[3]
HASH_WRAPPER = ROOT / "testbed/phase2/native/d06_hash.c"
BLAKE3_ROOT = ROOT / "services/kargus-assess"
PROTO_FILES = (
    "contracts/protobuf/kargus/v1/common.proto",
    "contracts/protobuf/kargus/v1/observation.proto",
)
RECEIPT_RE = re.compile(
    r"^\[D06_RECEIPT\] event_id=([^\s]+) verified_signer_key_id=([0-9a-f]{32}) "
    r"body_blake3=([0-9a-f]{64}) frame_bytes=([0-9]+) outcome=([a-z_]+)$"
)
PAYLOAD_FIELDS = {
    "exec": "exec", "file": "file", "connect": "connect",
    "lifecycle": "lifecycle", "mmap": "mmap",
}


class D06Error(ValueError):
    """Invalid, incomplete, or inconsistent D06/M1 evidence bundle."""


def _bounded_read(path: Path) -> bytes:
    try:
        info = path.stat()
    except OSError as exc:
        raise D06Error(f"cannot stat {path.name}: {exc}") from exc
    if not path.is_file() or info.st_size > MAX_FILE_BYTES:
        raise D06Error(f"{path.name} is not a regular bounded file")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise D06Error(f"cannot read {path.name}: {exc}") from exc
    if len(data) != info.st_size or len(data) > MAX_FILE_BYTES:
        raise D06Error(f"{path.name} changed or exceeded the input bound")
    return data


def _json_file(path: Path) -> dict:
    try:
        value = json.loads(_bounded_read(path))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise D06Error(f"{path.name} is not valid JSON") from exc
    if type(value) is not dict:
        raise D06Error(f"{path.name} must contain a JSON object")
    return value


def _lines(path: Path) -> list[str]:
    try:
        raw = _bounded_read(path).decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise D06Error(f"{path.name} is not UTF-8") from exc
    lines = raw.splitlines()
    if not lines or len(lines) > MAX_RECORDS or any(not line.strip() for line in lines):
        raise D06Error(f"{path.name} has empty or out-of-bound records")
    return lines


def _b64(value: object, name: str) -> bytes:
    if type(value) is not str or not value:
        raise D06Error(f"{name} is missing")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise D06Error(f"{name} is not strict base64") from exc


def _varint(value: int) -> bytes:
    if value < 0:
        raise D06Error("negative protobuf length")
    out = bytearray()
    while value > 0x7f:
        out.append((value & 0x7f) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _field(number: int, data: bytes) -> bytes:
    return _varint((number << 3) | 2) + _varint(len(data)) + data


def encode_evidence_envelope(payload_type: str, payload: bytes,
                             key_id: str, signature: bytes) -> bytes:
    """Reproduce prost's ascending tag order for the canonical O2 envelope."""
    entry = _field(1, key_id.encode("utf-8")) + _field(2, signature)
    return (_field(1, payload_type.encode("utf-8")) + _field(2, payload) +
            _field(3, entry))


def dsse_pae(payload_type: bytes, payload: bytes) -> bytes:
    return (b"DSSEv1 " + str(len(payload_type)).encode("ascii") + b" " + payload_type +
            b" " + str(len(payload)).encode("ascii") + b" " + payload)


@lru_cache(maxsize=1)
def _blake3_library():
    compiler = shutil.which("cc") or shutil.which("clang")
    if not compiler:
        raise D06Error("a local C compiler is required for the vendored BLAKE3 wrapper")
    include = BLAKE3_ROOT / "include"
    source = BLAKE3_ROOT / "src/crypto"
    if not HASH_WRAPPER.is_file():
        raise D06Error("vendored BLAKE3 wrapper source is missing")
    temp = tempfile.TemporaryDirectory(prefix="kargus-d06-blake3-")
    suffix = ".dylib" if sys.platform == "darwin" else ".so"
    library = Path(temp.name) / ("libkargus_d06_blake3" + suffix)
    flags = ["-O2", "-fPIC", "-DBLAKE3_USE_NEON=0", "-DBLAKE3_NO_AVX512",
             "-DBLAKE3_NO_AVX2", "-DBLAKE3_NO_SSE41", "-DBLAKE3_NO_SSE2",
             "-I", str(include), "-I", str(source)]
    flags += ["-dynamiclib"] if sys.platform == "darwin" else ["-shared"]
    command = [compiler, *flags, str(HASH_WRAPPER),
               str(source / "blake3.c"), str(source / "blake3_dispatch.c"),
               str(source / "blake3_portable.c"), "-o", str(library)]
    try:
        subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=30)
        loaded = ctypes.CDLL(str(library))
    except (OSError, subprocess.SubprocessError) as exc:
        temp.cleanup()
        raise D06Error(f"cannot build/load vendored portable BLAKE3: {exc}") from exc
    loaded.kargus_d06_blake3.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    loaded.kargus_d06_blake3.restype = ctypes.c_int
    loaded._kargus_tempdir = temp
    return loaded


def blake3(data: bytes) -> bytes:
    lib = _blake3_library()
    input_buffer = ctypes.create_string_buffer(data if data else b"\0")
    output = ctypes.create_string_buffer(32)
    if lib.kargus_d06_blake3(input_buffer, len(data), output) != 0:
        raise D06Error("vendored BLAKE3 wrapper failed")
    return output.raw


@lru_cache(maxsize=1)
def _descriptor_types(root: str):
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

    repo = Path(root)
    protoc = shutil.which("protoc") or ("/opt/homebrew/bin/protoc"
                                         if Path("/opt/homebrew/bin/protoc").is_file() else None)
    if not protoc:
        raise D06Error("protoc is required to decode canonical protobuf contracts")
    with tempfile.TemporaryDirectory(prefix="kargus-d06-descriptors-") as tmp:
        descriptor_path = Path(tmp) / "contracts.pb"
        command = [protoc, "--proto_path=.", "--include_imports",
                   f"--descriptor_set_out={descriptor_path}", *PROTO_FILES]
        try:
            subprocess.run(command, cwd=repo, check=True, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=30)
            descriptor_set = descriptor_pb2.FileDescriptorSet.FromString(descriptor_path.read_bytes())
        except Exception as exc:
            raise D06Error(f"cannot generate canonical protobuf descriptors: {exc}") from exc
    pool = descriptor_pool.DescriptorPool()
    remaining = list(descriptor_set.file)
    while remaining:
        pending = []
        for file_descriptor in remaining:
            try:
                pool.AddSerializedFile(file_descriptor.SerializeToString())
            except Exception:
                pending.append(file_descriptor)
        if len(pending) == len(remaining):
            raise D06Error("protobuf descriptor dependencies could not be resolved")
        remaining = pending
    names = ("kargus.v1.ObservationEvent", "kargus.v1.ProcessAnchor")
    descriptors = {name: pool.FindMessageTypeByName(name) for name in names}
    get_message_class = getattr(message_factory, "GetMessageClass", None)
    if get_message_class is not None:
        return {name: get_message_class(descriptor)
                for name, descriptor in descriptors.items()}
    factory = message_factory.MessageFactory(pool)
    return {name: factory.GetPrototype(descriptor)
            for name, descriptor in descriptors.items()}


def load_messages(root: Path = ROOT) -> dict:
    return _descriptor_types(str(root.resolve()))


def _record_object(line: str, index: int) -> dict:
    try:
        record = json.loads(line)
    except json.JSONDecodeError as exc:
        raise D06Error(f"producer record {index} is invalid JSON") from exc
    if type(record) is not dict or set(record) != {"payloadType", "payload", "signatures"}:
        raise D06Error(f"producer record {index} has an unexpected EvidenceObject shape")
    if record["payloadType"] != PAYLOAD_TYPE:
        raise D06Error(f"producer record {index} has an unsupported payload type")
    if type(record["signatures"]) is not list or len(record["signatures"]) != 1:
        raise D06Error(f"producer record {index} must have exactly one signature")
    entry = record["signatures"][0]
    if type(entry) is not dict or set(entry) != {"keyId", "sig"}:
        raise D06Error(f"producer record {index} has malformed signature metadata")
    return record


def _decode_event(record: dict, index: int, public_key: bytes,
                  expected_key_id: str, messages: dict) -> tuple[dict, bytes]:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from google.protobuf.message import DecodeError

    payload = _b64(record["payload"], f"record {index} payload")
    signature_entry = record["signatures"][0]
    key_id = signature_entry["keyId"]
    signature = _b64(signature_entry["sig"], f"record {index} signature")
    if key_id != expected_key_id or len(signature) != 64:
        raise D06Error(f"producer record {index} signer identity/signature length mismatch")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, dsse_pae(PAYLOAD_TYPE.encode("utf-8"), payload))
    except (InvalidSignature, ValueError) as exc:
        raise D06Error(f"producer record {index} DSSE signature is invalid") from exc
    observation = messages["kargus.v1.ObservationEvent"]()
    try:
        consumed = observation.ParseFromString(payload)
    except DecodeError as exc:
        raise D06Error(f"producer record {index} payload protobuf is malformed") from exc
    if consumed != len(payload):
        raise D06Error(f"producer record {index} payload was not fully decoded")
    if not observation.event_id or not observation.kernel_sequence:
        raise D06Error(f"producer record {index} lacks event identity")
    payload_field = observation.WhichOneof("payload")
    kind = {"exec": "exec", "connect": "connect", "file": "file",
            "lifecycle": "lifecycle", "mmap": "mmap"}.get(payload_field)
    if not kind:
        raise D06Error(f"producer record {index} has no supported payload modality")
    expected_syscall = {"exec": 1, "connect": 2, "file": 3, "lifecycle": 4, "mmap": 5}[kind]
    if observation.syscall_type != expected_syscall:
        raise D06Error(f"producer record {index} payload and syscall type disagree")
    temporal = observation.temporal
    times = [temporal.event_time_ns, temporal.observe_time_ns,
             temporal.receive_time_ns, temporal.process_time_ns,
             temporal.validity_time_ns]
    if (any(value <= 0 or value >= MAX_SANE_NS for value in times) or
            not (times[0] <= times[1] <= times[2] <= times[3] < times[4]) or
            times[4] - times[2] > 10_000_000_000):
        raise D06Error(f"producer record {index} has invalid five-point temporal coordinates")
    event_data = {"event_id": observation.event_id, "sequence": observation.kernel_sequence,
                  "kind": kind, "payload_field": payload_field,
                  "times": times, "message": observation}
    body = encode_evidence_envelope(PAYLOAD_TYPE, payload, key_id, signature)
    return event_data, body


def _receiver_receipts(path: Path) -> list[dict]:
    receipts = []
    for index, line in enumerate(_lines(path), 1):
        if "[D06_RECEIPT]" not in line:
            continue
        match = RECEIPT_RE.fullmatch(line.strip())
        if not match:
            raise D06Error(f"receiver receipt line {index} is malformed")
        event_id, signer_id, digest, frame_bytes, outcome = match.groups()
        if outcome != "admitted":
            raise D06Error(f"receiver receipt {event_id} was not admitted")
        receipts.append({"event_id": event_id, "signer_id": signer_id,
                         "digest": digest, "frame_bytes": int(frame_bytes)})
    if not receipts:
        raise D06Error("receiver.log has no D06_RECEIPT records")
    return receipts


def _loss_ledger(path: Path, producer_count: int, ambient_init: object = None,
                 scenario_cgroup_id: int | None = None) -> dict:
    try:
        text = _bounded_read(path).decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise D06Error("observer.stderr is not UTF-8") from exc
    required = {
        "Total Events Processed": True,
        "Kernel Received": True, "Kernel Drops": True,
        "Broker Queue Drops": True, "Total Telemetry Loss": True,
        "Broker Validated": True, "Broker Rejected": True,
        "Dedup Duplicates": True, "Egress Sent": True,
        "Egress Drops": True, "Egress Abandoned": True,
        "Egress Rejected": True, "Egress Unknown": True,
        "Diagnostic Output Drops": True,
        "Broker Accounting Closed": False, "Local Egress Accounting Closed": False,
    }
    values = {}
    for name, boolean in required.items():
        pattern = rf"^\s*{re.escape(name)}:\s*(true|false|[0-9]+)\s*$"
        matches = re.findall(pattern, text, flags=re.MULTILINE | re.IGNORECASE)
        if len(matches) != 1:
            raise D06Error(f"observer loss ledger missing or duplicates `{name}`")
        value = matches[0]
        if boolean:
            if value.lower() == "unknown":
                raise D06Error(f"observer loss ledger `{name}` is unknown")
            try:
                values[name] = int(value)
            except ValueError as exc:
                raise D06Error(f"observer loss ledger `{name}` is not numeric") from exc
        else:
            values[name] = value.lower() == "true"
    for name in ("Kernel Drops", "Broker Queue Drops", "Total Telemetry Loss", "Dedup Duplicates",
                 "Egress Drops", "Egress Abandoned", "Egress Rejected", "Egress Unknown"):
        if values[name] != 0:
            raise D06Error(f"observer loss ledger reports {name}={values[name]}")
    # The initial kernel tasks PID 1/2 can report a boot-time birth value zero. Each remains
    # rejected by the production validator. Count it only when an independent
    # proc/cgroup witness and every raw rejection agree outside the trial scope.
    rejected = [line for line in text.splitlines() if line.startswith("[REJECT")]
    if len(rejected) != values["Broker Rejected"]:
        raise D06Error("broker rejection details do not reconcile with its counter")
    if rejected:
        bootstrap = ambient_init if type(ambient_init) is list else [ambient_init]
        if not 1 <= len(bootstrap) <= 2:
            raise D06Error("broker rejections lack fixed bootstrap witnesses")
        by_pid = {}
        for witness in bootstrap:
            if (type(witness) is not dict or
                    any(type(witness.get(k)) is not int for k in
                        ("pid", "parent_pid", "start_ticks", "clock_tick_hz", "cgroup_id",
                         "mount_namespace", "uid", "gid")) or
                    witness["pid"] not in (1, 2) or witness["pid"] in by_pid or
                    witness["parent_pid"] != 0 or witness["start_ticks"] != 0 or
                    witness["clock_tick_hz"] <= 0 or witness["cgroup_id"] <= 0 or
                    witness["mount_namespace"] <= 0 or witness["uid"] != 0 or witness["gid"] != 0 or
                    scenario_cgroup_id is None or witness["cgroup_id"] == scenario_cgroup_id):
                raise D06Error("broker rejections lack a separate independently witnessed bootstrap context")
            by_pid[witness["pid"]] = witness
        pattern = re.compile(
            r"^\[REJECT INV-E07\] Observation validation failed: "
            r"ERR_ZERO_PIDFD_BIRTH: pidfd_birth_nsec must be positive \(got 0\); "
            r"raw_event_type=([1-5]) source_pid=([12]) raw_ppid=0 raw_birth_ns=0 "
            r"cgroup_id=([0-9]+) mount_ns_id=([0-9]+) uid=0 gid=0 "
            r"event_id=(ev-[0-9]+-[12])(?: normalized_lifecycle_child_pid=[0-9]+ "
            r"normalized_lifecycle_child_birth_ns=[0-9]+)?$")
        ids = set()
        for line in rejected:
            match = pattern.fullmatch(line)
            witness = by_pid.get(int(match[2])) if match else None
            if (not match or witness is None or int(match[3]) != witness["cgroup_id"] or
                    int(match[4]) != witness["mount_namespace"] or match[5] in ids or
                    not match[5].endswith("-" + match[2])):
                raise D06Error("unattributed or workload broker rejection")
            ids.add(match[5])
    values["ambient_bootstrap_rejections"] = len(rejected)
    values["ambient_init_rejections"] = sum(" source_pid=1 " in line for line in rejected)
    if not values["Broker Accounting Closed"] or not values["Local Egress Accounting Closed"]:
        raise D06Error("observer loss accounting did not close")
    if values["Egress Sent"] != producer_count:
        raise D06Error("observer egress-sent count differs from signed producer records")
    if values["Diagnostic Output Drops"] != 0:
        raise D06Error("observer diagnostic output reports dropped records")
    if values["Total Events Processed"] != producer_count:
        raise D06Error("observer processed-event count differs from signed producer records")
    if values["Broker Validated"] + values["Broker Rejected"] != values["Kernel Received"]:
        raise D06Error("observer kernel/broker accounting does not balance")
    values["signed_producer_records"] = producer_count
    return values


def _witnesses(trial: dict, expected: dict) -> dict:
    preflight = trial.get("preflight")
    if type(preflight) is not dict or type(preflight.get("process")) is not dict:
        raise D06Error("trial receipt lacks independent gate process witness")
    witnesses = {"parent": preflight["process"]}
    sink = trial.get("sink")
    if type(sink) is not dict or type(sink.get("messages")) is not list or len(sink["messages"]) != 1:
        raise D06Error("trial receipt lacks exactly one independent sink peer")
    peer = sink["messages"][0]
    expected_recipe = expected.get("recipe")
    if type(expected_recipe) is not str or expected_recipe not in ("benign", "incident", "coverage"):
        raise D06Error("expected recipe is not a fixed D06/M1 recipe")
    if expected_recipe == "incident":
        if type(peer) is not dict or type(peer.get("process_witness")) is not dict:
            raise D06Error("incident receipt lacks pre-ACK child process witness")
        witnesses["child"] = peer["process_witness"]
        if (peer.get("pid") != witnesses["child"].get("pid") or
                peer.get("ppid") != witnesses["parent"].get("pid")):
            raise D06Error("incident sink peer PID/PPID differ from process witnesses")
    else:
        if type(peer) is not dict or type(peer.get("process_witness")) is not dict:
            raise D06Error("trial receipt lacks pre-ACK process witness")
        witnesses["parent"] = peer["process_witness"]
        identity_fields = ("pid", "parent_pid", "start_ticks", "mount_namespace",
                           "host_boot_uuid", "cgroup_id", "clock_tick_hz")
        if any(witnesses["parent"].get(name) != preflight["process"].get(name)
               for name in identity_fields):
            raise D06Error("sink peer and gate witness identify different process incarnations")
        if (peer.get("pid") != witnesses["parent"].get("pid") or
                peer.get("ppid") != witnesses["parent"].get("parent_pid")):
            raise D06Error("sink peer PID/PPID differ from gate witness")
    return witnesses


def _validate_facts(trial: dict, expected: dict, witnesses: dict) -> dict:
    if expected.get("schema") != "kargus.d06.expected.v1":
        raise D06Error("expected.json schema is unsupported")
    if trial.get("schema") != "kargus.d05.live-trial.v1" or trial.get("status") != "PASS_D05_M1_SCENARIO":
        raise D06Error("trial receipt is not a passed D05/M1 trial")
    if trial.get("recipe") != expected.get("recipe"):
        raise D06Error("trial recipe does not match expected facts")
    if trial.get("error") is not None:
        raise D06Error("D05 trial receipt contains an error")
    bystander = trial.get("bystander")
    terminal = trial.get("terminal_cgroup")
    if (type(bystander) is not dict or bystander.get("kept_live") is not True or
            type(terminal) is not dict or terminal.get("processes") or
            terminal.get("nested_cgroups") or terminal.get("cgroup_absent") is False):
        raise D06Error("D05 receipt lacks bystander-preservation or terminal-cleanup proof")
    if trial.get("sink", {}).get("errors") not in ([], None):
        raise D06Error("D05 sink reported errors")
    workload = trial.get("workload")
    if type(workload) is not dict or workload.get("recipe") != expected.get("recipe"):
        raise D06Error("D05 workload receipt does not match the selected recipe")
    if expected["recipe"] == "incident":
        if workload.get("child_exit") != 0 or type(workload.get("child_output")) is not str:
            raise D06Error("incident child did not report a successful terminal result")
        try:
            child_result = json.loads(workload["child_output"])
        except json.JSONDecodeError as exc:
            raise D06Error("incident child result is malformed") from exc
        if child_result.get("marker_bytes_read") != 1 or child_result.get("sink") != "ACKNOWLEDGED":
            raise D06Error("incident child did not prove marker read and loopback ACK")
    else:
        if workload.get("marker_bytes_read") != 1 or workload.get("sink") != "ACKNOWLEDGED":
            raise D06Error("workload did not prove marker read and loopback ACK")
    if expected["recipe"] == "coverage":
        mmap_facts = workload.get("mmap_facts")
        cases = {item.get("case"): item for item in mmap_facts if type(item) is dict} if type(mmap_facts) is list else {}
        required_cases = {"file_rx", "anon_rx", "anon_rwx", "anon_rw_filtered"}
        if set(cases) != required_cases or any(cases[name].get("mapped") is not True for name in required_cases):
            raise D06Error("coverage recipe did not complete all four bounded mmap controls")
    guest = expected.get("guest")
    if type(guest) is not dict:
        raise D06Error("expected guest metadata is missing")
    boot = guest.get("host_boot_uuid")
    cgroup_id = guest.get("cgroup_id")
    tick_hz = guest.get("clock_tick_hz")
    port = guest.get("loopback_port")
    marker = guest.get("marker_path")
    for name, value in (("host_boot_uuid", boot), ("cgroup_id", cgroup_id),
                        ("clock_tick_hz", tick_hz), ("loopback_port", port),
                        ("marker_path", marker)):
        if value in (None, "") or isinstance(value, bool):
            raise D06Error(f"expected guest metadata lacks `{name}`")
    if (type(cgroup_id) is not int or cgroup_id <= 0 or type(tick_hz) is not int or tick_hz <= 0 or
            type(port) is not int or not 1 <= port <= 65535 or type(marker) is not str or not marker.startswith("/")):
        raise D06Error("expected guest metadata contains invalid identity or endpoint values")
    if type(boot) is not str or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", boot):
        raise D06Error("expected guest boot UUID is not canonical")
    if trial.get("boot_id") != boot:
        raise D06Error("D05 receipt and expected host boot UUID differ")
    sink = trial["sink"]
    if sink.get("address") != "127.0.0.1" or sink.get("port") != port:
        raise D06Error("trial sink is not the expected loopback endpoint")
    before = guest.get("marker_before_sha256")
    after = guest.get("marker_after_sha256")
    if (type(before) is not str or type(after) is not str or
            not re.fullmatch(r"[0-9a-f]{64}", before) or before != after):
        raise D06Error("expected marker hashes are invalid or changed")
    if (trial.get("marker_before", {}).get("sha256") != before or
            trial.get("marker_after", {}).get("sha256") != after):
        raise D06Error("D05 marker receipt does not match expected unchanged marker")
    if not trial.get("run_id"):
        raise D06Error("D05 receipt lacks run identity")
    preflight = trial.get("preflight")
    release_ns = preflight.get("release_boottime_ns") if type(preflight) is dict else None
    if type(release_ns) is not int or not 0 < release_ns < MAX_SANE_NS:
        raise D06Error("D05 receipt lacks a valid gate-release boottime bound")

    for role, witness in witnesses.items():
        if type(witness) is not dict:
            raise D06Error(f"{role} witness is malformed")
        required = ("pid", "parent_pid", "start_ticks", "mount_namespace",
                    "host_boot_uuid", "cgroup_id", "clock_tick_hz")
        if any(name not in witness for name in required):
            raise D06Error(f"{role} witness lacks independent process identity fields")
        if any(type(witness[name]) is not int for name in
               ("pid", "parent_pid", "start_ticks", "mount_namespace", "cgroup_id", "clock_tick_hz")):
            raise D06Error(f"{role} witness has non-integer identity fields")
        if (witness["host_boot_uuid"] != boot or witness["cgroup_id"] != cgroup_id or
                witness["clock_tick_hz"] != tick_hz or witness["pid"] <= 0 or
                witness["start_ticks"] <= 0 or witness["mount_namespace"] <= 0):
            raise D06Error(f"{role} witness is outside the expected host/cgroup identity")
    if "child" in witnesses and witnesses["child"].get("parent_pid") != witnesses["parent"].get("pid"):
        raise D06Error("independent child PPID does not match the parent witness")
    if len({witness["pid"] for witness in witnesses.values()}) != len(witnesses):
        raise D06Error("process witness roles identify the same PID")
    return {"guest": guest, "witnesses": witnesses, "release_boottime_ns": release_ns}


def _anchor_for_event(event: dict) -> dict | None:
    message = event["message"]
    field = event["payload_field"]
    if field == "lifecycle":
        return getattr(message, field).anchor
    return getattr(message, field).anchor


def _verify_anchor(anchor, role: str, witness: dict, guest: dict) -> None:
    if not anchor.host_boot_uuid or anchor.host_boot_uuid != guest["host_boot_uuid"]:
        raise D06Error(f"{role} observation has wrong/missing host boot UUID")
    if not anchor.cgroup_uuid.isdecimal() or int(anchor.cgroup_uuid) != guest["cgroup_id"]:
        raise D06Error(f"{role} observation is outside the expected cgroup ID")
    if (anchor.host_pid != witness["pid"] or anchor.mnt_ns_id != witness["mount_namespace"] or
            anchor.pidfd_birth_nsec <= 0):
        raise D06Error(f"{role} observation has mismatched PID, mount namespace, or birth time")
    if (anchor.pidfd_birth_nsec * guest["clock_tick_hz"] // 1_000_000_000 !=
            witness["start_ticks"]):
        raise D06Error(f"{role} kernel birth time disagrees at proc clock-tick precision")


def _value_matches(message, expected: dict) -> bool:
    for name, value in expected.items():
        if name in {"type", "role", "count", "child_role", "label", "exact"}:
            continue
        if not hasattr(message, name) or getattr(message, name) != value:
            return False
    return True


def _scenario_reconcile(events: list[dict], guest: dict, witnesses: dict,
                        release_boottime_ns: int,
                        expected_events: object) -> tuple[dict, list[dict], int, int]:
    if type(expected_events) is not list or not expected_events:
        raise D06Error("expected_events must be a non-empty list of fixed scenario assertions")
    role_by_pid = {witness["pid"]: (role, witness) for role, witness in witnesses.items()}
    counts = {name: 0 for name in ("exec", "file", "connect", "lifecycle", "mmap")}
    scoped = []
    setup_excluded = 0
    scenario_eligible = 0
    for event in events:
        kind = event["kind"]
        message = event["message"]
        payload = getattr(message, event["payload_field"])
        anchor = payload.anchor
        if not anchor.cgroup_uuid.isdecimal() or int(anchor.cgroup_uuid) != guest["cgroup_id"]:
            continue
        if event["times"][0] < release_boottime_ns:
            setup_excluded += 1
            continue
        scenario_eligible += 1
        pid = anchor.host_pid
        if pid not in role_by_pid:
            raise D06Error(f"scoped event {event['event_id']} belongs to an unwitnessed process")
        role, witness = role_by_pid[pid]
        _verify_anchor(anchor, role, witness, guest)
        if kind == "exec" and payload.parent_pid != witness["parent_pid"]:
            raise D06Error(f"exec event {event['event_id']} parent PID differs from independent witness")
        if kind == "lifecycle" and payload.lifecycle_subtype == 1:
            if payload.child_anchor.host_pid not in role_by_pid:
                raise D06Error("fork event child has no independent process witness")
            child_role, child_witness = role_by_pid[payload.child_anchor.host_pid]
            _verify_anchor(payload.child_anchor, child_role, child_witness, guest)
            if payload.child_pid != child_witness["pid"]:
                raise D06Error("fork child PID disagrees with child anchor")
        counts[kind] += 1
        scoped.append({"event": event, "role": role, "payload": payload})

    assertion_results = []
    for assertion in expected_events:
        if type(assertion) is not dict:
            raise D06Error("expected event assertion is not an object")
        kind, role, count = assertion.get("type"), assertion.get("role"), assertion.get("count")
        exact = assertion.get("exact", False)
        if (type(kind) is not str or kind not in PAYLOAD_FIELDS or type(role) is not str or
                role not in witnesses or type(count) is not int or count < 0 or type(exact) is not bool):
            raise D06Error("expected event assertion has invalid modality/role/count")
        child_role = assertion.get("child_role")
        if child_role is not None and (type(child_role) is not str or child_role not in witnesses):
            raise D06Error("expected fork assertion names an unknown child role")
        candidates = [item for item in scoped if item["event"]["kind"] == kind and
                      item["role"] == role and _value_matches(item["payload"], assertion)]
        if kind == "lifecycle" and child_role:
            candidates = [item for item in candidates if
                          item["payload"].lifecycle_subtype != 1 or
                          item["payload"].child_anchor.host_pid == witnesses[child_role]["pid"]]
        if ((exact and len(candidates) != count) or
                (not exact and ((count == 0 and candidates) or (count > 0 and len(candidates) < count)))):
            raise D06Error(f"expected {count} {role}/{kind} events, found {len(candidates)}")
        assertion_results.append({"type": kind, "role": role, "expected": count,
                                  "matched": len(candidates)})
    return counts, assertion_results, setup_excluded, scenario_eligible


def reconcile_bundle(bundle: Path, root: Path = ROOT) -> dict:
    bundle = bundle.resolve()
    if not bundle.is_dir():
        raise D06Error("bundle path is not a directory")
    expected = _json_file(bundle / "expected.json")
    trial = _json_file(bundle / "trial.json")
    public_key = _bounded_read(bundle / "public.key")
    if len(public_key) != 32:
        raise D06Error("public.key must contain exactly 32 raw Ed25519 bytes")
    key_id = blake3(public_key)[:16].hex()
    if expected.get("signer_key_id") != key_id:
        raise D06Error("public.key does not match the enrolled signer key ID in expected.json")
    witnesses = _witnesses(trial, expected)
    facts = _validate_facts(trial, expected, witnesses)
    messages = load_messages(root)
    producer_lines = _lines(bundle / "producer.ndjson")
    receiver = _receiver_receipts(bundle / "receiver.log")
    if len(producer_lines) != len(receiver):
        raise D06Error("producer and receiver record counts differ")
    if len(producer_lines) > MAX_RECORDS:
        raise D06Error("producer record count exceeds bound")
    receipt_by_id = {}
    for item in receiver:
        if item["event_id"] in receipt_by_id:
            raise D06Error(f"duplicate receiver receipt for {item['event_id']}")
        receipt_by_id[item["event_id"]] = item
    events = []
    seen_ids = set()
    for index, line in enumerate(producer_lines, 1):
        record = _record_object(line, index)
        event, body = _decode_event(record, index, public_key, key_id, messages)
        if event["event_id"] in seen_ids:
            raise D06Error(f"duplicate producer event {event['event_id']}")
        seen_ids.add(event["event_id"])
        receipt = receipt_by_id.pop(event["event_id"], None)
        if receipt is None:
            raise D06Error(f"missing receiver receipt for {event['event_id']}")
        if (receipt["signer_id"] != key_id or receipt["digest"] != blake3(body).hex() or
                receipt["frame_bytes"] != len(body)):
            raise D06Error(f"receiver receipt does not bind exact signed envelope {event['event_id']}")
        events.append(event)
    if receipt_by_id:
        raise D06Error("receiver has unmatched D06 receipts")

    guest = facts["guest"]
    modality_counts, assertions, setup_excluded, eligible = _scenario_reconcile(
        events, guest, witnesses, facts["release_boottime_ns"], expected.get("expected_events"))
    loss = _loss_ledger(bundle / "observer.stderr", len(producer_lines),
                        expected.get("ambient_bootstrap", expected.get("ambient_init")), guest["cgroup_id"])
    return {
        "schema": "kargus.d06.reconciliation.v1",
        "outcome": "CAPTURE_RECONCILED",
        "recipe": expected["recipe"],
        "run_id": trial["run_id"],
        "signer_key_id": key_id,
        "producer_records": len(producer_lines),
        "receiver_receipts": len(receiver),
        "scoped_modalities": modality_counts,
        "scenario_eligible_events": eligible,
        "setup_excluded_cgroup_events": setup_excluded,
        "release_boottime_ns": facts["release_boottime_ns"],
        "expected_assertions": assertions,
        "time_coordinates_verified": len(events),
        "process_witnesses": sorted(witnesses),
        "loss_ledger": loss,
        "disclosures": [
            "exec events are bprm attempts; no independent post-exec success flag is asserted",
            "argv is unavailable in this O1 producer payload",
            "credential-transition lifecycle has no configured producer hook",
            "witnessed bootstrap PID 1/2 zero births remain unadmitted; counted rejections never satisfy workload assertions",
            "file and connect records are hook observations; workload/sink witnesses establish separate outcomes",
            "fileless bpf_d_path fallback is not inferred from a memfd or pathname alone",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="directory containing the six fixed D06/M1 inputs")
    args = parser.parse_args(argv)
    try:
        result = reconcile_bundle(args.bundle)
    except D06Error as exc:
        print(json.dumps({"outcome": "REJECTED", "reason": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
