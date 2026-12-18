"""Prepare and stage checked basis bytes without launching AUTH or sending requests."""

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import uuid

from .d08_test_d2_032_controller import NODES, auth_argv_with_live_basis
from .d17_live_approval import prepare_approval


MAX_BASIS_BYTES = 1024 * 1024
MAX_ENCODER_BYTES = 32 * 1024 * 1024
MAX_AGE_NS = 60_000_000_000
MAX_SKEW_NS = 100_000_000


@dataclass(frozen=True)
class GuestClock:
    boot_id: str
    boottime_ns: int
    unix_ns: int

    def __post_init__(self):
        if (not isinstance(self.boot_id, str) or str(uuid.UUID(self.boot_id)) != self.boot_id
                or int(uuid.UUID(self.boot_id)) == 0):
            raise ValueError("invalid canonical guest boot identity")
        if (type(self.boottime_ns) is not int or type(self.unix_ns) is not int
                or not 0 < self.boottime_ns < self.unix_ns < 2**64):
            raise ValueError("invalid guest clock sample")


@dataclass(frozen=True)
class BasisRequest:
    node_id: str
    path: Path
    auth_uid: int
    clock: GuestClock
    encoder_input: bytes = field(repr=False)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _json_object(raw):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("basis JSON has duplicate keys")
        return result

    def invalid_constant(_):
        raise ValueError("basis JSON contains a non-finite number")

    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BASIS_BYTES:
        raise ValueError("basis exceeds the bounded byte limit")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid_constant)
    if not isinstance(value, dict):
        raise ValueError("basis JSON must contain an object")
    return value


def prepare_basis(route, clock, *, node_directory, proposal_bytes, proposal_type, broker_public_key, **capture):
    """Bind an independently captured D17-style incident to the frozen D08 node route."""
    node = route["node_id"]
    path = Path(route["basis_path"])
    node_directory = Path(node_directory)
    auth_uid = route["uids"]["auth"]
    if (node not in NODES or type(auth_uid) is not int or auth_uid <= 0
            or path.name != f"d08-test-d2-032-{node}-basis.json"
            or not node_directory.is_absolute() or ".." in node_directory.parts
            or node_directory.name != node[-2:] or path.parent != node_directory / "auth"):
        raise ValueError("basis does not belong to the selected D08 node")
    argv = list(route["auth_argv"])
    if "--daemon" not in argv or auth_argv_with_live_basis(argv, path) != argv:
        raise ValueError("ordinary AUTH must already be routed to the node's basis")
    if _digest(broker_public_key) != route["observer_public_key_sha256"]:
        raise ValueError("capture signer key differs from the frozen observer pin")
    if not isinstance(proposal_bytes, bytes) or not 0 < len(proposal_bytes) <= 65536:
        raise ValueError("invalid bounded original proposal")
    proposal = proposal_type.FromString(proposal_bytes)
    if proposal.target_process.host_boot_uuid != clock.boot_id:
        raise ValueError("captured proposal is not bound to the current guest boot")
    bundle = prepare_approval(
        proposal_bytes=proposal_bytes, proposal_type=proposal_type, broker_public_key=broker_public_key,
        boottime_ns=clock.boottime_ns, unix_ns=clock.unix_ns, **capture,
    )
    raw = json.dumps(bundle, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    _json_object(raw)
    return BasisRequest(node, path, auth_uid, clock, raw)


def check_encoder_artifact(artifact, manifest_bytes, manifest_sha256):
    """Verify the actual bytes against a separately frozen build receipt and inspect the ELF header."""
    if not isinstance(manifest_bytes, bytes) or _digest(manifest_bytes) != manifest_sha256:
        raise ValueError("basis encoder manifest differs from the independent pin")
    if not isinstance(artifact, bytes) or not 64 <= len(artifact) <= MAX_ENCODER_BYTES:
        raise ValueError("basis encoder ELF is outside its byte bound")
    actual_sha = _digest(artifact)
    manifest = _json_object(manifest_bytes)
    source_sha = manifest.pop("source_archive_sha256", None)
    if (not isinstance(source_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", source_sha)
            or type(manifest.get("bytes")) is not int or manifest != {
                "schema": "kargus.d08.basis-encoder.v1", "binary": "d17_prepare_basis",
                "target": "aarch64-unknown-linux-gnu", "sha256": actual_sha, "bytes": len(artifact),
            }):
        raise ValueError("basis encoder artifact does not match the frozen manifest")
    kind, machine, version = struct.unpack_from("<HHI", artifact, 16)
    if (artifact[:7] != b"\x7fELF\x02\x01\x01" or artifact[7] not in (0, 3)
            or kind not in (2, 3) or machine != 183 or version != 1
            or struct.unpack_from("<H", artifact, 52)[0] != 64):
        raise ValueError("basis encoder is not a little-endian ARM64 ELF")
    return actual_sha


def check_encoder_output(request, encoded, *, proposal_type, clock,
                         artifact, manifest_bytes, manifest_sha256):
    """Bind checked encoder output to the exact prepared request.

    The manifest must come from an independently verified build. This checks bytes and shape,
    not execution provenance. The Linux encoder and loader validate the evidence commitment.
    """
    encoder_sha256 = check_encoder_artifact(artifact, manifest_bytes, manifest_sha256)
    original = _json_object(request.encoder_input)
    actual = _json_object(encoded)
    captured = request.clock
    boot_age = clock.boottime_ns - captured.boottime_ns
    wall_age = clock.unix_ns - captured.unix_ns
    if (clock.boot_id != captured.boot_id or not 0 <= boot_age <= MAX_AGE_NS
            or not 0 <= wall_age <= MAX_AGE_NS or abs(boot_age - wall_age) > MAX_SKEW_NS):
        raise ValueError("basis clock sample is stale, inconsistent, or from another boot")
    certificate = original["certificate"]
    if certificate["valid_until_ns"] - max(clock.unix_ns, captured.unix_ns + boot_age) <= (
        original["lease_duration_ms"] * 1_000_000
    ):
        raise ValueError("original evidence cannot cover the lease at publication")

    proposal = proposal_type.FromString(bytes.fromhex(original["approved_proposal_hex"]))
    original["approved_proposal_hex"] = proposal.SerializeToString(deterministic=True).hex()
    actual_certificate = actual.get("certificate")
    support = actual_certificate.get("supporting_evidence_digest") if isinstance(actual_certificate, dict) else None
    if not isinstance(support, str) or not re.fullmatch(r"blake3:[0-9a-f]{64}", support):
        raise ValueError("encoder output has no bounded evidence commitment")
    certificate["supporting_evidence_digest"] = support
    certificate["certificate_hash"] = proposal.consequence_certificate_hash
    # Canonical JSON comparison also rejects booleans in place of numbers.
    if json.dumps(actual, sort_keys=True) != json.dumps(original, sort_keys=True):
        raise ValueError("encoder altered the captured proposal, evidence, or policy")
    return encoder_sha256


def _check_ancestors(path, auth_uid):
    for ancestor in path.parents:
        info = ancestor.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, auth_uid)
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise PermissionError("basis path has an unprotected ancestor")


def publish_basis(request, encoded, **encoder_checks):
    """Publish once under the current, already selected AUTH UID and return a digest."""
    encoder_sha256 = check_encoder_output(request, encoded, **encoder_checks)
    path = request.path
    if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent:
        raise ValueError("basis directory must be absolute and cannot use aliases")
    if os.geteuid() != request.auth_uid:
        raise PermissionError("basis publisher must already own the AUTH UID")
    _check_ancestors(path, request.auth_uid)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temporary = f".d08-basis-{uuid.uuid4().hex}"
    try:
        info = os.fstat(directory)
        named = os.stat(path.parent, follow_symlinks=False)
        if (not os.path.samestat(info, named) or info.st_uid != request.auth_uid
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise PermissionError("basis directory is not protected by the selected AUTH UID")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
                expected = os.fstat(stream.fileno())
            os.link(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
        actual = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        if (not os.path.samestat(expected, actual) or actual.st_nlink != 1
                or stat.S_IMODE(actual.st_mode) != 0o600 or actual.st_uid != request.auth_uid
                or not os.path.samestat(info, os.stat(path.parent, follow_symlinks=False))):
            raise PermissionError("published basis identity or protections changed")
    finally:
        os.close(directory)
    return {
        "node_id": request.node_id,
        "boot_id": request.clock.boot_id,
        "auth_uid": request.auth_uid,
        "encoder_sha256": encoder_sha256,
        "encoder_input_sha256": _digest(request.encoder_input),
        "basis_sha256": _digest(encoded),
        "checked_boottime_ns": encoder_checks["clock"].boottime_ns,
    }


def prepare_assessor_controlled_route(route, *, model_path, relay_socket):
    """Build the ordinary-assessor argv wired to a pre-AUTH controlled-incident relay.

    Refuses if AUTH is already bound/running or if model/relay paths escape the node directory.
    """
    node = route.get("node_id")
    if node not in NODES:
        raise ValueError("controlled assessor route requires a valid D08 node")
    if route.get("auth_process") is not None:
        raise ValueError(f"{node} AUTH process must not start before the live basis is published")
    basis_path = Path(route["basis_path"])
    if basis_path.exists():
        raise ValueError(f"{node} basis file already exists before controlled assessor capture")
    assess_argv = list(route.get("assess_argv") or route.get("argv", {}).get("assess", ()))
    if not assess_argv or "--daemon" not in assess_argv or "--proposal-socket" not in assess_argv:
        raise ValueError(f"{node} ordinary assessor argv lacks --daemon or --proposal-socket")
    model = Path(model_path)
    relay = Path(relay_socket)
    if (not model.is_absolute() or ".." in model.parts or
            not relay.is_absolute() or ".." in relay.parts):
        raise ValueError(f"{node} controlled model and relay socket must be normalized absolute paths")
    if len(str(relay).encode("utf-8")) > 107:
        raise ValueError(f"{node} relay socket exceeds Linux AF_UNIX pathname bound")
    idx = assess_argv.index("--proposal-socket")
    if idx + 1 >= len(assess_argv):
        raise ValueError(f"{node} ordinary assessor --proposal-socket has no value")
    updated = list(assess_argv)
    updated[idx + 1] = str(relay)
    if "--controlled-live-model" in updated:
        raise ValueError(f"{node} assessor argv already carries --controlled-live-model")
    updated.extend(("--controlled-live-model", str(model)))
    return {
        "node_id": node,
        "assess_argv": updated,
        "model_path": str(model),
        "relay_socket": str(relay),
        "auth_basis_path": str(basis_path),
        "auth_must_remain_stopped": True,
    }


def extract_basis_inputs_from_assessor_capture(
    route,
    clock,
    *,
    node_directory,
    producer_records,
    receiver_receipts,
    proposal_bytes,
    proposal_type,
    model_bytes,
    parent_anchor,
    child_anchor,
    cgroup_path,
    marker_path,
    ack_port,
    witness_id,
    ack,
    broker_public_key,
    messages,
):
    """Select the exact signed O2 frames matching an assessor O4 proposal and stage BasisRequest."""
    from . import d06_reconcile

    if route.get("auth_process") is not None:
        raise ValueError("AUTH must remain stopped until basis publication completes")
    proposal = proposal_type()
    proposal.ParseFromString(proposal_bytes)
    supporting_ids = list(proposal.supporting_evidence_ids)
    if len(supporting_ids) != 2 or len(set(supporting_ids)) != 2:
        raise ValueError("ordinary assessor O4 proposal must reference exactly two unique evidence IDs")
    signer_id = d06_reconcile.blake3(broker_public_key)[:16].hex()
    selected = []
    seen_ids = set()
    for index, record in enumerate(producer_records, 1):
        canonical = d06_reconcile._record_object(json.dumps(record), index)
        event, original = d06_reconcile._decode_event(canonical, index, broker_public_key, signer_id, messages)
        event_id = event["event_id"]
        if event_id not in supporting_ids or event_id in seen_ids:
            continue
        expected_receipt = (signer_id, d06_reconcile.blake3(original).hex(), len(original), "admitted")
        if receiver_receipts.get(event_id) != expected_receipt:
            raise ValueError(f"assessor receiver custody differs from signed O2 frame {event_id}")
        seen_ids.add(event_id)
        selected.append((record, original))
    if seen_ids != set(supporting_ids):
        raise ValueError("could not join all supporting O4 evidence IDs to signed O2 custody")
    return prepare_basis(
        route,
        clock,
        node_directory=node_directory,
        proposal_bytes=proposal_bytes,
        proposal_type=proposal_type,
        broker_public_key=broker_public_key,
        evidence=tuple(selected),
        messages=messages,
        model_bytes=model_bytes,
        parent_anchor=parent_anchor,
        child_anchor=child_anchor,
        cgroup_path=cgroup_path,
        marker_path=marker_path,
        ack_port=ack_port,
        witness_id=witness_id,
        ack=ack,
    )
