#!/usr/bin/env python3
"""Qualify bounded native D07/M1 nominal accounting packets.

Consumes two retained single-attempt captures and their prepared D06 bundles.
This does not qualify saturation or infer a universal kernel submission count.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

try:
    from . import d06_reconcile
except ImportError:
    import d06_reconcile


class D07Error(ValueError):
    pass


HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
RECIPES = {"benign", "incident", "coverage"}


def _read(path: Path, limit: int = 64 * 1024 * 1024) -> bytes:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            raise D07Error(f"{path} is not a bounded regular file")
        data = path.read_bytes()
    except OSError as exc:
        raise D07Error(f"cannot read {path}: {exc}") from exc
    if len(data) != path.stat().st_size or len(data) > limit:
        raise D07Error(f"{path} changed or exceeded its bound")
    return data


def _json(path: Path) -> dict:
    try:
        value = json.loads(_read(path))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise D07Error(f"{path.name} is malformed JSON") from exc
    if type(value) is not dict:
        raise D07Error(f"{path.name} must contain an object")
    return value


def _cpus(value: object) -> set[int]:
    if type(value) is not str or not value:
        raise D07Error("kernel.possible_cpus must be a nonempty Linux CPU list")
    result: set[int] = set()
    try:
        for part in value.split(","):
            ends = part.split("-")
            if len(ends) not in (1, 2) or any(not x.isdecimal() for x in ends):
                raise ValueError
            lo, hi = int(ends[0]), int(ends[-1])
            if lo > hi or hi > 65535:
                raise ValueError
            expanded = set(range(lo, hi + 1))
            if result & expanded:
                raise ValueError
            result.update(expanded)
    except ValueError as exc:
        raise D07Error("kernel.possible_cpus is malformed") from exc
    if not result:
        raise D07Error("kernel.possible_cpus is empty")
    return result


def _u8(raw: object) -> bytes:
    if not isinstance(raw, list) or len(raw) != 16:
        raise D07Error("kargus_drops value is not the supported 16-byte counter")
    try:
        values = [int(x, 16) if isinstance(x, str) else x for x in raw]
        if any(type(x) is not int or not 0 <= x <= 255 for x in values):
            raise ValueError
        return bytes(values)
    except (TypeError, ValueError) as exc:
        raise D07Error("kargus_drops raw value has invalid bytes") from exc


def _counter(value: object) -> int:
    if type(value) is dict:
        if not {"total_drops", "last_drop_ns"} <= set(value):
            raise D07Error("kargus_drops BTF value lacks known fields")
        total, stamp = value.get("total_drops"), value.get("last_drop_ns")
        if type(total) is not int or total < 0 or type(stamp) is not int or stamp < 0:
            raise D07Error("kargus_drops BTF fields are invalid")
        return total
    raw = _u8(value)
    total, _last_drop_ns = int.from_bytes(raw[:8], "little"), int.from_bytes(raw[8:], "little")
    return total


def _map_snapshot(snapshot: object, expected_cpus: set[int]) -> tuple[dict, dict[int, int]]:
    if not isinstance(snapshot, list) or len(snapshot) != 1 or type(snapshot[0]) is not dict:
        raise D07Error("expected exactly one kargus_drops map snapshot")
    item = snapshot[0]
    info, dump = item.get("map"), item.get("dump")
    if type(info) is not dict or info.get("name") != "kargus_drops":
        raise D07Error("drop map identity is missing or unexpected")
    if str(info.get("type", "")).lower() not in {"percpu_array", "per_cpu_array"}:
        raise D07Error("kargus_drops is not a per-CPU array")
    if type(info.get("id")) is not int or info["id"] <= 0:
        raise D07Error("kargus_drops map ID is invalid")
    # bpftool emits bytes_key/bytes_value on the qualified guest; retained
    # older snapshots use key_size/value_size. Refuse disagreeing aliases.
    def size(short, actual):
        values = [info[k] for k in (short, actual) if k in info]
        if not values or any(type(v) is not int for v in values) or len(set(values)) != 1:
            raise D07Error("kargus_drops map size fields are missing or contradictory")
        return values[0]
    key_size, value_size = size("key_size", "bytes_key"), size("value_size", "bytes_value")
    if key_size != 4 or value_size != 16 or info.get("max_entries") != 1:
        raise D07Error("kargus_drops map value or array bounds are unsupported")
    if type(dump) is not dict or dump.get("exit_code") != 0:
        raise D07Error("kargus_drops map dump failed")
    try:
        rows = json.loads(dump["stdout"])
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise D07Error("kargus_drops map dump is malformed") from exc
    if not isinstance(rows, list) or len(rows) != 1 or type(rows[0]) is not dict:
        raise D07Error("kargus_drops must have exactly one array entry")
    key = rows[0].get("key")
    if not isinstance(key, list) or not key:
        raise D07Error("kargus_drops array key is malformed")
    try:
        key_bytes = [int(x, 16) if isinstance(x, str) else x for x in key]
    except (TypeError, ValueError):
        raise D07Error("kargus_drops array key is malformed")
    if len(key_bytes) != key_size or any(type(x) is not int or x != 0 for x in key_bytes):
        raise D07Error("kargus_drops array entry is not key zero")
    values = rows[0].get("values", rows[0].get("value"))
    if not isinstance(values, list):
        raise D07Error("kargus_drops per-CPU values are missing")
    counters: dict[int, int] = {}
    for row in values:
        if type(row) is not dict or type(row.get("cpu")) is not int or row["cpu"] in counters:
            raise D07Error("kargus_drops has malformed or duplicate CPU rows")
        counters[row["cpu"]] = _counter(row.get("value"))
    if set(counters) != expected_cpus:
        raise D07Error("kargus_drops CPU rows do not match kernel.possible_cpus")
    identity = {k: info.get(k) for k in ("id", "name", "type", "max_entries")}
    identity.update(key_size=key_size, value_size=value_size)
    return identity, counters


def _packet_files(root: Path, manifest: dict) -> set[str]:
    if type(manifest.get("files")) is not list or not manifest["files"]:
        raise D07Error("packet manifest lacks file hashes")
    seen: set[str] = set()
    for item in manifest["files"]:
        if type(item) is not dict or type(item.get("path")) is not str or not HEX64.fullmatch(str(item.get("sha256", ""))):
            raise D07Error("packet manifest entry is malformed")
        rel = Path(item["path"])
        if rel.is_absolute() or ".." in rel.parts or item["path"] in seen:
            raise D07Error("packet manifest path is unsafe or duplicated")
        path = root / rel
        if hashlib.sha256(_read(path)).hexdigest() != item["sha256"]:
            raise D07Error(f"packet file hash mismatch: {item['path']}")
        seen.add(item["path"])
    if "metadata.json" not in seen:
        raise D07Error("packet manifest does not bind metadata.json")
    actual = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise D07Error("packet contains a symlink")
        if path.is_file() and path.name != "packet-manifest.json":
            actual.add(path.relative_to(root).as_posix())
    if actual != seen:
        raise D07Error("packet manifest does not cover exactly the retained files")
    return seen


def _capture(root: Path) -> dict:
    root = root.resolve()
    metadata = _json(root / "metadata.json")
    manifest = _json(root / "packet-manifest.json")
    run_id, attempt_id = metadata.get("run_id"), metadata.get("attempt_id")
    if not isinstance(run_id, str) or not HEX32.fullmatch(run_id) or not isinstance(attempt_id, str) or not HEX32.fullmatch(attempt_id):
        raise D07Error("capture run_id or attempt_id is invalid")
    if manifest.get("run_id") != run_id or manifest.get("attempt_id") != attempt_id:
        raise D07Error("packet manifest identifies a different run or attempt")
    files = _packet_files(root, manifest)
    if metadata.get("outcome") != "CAPTURE_RETAINED_PENDING_HOST_RECONCILIATION":
        raise D07Error("capture is not a retained pending-reconciliation run")
    boot = metadata.get("boot_id")
    if type(boot) is not str or not boot:
        raise D07Error("capture boot_id is missing")
    for field in ("installed_sources", "installed_artifacts"):
        hashes = metadata.get(field)
        if type(hashes) is not dict or not hashes or any(
                type(value) is not str or not HEX64.fullmatch(value) for value in hashes.values()):
            raise D07Error(f"capture {field} lacks source-bound SHA256 values")
    kernel = metadata.get("kernel")
    cpus = _cpus(kernel.get("possible_cpus") if type(kernel) is dict else None)
    before_id, before = _map_snapshot(metadata.get("drop_maps_before"), cpus)
    after_id, after = _map_snapshot(metadata.get("drop_maps_after"), cpus)
    if before_id != after_id:
        raise D07Error("kargus_drops map identity changed during capture")
    delta = {cpu: after[cpu] - before[cpu] for cpu in cpus}
    if any(value < 0 for value in delta.values()):
        raise D07Error("kargus_drops counter reset during capture")
    if metadata.get("trials") is None or type(metadata["trials"]) is not list:
        raise D07Error("capture has no trial receipts")
    recipes: dict[str, dict] = {}
    trial_run_ids: set[str] = set()
    for item in metadata["trials"]:
        if type(item) is not dict or item.get("recipe") not in RECIPES or item["recipe"] in recipes:
            raise D07Error("capture has unknown or duplicate trial recipe")
        receipt = item.get("receipt")
        if type(receipt) is not dict or item.get("attempt_id") != attempt_id:
            raise D07Error("trial receipt is missing or belongs to another attempt")
        raw_hash = item.get("receipt_sha256")
        bundle = root / item["recipe"]
        raw_trial = _read(bundle / "trial.json")
        if not isinstance(raw_hash, str) or not HEX64.fullmatch(raw_hash) or hashlib.sha256(raw_trial).hexdigest() != raw_hash:
            raise D07Error("prepared trial.json does not match its captured file hash")
        try:
            retained_receipt = json.loads(raw_trial)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise D07Error("prepared trial receipt is malformed JSON") from exc
        if retained_receipt != receipt:
            raise D07Error("prepared trial receipt differs from the captured attempt")
        if (receipt.get("schema") != "kargus.d05.live-trial.v1" or
                receipt.get("status") != "PASS_D05_M1_SCENARIO" or
                type(receipt.get("run_id")) is not str or not HEX32.fullmatch(receipt["run_id"]) or
                receipt["run_id"] in trial_run_ids):
            raise D07Error("trial receipt run_id is invalid")
        trial_run_ids.add(receipt["run_id"])
        if receipt.get("boot_id") != boot or receipt.get("recipe") != item["recipe"]:
            raise D07Error("trial boot or recipe differs from capture metadata")
        preflight = receipt.get("preflight")
        cgroup = preflight.get("cgroup") if type(preflight) is dict else None
        trial_cgroup = cgroup.get("inode") if type(cgroup) is dict else None
        if type(trial_cgroup) is not int or trial_cgroup <= 0:
            raise D07Error("trial receipt lacks a valid cgroup inode")
        expected = _json(bundle / "expected.json")
        guest = expected.get("guest")
        if type(guest) is not dict or guest.get("host_boot_uuid") != boot or guest.get("cgroup_id") != trial_cgroup:
            raise D07Error("expected facts do not bind the retained trial boot/cgroup")
        required = {f"{item['recipe']}/{name}" for name in
                    ("trial.json", "expected.json", "producer.ndjson", "receiver.log", "observer.stderr", "public.key")}
        if not required <= files:
            raise D07Error(f"packet manifest omits files for {item['recipe']} bundle")
        recipes[item["recipe"]] = {"bundle": bundle, "receipt": receipt, "trial_sha256": raw_hash,
                                   "cgroup_id": trial_cgroup}
    if "incident" not in recipes:
        raise D07Error("capture lacks the required incident attempt")
    return {"root": root, "metadata": metadata, "run_id": run_id, "attempt_id": attempt_id,
            "boot_id": boot, "map_identity": before_id, "drop_delta_by_cpu": delta,
            "packet_manifest_sha256": hashlib.sha256(_read(root / "packet-manifest.json")).hexdigest(),
            "recipes": recipes}


def _closed_ring(metadata: dict, received: int) -> dict:
    state = metadata.get("ring_quiescence")
    if (type(state) is not dict or state.get("status") != "DRAINED" or
            state.get("quiesce_acknowledged") is not True or state.get("remaining_owned_links") != []):
        raise D07Error("native capture lacks acknowledged source quiescence and ring drain")
    info, final = state.get("map"), state.get("final_positions")
    if (type(info) is not dict or info.get("type") != "ringbuf" or info.get("name") != "kargus_events" or
            type(info.get("id")) is not int or info["id"] <= 0 or type(final) is not dict):
        raise D07Error("closed ring identity is malformed")
    pre = metadata.get("pre_maps")
    if type(pre) is not list or any(type(m) is not dict for m in pre) or any(m.get("id") == info["id"] for m in pre):
        raise D07Error("capture ring is not a fresh map absent from pre-state")
    expected_names = {"kargus_bprm_check_security", "kargus_socket_connect", "kargus_file_open",
                      "kargus_mmap_file", "kargus_sched_process_fork", "kargus_sched_process_exit"}
    programs, links = state.get("programs"), state.get("links")
    if (type(programs) is not list or len(programs) != 6 or
            any(type(p) is not dict or type(p.get("name")) is not str for p in programs) or
            {p.get("name") for p in programs} != expected_names or
            type(links) is not list or len(links) != 6 or any(type(l) is not dict for l in links)):
        raise D07Error("quiescence does not bind all six configured producers")
    if (any(type(p.get("id")) is not int or p["id"] <= 0 for p in programs) or
            any(type(l.get("id")) is not int or l["id"] <= 0 or type(l.get("prog_id")) is not int for l in links)):
        raise D07Error("quiescence identities are malformed")
    ids = {p["id"] for p in programs}
    if (len(ids) != 6 or {l["prog_id"] for l in links} != ids or len({l["id"] for l in links}) != 6):
        raise D07Error("quiescence links do not bind the producer identities")
    types = {p["id"]: ("raw_tracepoint" if p["name"].startswith("kargus_sched_") else "lsm") for p in programs}
    if (any(p.get("type") != types[p["id"]] for p in programs) or
            any(l.get("type") != ("tracing" if types[l["prog_id"]] == "lsm" else "raw_tracepoint") for l in links)):
        raise D07Error("quiesced program/link types disagree with configured modalities")
    consumer, producer = final.get("consumer_pos"), final.get("producer_pos")
    if (type(consumer) is not int or type(producer) is not int or producer <= 0 or
            consumer != producer or producer % 648 or
            type(state.get("sample_bytes_including_ring_header")) is not int or
            state["sample_bytes_including_ring_header"] != 648 or
            type(state.get("ring_samples_observed")) is not int or
            state.get("ring_samples_observed") != producer // 648 or
            type(received) is not int or received != producer // 648):
        raise D07Error("closed ring record count differs from broker kernel-received count")
    samples = state.get("samples")
    if (type(samples) is not list or not samples or len(samples) > 500 or
            type(samples[-1]) is not dict or
            any(type(samples[-1].get(k)) is not int for k in ("consumer_pos", "producer_pos")) or
            samples[-1].get("consumer_pos") != consumer or samples[-1].get("producer_pos") != producer):
        raise D07Error("closed ring lacks its final sampled positions")
    return {"map_id": info["id"], "record_bytes": 640, "ring_header_bytes": 8,
            "producer_pos": producer, "consumer_pos": consumer, "records": received,
            "scope": "fresh owned map, six quiesced producers, no unconsumed finite-window records"}


def qualify(first: Path, retry: Path) -> dict:
    a, b = _capture(first), _capture(retry)
    if a["run_id"] == b["run_id"] or a["attempt_id"] == b["attempt_id"]:
        raise D07Error("fresh retry must have distinct capture run and attempt IDs")
    if a["recipes"]["incident"]["cgroup_id"] == b["recipes"]["incident"]["cgroup_id"]:
        raise D07Error("fresh retry must use a distinct incident trial cgroup")
    if (a["recipes"]["incident"]["trial_sha256"] == b["recipes"]["incident"]["trial_sha256"] or
            a["recipes"]["incident"]["receipt"].get("run_id") == b["recipes"]["incident"]["receipt"].get("run_id")):
        raise D07Error("fresh retry reuses the prior attempt receipt bytes")
    if a["metadata"]["installed_artifacts"] != b["metadata"]["installed_artifacts"]:
        raise D07Error("fresh repeat uses different installed artifact bytes")
    results = []
    for capture in (a, b):
        if any(capture["drop_delta_by_cpu"].values()):
            raise D07Error("native kargus_drops delta is nonzero; nominal qualifier refuses")
        for recipe, entry in capture["recipes"].items():
            result = d06_reconcile.reconcile_bundle(entry["bundle"])
            if result.get("outcome") != "CAPTURE_RECONCILED" or result.get("loss_ledger", {}).get("signed_producer_records") <= 0:
                raise D07Error(f"D06 exact envelope/loss reconciliation failed for {recipe}")
            if not result.get("expected_assertions") or any(
                    item.get("matched") != item.get("expected") for item in result["expected_assertions"]):
                raise D07Error(f"D06 expected event obligations were not all matched for {recipe}")
            capture["closed_ring"] = _closed_ring(capture["metadata"], result["loss_ledger"]["Kernel Received"])
            results.append({"run_id": capture["run_id"], "attempt_id": capture["attempt_id"],
                            "recipe": recipe, "cgroup_id": entry["cgroup_id"],
                            "trial_sha256": entry["trial_sha256"], "d06": result})
    return {"schema": "kargus.d07.native-accounting.v1", "outcome": "SCOPED_NOMINAL_ACCOUNTING",
            "captures": [{"run_id": x["run_id"], "attempt_id": x["attempt_id"],
                          "boot_id": x["boot_id"], "drop_map_identity": x["map_identity"],
                          "packet_manifest_sha256": x["packet_manifest_sha256"],
                          "drop_delta_by_cpu": x["drop_delta_by_cpu"], "closed_ring": x["closed_ring"]} for x in (a, b)],
            "trials": results,
            "disclosures": ["qualifies only these retained nominal attempts and exact D06 bundles",
                            "does not establish a universal kernel submission denominator",
                            "does not qualify saturation, sub-5ms timing, or memfd/fileless capture"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first_capture", type=Path)
    parser.add_argument("fresh_retry_capture", type=Path)
    args = parser.parse_args(argv)
    try:
        result = qualify(args.first_capture, args.fresh_retry_capture)
    except (D07Error, d06_reconcile.D06Error, OSError) as exc:
        print(json.dumps({"outcome": "REJECTED", "reason": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
