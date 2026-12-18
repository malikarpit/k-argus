import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from testbed.phase2.guest.d07_native_accounting import D07Error, _counter, _map_snapshot, _cpus, _capture, qualify, _closed_ring


def drop_snapshot(cpus=(0, 1), counters=None, map_id=17):
    counters = counters or {cpu: 0 for cpu in cpus}
    return [{"map": {"id": map_id, "name": "kargus_drops", "type": "percpu_array",
                     "key_size": 4, "value_size": 16, "max_entries": 1},
             "dump": {"exit_code": 0, "stdout": json.dumps([{"key": ["0x00"] * 4, "values": [
                 {"cpu": cpu, "value": list((counters[cpu]).to_bytes(8, "little") + bytes(8))}
                 for cpu in cpus]}])}}]


def make_capture(root, suffix, recipe="incident", cgroup=200, receipt_hash_salt=""):
    root.mkdir()
    run_id = f"{int(suffix, 16):032x}"
    attempt_id = run_id
    trial = {"schema": "kargus.d05.live-trial.v1", "status": "PASS_D05_M1_SCENARIO",
             "run_id": f"{int(suffix, 16) + 100:032x}",
             "attempt_id": attempt_id, "recipe": recipe,
             "boot_id": "boot-demo", "preflight": {"cgroup": {"inode": cgroup}}}
    directory = root / recipe
    directory.mkdir()
    raw = json.dumps(trial, sort_keys=True).encode() + b"\n"
    (directory / "trial.json").write_bytes(raw)
    (directory / "expected.json").write_text(json.dumps({"guest": {
        "host_boot_uuid": "boot-demo", "cgroup_id": cgroup}}))
    for name, data in (("producer.ndjson", b"signed\n"), ("receiver.log", b"receipt\n"),
                       ("observer.stderr", b"ledger\n"), ("public.key", b"x" * 32)):
        (directory / name).write_bytes(data)
    metadata = {"run_id": run_id, "attempt_id": attempt_id, "boot_id": "boot-demo",
                "outcome": "CAPTURE_RETAINED_PENDING_HOST_RECONCILIATION",
                "installed_sources": {"d05_live_trial.py": "a" * 64},
                "installed_artifacts": {"kargus-obs": "b" * 64},
                "kernel": {"possible_cpus": "0-1"}, "drop_maps_before": drop_snapshot(),
                "drop_maps_after": drop_snapshot(),
                "trials": [{"recipe": recipe, "attempt_id": attempt_id, "receipt": trial,
                            "receipt_sha256": hashlib.sha256(raw).hexdigest()}]}
    (root / "metadata.json").write_text(json.dumps(metadata))
    files = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            files.append({"path": path.relative_to(root).as_posix(),
                          "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    (root / "packet-manifest.json").write_text(json.dumps({"run_id": run_id,
        "attempt_id": attempt_id, "files": files}))
    return metadata


def refresh_manifest(root, metadata):
    (root / "metadata.json").write_text(json.dumps(metadata))
    files = [{"path": p.relative_to(root).as_posix(), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
             for p in sorted(root.rglob("*")) if p.is_file() and p.name != "packet-manifest.json"]
    (root / "packet-manifest.json").write_text(json.dumps({"run_id": metadata["run_id"],
        "attempt_id": metadata["attempt_id"], "files": files}))


class D07NativeAccountingTests(unittest.TestCase):
    def test_bpftool_byte_size_names_and_exact_key_width(self):
        snapshot = drop_snapshot()
        info = snapshot[0]["map"]
        info["bytes_key"] = 4
        info["bytes_value"] = info.pop("value_size")
        dump = json.loads(snapshot[0]["dump"]["stdout"])
        dump[0]["key"] = ["0x00"] * 4
        snapshot[0]["dump"]["stdout"] = json.dumps(dump)
        identity, counters = _map_snapshot(snapshot, {0, 1})
        self.assertEqual(counters, {0: 0, 1: 0})
        self.assertEqual(identity["value_size"], 16)
        info["value_size"] = 8
        with self.assertRaises(D07Error): _map_snapshot(snapshot, {0, 1})
        del info["value_size"]
        dump[0]["key"] = ["0x00"]
        snapshot[0]["dump"]["stdout"] = json.dumps(dump)
        with self.assertRaises(D07Error): _map_snapshot(snapshot, {0, 1})

    def test_closed_finite_ring_count_and_truncation_refusals(self):
        names = ["kargus_bprm_check_security", "kargus_socket_connect", "kargus_file_open",
                 "kargus_mmap_file", "kargus_sched_process_fork", "kargus_sched_process_exit"]
        state = {"status": "DRAINED", "quiesce_acknowledged": True, "remaining_owned_links": [],
                 "map": {"id": 9, "name": "kargus_events", "type": "ringbuf"},
                 "programs": [{"id": i+1, "name": n, "type": "lsm" if i < 4 else "raw_tracepoint"} for i,n in enumerate(names)],
                 "links": [{"id": i+1, "prog_id": i+1, "type": "tracing" if i < 4 else "raw_tracepoint"} for i in range(6)],
                 "final_positions": {"consumer_pos": 1296, "producer_pos": 1296},
                 "ring_samples_observed": 2, "sample_bytes_including_ring_header": 648,
                 "samples": [{"consumer_pos": 1296, "producer_pos": 1296}]}
        meta = {"pre_maps": [], "ring_quiescence": state}
        self.assertEqual(_closed_ring(meta, 2)["records"], 2)
        for key, value in [("status", "DRAINING"), ("quiesce_acknowledged", False),
                           ("remaining_owned_links", [{"id": 1}]),
                           ("final_positions", {"consumer_pos": 648, "producer_pos": 1296}),
                           ("sample_bytes_including_ring_header", 640), ("samples", [])]:
            bad = copy.deepcopy(meta); bad["ring_quiescence"][key] = value
            with self.assertRaises(D07Error): _closed_ring(bad, 2)
        with self.assertRaises(D07Error): _closed_ring(meta, 1)
        meta["pre_maps"] = [{"id": 9}]
        with self.assertRaises(D07Error): _closed_ring(meta, 2)

    def test_cpu_list_expands_exactly(self):
        self.assertEqual(_cpus("0-2,5"), {0, 1, 2, 5})

    def test_raw_counter_reads_total_from_first_u64(self):
        raw = (19).to_bytes(8, "little") + (42).to_bytes(8, "little")
        self.assertEqual(_counter(list(raw)), 19)

    def test_btf_counter_known_fields(self):
        self.assertEqual(_counter({"total_drops": 3, "last_drop_ns": 9}), 3)

    def test_malformed_percpu_counter_refused(self):
        with self.assertRaises(D07Error):
            _counter([0] * 15)

    def test_missing_possible_cpu_refused(self):
        with self.assertRaises(D07Error):
            _map_snapshot(drop_snapshot(cpus=(0,))[0:1], {0, 1})

    def test_capture_counter_reset_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "capture"
            metadata = make_capture(root, "1")
            metadata["drop_maps_before"] = drop_snapshot(counters={0: 1, 1: 0})
            metadata["drop_maps_after"] = drop_snapshot(counters={0: 0, 1: 0})
            refresh_manifest(root, metadata)
            with self.assertRaises(D07Error):
                _capture(root)

    def test_packet_file_hash_mutation_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "capture"
            make_capture(root, "1")
            with (root / "incident" / "trial.json").open("ab") as f:
                f.write(b"tamper")
            with self.assertRaises(D07Error):
                _capture(root)

    def test_duplicate_attempt_refused_before_reconciliation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            one, two = root / "one", root / "two"
            meta = make_capture(one, "1", cgroup=200)
            make_capture(two, "2", cgroup=201)
            second = json.loads((two / "metadata.json").read_text())
            second["attempt_id"] = meta["attempt_id"]
            second["trials"][0]["attempt_id"] = meta["attempt_id"]
            (two / "metadata.json").write_text(json.dumps(second))
            manifest = json.loads((two / "packet-manifest.json").read_text())
            manifest["attempt_id"] = meta["attempt_id"]
            manifest["files"] = [{"path": p.relative_to(two).as_posix(),
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                for p in sorted(two.rglob("*")) if p.is_file() and p.name != "packet-manifest.json"]
            (two / "packet-manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(D07Error):
                qualify(one, two)

    def test_fresh_attempt_reusing_receipt_hash_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            one, two = root / "one", root / "two"
            make_capture(one, "1", cgroup=200)
            make_capture(two, "2", cgroup=201, receipt_hash_salt="e")
            # Force the retry's prepared receipt and metadata hash to the first attempt bytes.
            first_raw = (one / "incident" / "trial.json").read_bytes()
            (two / "incident" / "trial.json").write_bytes(first_raw)
            m2 = json.loads((two / "metadata.json").read_text())
            m1 = json.loads((one / "metadata.json").read_text())
            m2["trials"][0]["receipt"] = m1["trials"][0]["receipt"]
            m2["trials"][0]["receipt_sha256"] = hashlib.sha256(first_raw).hexdigest()
            (two / "metadata.json").write_text(json.dumps(m2))
            files = [{"path": p.relative_to(two).as_posix(), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                     for p in sorted(two.rglob("*")) if p.is_file() and p.name != "packet-manifest.json"]
            (two / "packet-manifest.json").write_text(json.dumps({"run_id": m2["run_id"],
                "attempt_id": m2["attempt_id"], "files": files}))
            with self.assertRaises(D07Error):
                qualify(one, two)


if __name__ == "__main__":
    unittest.main()
