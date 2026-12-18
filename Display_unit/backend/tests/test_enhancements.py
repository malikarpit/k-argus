"""Tests for Display_unit backend enhancements and demo/ decoupling."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

BACKEND = Path(__file__).resolve().parents[1]
ROOT = BACKEND.parents[1]
sys.path.insert(0, str(BACKEND))

from controller import (
    ALLOWLISTED_COMMANDS,
    CHALLENGE_ORDER,
    Controller,
    PILLARS,
    challenge_command,
)
from records import fingerprint

spec = importlib.util.spec_from_file_location("guest_enhancements", BACKEND / "guest/guest.py")
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


class DecouplingTests(unittest.TestCase):
    def test_backend_has_zero_demo_or_lab_imports(self):
        for py_file in BACKEND.glob("*.py"):
            text = py_file.read_text()
            self.assertNotIn("demo/demo.py", text)
            self.assertNotIn("lab/lab.py", text)
            self.assertNotIn("suite_app", text)
            self.assertNotIn("suite_controller", text)
            self.assertNotIn("suite_records", text)
            self.assertNotIn("suite_vm", text)

    def test_capabilities_json_points_to_display_unit_native(self):
        caps = json.loads((BACKEND / "capabilities.json").read_text())["capabilities"]
        sources = [s for c in caps for s in c["source"]]
        self.assertIn("Display_unit/backend/native/explain.cpp", sources)
        self.assertFalse(any(s.startswith("demo/") for s in sources))


class LiveProbesTests(unittest.TestCase):
    def test_live_probes_reads_heartbeat_cgroup_and_api(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            state = base / "state"
            (state / "workload").mkdir(parents=True)
            (state / "workload/heartbeat").write_text("42\n")
            group = base / "group"
            group.mkdir()
            (group / "cgroup.events").write_text("populated 1\nfrozen 1\n")
            proc = SimpleNamespace(returncode=0, stdout=b"200 0.004500", stderr=b"")
            with (
                patch.object(guest, "STATE", state),
                patch.object(guest, "GROUP", group),
                patch.object(guest.subprocess, "run", return_value=proc) as mock_run,
            ):
                probes = guest.live_probes()
            self.assertEqual(probes, {
                "worker_heartbeat": 42,
                "cgroup_frozen": True,
                "api_bystander_ok": True,
                "api_status_code": 200,
                "api_latency_ms": 4.5,
            })
            cmd = mock_run.call_args.args[0]
            self.assertIn("kargus-demo", cmd)
            self.assertIn("http://10.77.0.2:8080/", cmd)
            self.assertIn("0.5", cmd)

    def test_live_probes_handles_timeout_and_missing_files_without_inventing(self):
        with tempfile.TemporaryDirectory() as d:
            missing = Path(d) / "missing"
            with (
                patch.object(guest, "STATE", missing),
                patch.object(guest, "GROUP", missing),
                patch.object(guest.subprocess, "run", side_effect=subprocess.TimeoutExpired("curl", 1.0)),
            ):
                probes = guest.live_probes()
            self.assertEqual(probes, {
                "worker_heartbeat": None,
                "cgroup_frozen": None,
                "api_bystander_ok": False,
                "api_status_code": None,
                "api_latency_ms": None,
            })

    def test_live_probes_handles_missing_ip_binary_as_none(self):
        with tempfile.TemporaryDirectory() as d:
            missing = Path(d) / "missing"
            with (
                patch.object(guest, "STATE", missing),
                patch.object(guest, "GROUP", missing),
                patch.object(guest.subprocess, "run", side_effect=FileNotFoundError("ip")),
            ):
                probes = guest.live_probes()
            self.assertEqual(probes["api_bystander_ok"], None)
            self.assertIsNone(probes["worker_heartbeat"])
            self.assertIsNone(probes["cgroup_frozen"])


class PillarsAndChallengesTests(unittest.TestCase):
    def test_pillars_cover_all_15_challenges_uniquely(self):
        self.assertEqual([p["id"] for p in PILLARS], ["provenance", "mesh", "assessment", "enforcement"])
        grouped = [cid for p in PILLARS for cid in p["challenges"]]
        self.assertEqual(len(grouped), 15)
        self.assertEqual(set(grouped), set(CHALLENGE_ORDER))
        for p in PILLARS:
            self.assertTrue(p["attack"])
            self.assertTrue(p["invariant"])
        with tempfile.TemporaryDirectory() as d:
            c = Controller(ROOT, state=Path(d), vm=object())
            snap = c.snapshot()
            self.assertEqual(len(snap["challenges"]), 15)
            self.assertEqual(snap["pillars"], PILLARS)

    def test_inline_challenge_commands(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d)
            for cid in CHALLENGE_ORDER:
                argv = challenge_command(cid, state)
                self.assertTrue(argv)
            with self.assertRaises(ValueError):
                challenge_command("nonexistent", state)

    def test_challenge_pillar_runs_sequentially_and_reports_outcome(self):
        ran = []

        def fake_run(argv, **kwargs):
            ran.append(argv)
            return SimpleNamespace(returncode=0, stdout=b"test result: ok. 1 passed; 0 failed\n", stderr=b"")

        with tempfile.TemporaryDirectory() as d:
            c = Controller(ROOT, state=Path(d), vm=object())
            with patch("controller.subprocess.run", side_effect=fake_run):
                job = c.submit("challenge_pillar", {"pillar": "provenance"}, "pillar-run-12345")
                deadline = time.monotonic() + 3
                while c.active and time.monotonic() < deadline:
                    time.sleep(0.01)
            self.assertEqual(c.jobs[job["id"]]["status"], "PASSED")
            self.assertEqual(len(ran), 2)
            self.assertIn("test_dsse_custody", ran[0])
            self.assertIn("test_adversarial_evidence", ran[1])


class StructuredObservationsAndLifecycleTests(unittest.TestCase):
    def test_structured_observations_parses_modalities_and_verified_ingest_without_inventing(self):
        with tempfile.TemporaryDirectory() as d:
            c = Controller(ROOT, state=Path(d), vm=object())
            rid = c.store.create("incident")
            data = {
                "readiness": {"signed_ingress": True},
                "processes": [],
                "observations": [
                    {
                        "event_id": "ev2-exec-1",
                        "kernel_sequence": 11,
                        "payload": {
                            "Exec": {
                                "anchor": {"host_pid": 101, "mnt_ns_id": 4026531840, "cgroup_uuid": "999"},
                                "parent_pid": 100,
                                "binary_path": "/bin/sh",
                            }
                        },
                    },
                    {
                        "event_id": "ev2-conn-2",
                        "kernel_sequence": 12,
                        "payload": {
                            "Connect": {
                                "anchor": {"host_pid": 101, "mnt_ns_id": 4026531840, "cgroup_uuid": "999"},
                                "remote_ip": "10.77.0.2",
                                "remote_port": 8082,
                                "unix_path": "",
                            }
                        },
                    },
                    {
                        "event_id": "ev2-file-3",
                        "kernel_sequence": 13,
                        "payload": {
                            "File": {
                                "anchor": {"host_pid": 102, "mnt_ns_id": 4026531840, "cgroup_uuid": "888"},
                                "file_path": "/etc/shadow",
                            }
                        },
                    },
                ],
                "logs": {
                    "assess": (
                        "[VERIFIED_INGEST] Accepted DSSE-authenticated, fresh process event for PID 101 (sh) as unassessed state (node=n1)\n"
                        "[VERIFIED_INGEST] Accepted DSSE-authenticated socket connect event for PID 101 (10.77.0.2:8082)\n"
                    )
                },
            }
            c._ingest(rid, data)
            snap = c.store.snapshot(rid)
            obs = snap["structured_observations"]
            self.assertEqual(len(obs), 3)
            self.assertEqual(obs[0], {
                "event_id": "ev2-exec-1",
                "kind": "Exec",
                "kernel_sequence": 11,
                "pid": 101,
                "parent_pid": 100,
                "binary_path": "/bin/sh",
                "target_path": None,
                "remote_addr": None,
                "mnt_ns_id": 4026531840,
                "cgroup_id": "999",
                "verified_ingest": True,
            })
            self.assertEqual(obs[1]["kind"], "Connect")
            self.assertEqual(obs[1]["remote_addr"], "10.77.0.2:8082")
            self.assertIsNone(obs[1]["parent_pid"])
            self.assertIsNone(obs[1]["binary_path"])
            self.assertIsNone(obs[1]["target_path"])
            self.assertTrue(obs[1]["verified_ingest"])
            self.assertEqual(obs[2]["kind"], "File")
            self.assertEqual(obs[2]["target_path"], "/etc/shadow")
            self.assertFalse(obs[2]["verified_ingest"])

    def test_structured_observations_leaves_verified_ingest_none_when_assess_log_absent(self):
        with tempfile.TemporaryDirectory() as d:
            c = Controller(ROOT, state=Path(d), vm=object())
            rid = c.store.create("benign")
            c._ingest(rid, {
                "readiness": {},
                "observations": [
                    {
                        "event_id": "ev2-mmap-1",
                        "kernel_sequence": 5,
                        "payload": {"Mmap": {"anchor": {"host_pid": 55}, "backing_path": "/tmp/a.so"}},
                    }
                ],
                "logs": {},
            })
            obs = c.store.snapshot(rid)["structured_observations"]
            self.assertEqual(len(obs), 1)
            self.assertEqual(obs[0]["target_path"], "/tmp/a.so")
            self.assertIsNone(obs[0]["verified_ingest"])

    def test_boot_vm_and_stop_vm_allowlisted_lifecycle(self):
        self.assertTrue({"boot_vm", "stop_vm", "challenge_pillar"} <= ALLOWLISTED_COMMANDS)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "tools/p13_recorder").mkdir(parents=True)
            (root / "tools/p13_recorder/p13_recorder.py").write_text((ROOT / "tools/p13_recorder/p13_recorder.py").read_text())
            (root / "Display_unit/backend").mkdir(parents=True)
            (root / "Display_unit/backend/capabilities.json").write_text((BACKEND / "capabilities.json").read_text())
            (root / "Display_unit/.state").mkdir(parents=True)
            src_fp = fingerprint(root)
            artifacts = {"guest.py": "abc"}
            (root / "Display_unit/.state/suite-prepared.json").write_text(json.dumps({
                "source_fingerprint": src_fp,
                "guest": {"artifacts": artifacts},
            }))

            class FakeVM:
                stopped = False

                def start(self):
                    return {
                        "preparation": {"artifacts": artifacts},
                        "readiness": dict.fromkeys(
                            ("vm", "bpf", "signed_ingress", "authority", "proof_pep", "normal_pep", "workloads"),
                            True,
                        ),
                    }

                def stop(self):
                    self.stopped = True

            vm = FakeVM()
            c = Controller(root, state=root / "Display_unit/.state/suite", vm=vm)
            c.environment = {"status": "STOPPED", "readiness": {}}

            boot_job = c.submit("boot_vm", {}, "boot-vm-req-12345")
            deadline = time.monotonic() + 3
            while c.active and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(c.jobs[boot_job["id"]]["status"], "COMPLETED")
            self.assertEqual(c.environment["status"], "READY")

            stop_job = c.submit("stop_vm", {}, "stop-vm-req-12345")
            deadline = time.monotonic() + 3
            while c.active and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(c.jobs[stop_job["id"]]["status"], "COMPLETED")
            self.assertTrue(vm.stopped)
            self.assertEqual(c.environment["status"], "STOPPED")


if __name__ == "__main__":
    unittest.main()
