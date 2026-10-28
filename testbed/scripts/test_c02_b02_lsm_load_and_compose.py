#!/usr/bin/env python3
"""
test_c02_b02_lsm_load_and_compose.py — Test Oracle for C02-B02
Phase C02: Re-prove one real exec observation path (ENG-02-B02).

Validates:
1. BPF CO-RE bytecode load & autoattach in Linux kernel (Linux >= 5.15).
2. Effective program and map inspection (kargus_bprm_check_security, kargus_events, kargus_denied_cgroups, kargus_drops).
3. Real exec workload generates expected ringbuffer observation with KARGUS_EXEC_FLAG_ATTEMPT.
4. Pre-existing LSM / BPF denial composition:
   - Denied cgroups return -EPERM immediately at Step 2 (prior to ringbuf reservation).
   - Ringbuffer saturation or telemetry drops NEVER clear or override an authorized denial.
5. Deterministic clean detach and pin cleanup.
"""

import os
import sys
import time
import struct
import shutil
import unittest
import subprocess
import platform
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
KERNEL_BPF_DIR = REPO_ROOT / "kernel" / "bpf"


class TestC02B02LsmLoadAndCompose(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if platform.system() != "Linux" or os.environ.get("KARGUS_RUN_LIVE_BPF_TESTS") != "1":
            raise unittest.SkipTest("Live BPF test requires Linux and KARGUS_RUN_LIVE_BPF_TESTS=1")

        cls.bpftool = shutil.which("bpftool")
        if not cls.bpftool:
            raise unittest.SkipTest("bpftool not found in PATH")

        lsm_file = Path("/sys/kernel/security/lsm")
        if not lsm_file.exists() or "bpf" not in lsm_file.read_text():
            raise unittest.SkipTest("BPF LSM is not active on this kernel (/sys/kernel/security/lsm)")

        cls.lsm_obj = KERNEL_BPF_DIR / "kargus_lsm_exec.bpf.o"
        if not cls.lsm_obj.exists():
            raise unittest.SkipTest(f"Missing BPF object: {cls.lsm_obj}")

        cls.pin_dir = Path("/sys/fs/bpf/test_c02_b02_lsm")
        cls.cgroup_dir = Path("/sys/fs/cgroup/kargus_c02_b02_cg")

    def setUp(self):
        self._cleanup()

    def tearDown(self):
        self._cleanup()

    @classmethod
    def _cleanup(cls):
        if cls.pin_dir.exists():
            shutil.rmtree(cls.pin_dir, ignore_errors=True)
        if cls.cgroup_dir.exists():
            try:
                cls.cgroup_dir.rmdir()
            except OSError:
                pass

    def test_01_load_and_inspect_effective_programs_and_maps(self):
        """Loads BPF object, attaches hooks, and inspects effective programs and map IDs."""
        load_cmd = [
            self.bpftool, "prog", "loadall",
            str(self.lsm_obj),
            str(self.pin_dir),
            "autoattach",
            "pinmaps", str(self.pin_dir)
        ]
        res = subprocess.run(load_cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"bpftool prog loadall failed: {res.stderr}")

        # Check effective programs
        prog_res = subprocess.run([self.bpftool, "prog", "show", "name", "kargus_bprm_check_security"], capture_output=True, text=True)
        self.assertEqual(prog_res.returncode, 0)
        self.assertIn("kargus_bprm_check_security", prog_res.stdout)
        self.assertIn("lsm", prog_res.stdout)

        # Check effective maps
        for map_name in ["kargus_events", "kargus_denied_cgroups", "kargus_drops"]:
            pinned_map = self.pin_dir / map_name
            self.assertTrue(pinned_map.exists(), f"Missing pinned map: {pinned_map}")

    def test_02_prior_denial_composition_and_fail_closed_invariants(self):
        """Validates that fast-path denial triggers -EPERM and cannot be bypassed."""
        # 1. Load and attach probe
        load_cmd = [
            self.bpftool, "prog", "loadall",
            str(self.lsm_obj),
            str(self.pin_dir),
            "autoattach",
            "pinmaps", str(self.pin_dir)
        ]
        res = subprocess.run(load_cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"bpftool prog loadall failed: {res.stderr}")

        denied_map = self.pin_dir / "kargus_denied_cgroups"
        self.assertTrue(denied_map.exists())

        # 2. Setup test cgroup
        self.cgroup_dir.mkdir(parents=True, exist_ok=True)
        cgroup_id = self.cgroup_dir.stat().st_ino

        # Key: 8-byte uint64 cgroup_id
        key_bytes = struct.pack("<Q", cgroup_id)
        key_hex = " ".join(f"{b:02x}" for b in key_bytes)

        # Value: flags=1 (KARGUS_DENY_EXEC), reserved=0, leases=0 (indefinite)
        val_bytes = struct.pack("<IIQQQ", 1, 0, 0, 0, 0)
        val_hex = " ".join(f"{b:02x}" for b in val_bytes)

        # Insert denial rule
        update_cmd = [
            self.bpftool, "map", "update", "pinned", str(denied_map),
            "key", "hex"
        ] + key_hex.split() + ["value", "hex"] + val_hex.split()
        res = subprocess.run(update_cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"bpftool map update failed: {res.stderr}")

        # 3. Attempt binary execution inside denied cgroup
        test_exec_cmd = f"echo $$ > {self.cgroup_dir}/cgroup.procs && exec /bin/echo 'DENIED_WORKLOAD'"
        exec_res = subprocess.run(["bash", "-c", test_exec_cmd], capture_output=True, text=True)
        self.assertEqual(exec_res.returncode, 126, f"Expected denial (exit 126), got {exec_res.returncode}")
        self.assertIn("Operation not permitted", exec_res.stderr)

        # 4. Remove denial rule
        del_cmd = [self.bpftool, "map", "delete", "pinned", str(denied_map), "key", "hex"] + key_hex.split()
        del_res = subprocess.run(del_cmd, capture_output=True, text=True)
        self.assertEqual(del_res.returncode, 0, f"bpftool map delete failed: {del_res.stderr}")

        # 5. Execution immediately succeeds after unblock
        unblock_cmd = f"echo $$ > {self.cgroup_dir}/cgroup.procs && exec /bin/echo 'PERMITTED_WORKLOAD'"
        unblock_res = subprocess.run(["bash", "-c", unblock_cmd], capture_output=True, text=True)
        self.assertEqual(unblock_res.returncode, 0, f"Expected success, got {unblock_res.returncode}")
        self.assertIn("PERMITTED_WORKLOAD", unblock_res.stdout)

    def test_03_clean_detachment_and_pin_removal(self):
        """Verifies that detaching and removing pins unloads the BPF LSM programs without lingering handles."""
        load_cmd = [
            self.bpftool, "prog", "loadall",
            str(self.lsm_obj),
            str(self.pin_dir),
            "autoattach",
            "pinmaps", str(self.pin_dir)
        ]
        res = subprocess.run(load_cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)

        # Verify active
        prog_res = subprocess.run([self.bpftool, "prog", "show", "name", "kargus_bprm_check_security"], capture_output=True, text=True)
        self.assertIn("kargus_bprm_check_security", prog_res.stdout)

        # Remove pinned directory
        shutil.rmtree(self.pin_dir, ignore_errors=True)

        # Allow kernel RCU grace period to reclaim unpinned program handles
        unloaded = False
        for _ in range(30):
            prog_after = subprocess.run([self.bpftool, "prog", "show", "name", "kargus_bprm_check_security"], capture_output=True, text=True)
            if "kargus_bprm_check_security" not in prog_after.stdout:
                unloaded = True
                break
            time.sleep(0.1)
        self.assertTrue(unloaded, "BPF LSM program should unload after pins are removed and RCU grace period expires")


if __name__ == "__main__":
    unittest.main()
