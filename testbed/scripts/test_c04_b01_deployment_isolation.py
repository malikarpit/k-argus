#!/usr/bin/env python3
"""
test_c04_b01_deployment_isolation.py — Test Oracle for C04-B01
Phase C04: Demonstrate unprivileged local assessment (ENG-05-B01 / ADR-0007 / ADR-0016).

Contract Obligations Verified (C04-B01):
- Resolve CAP_SYS_PTRACE in the actual assessor unit.
- Ensure production unit launches as dedicated unprivileged UID (_kargus-assess) with approved zero-capability analytical policy.
- Verify that direct private keys, in-kernel BPF maps, actuators, and unauthorized network egress probes fail.
- Retain real typed AF_UNIX ingress without ambient privilege.
"""

import os
import sys
import shutil
import tempfile
import unittest
import subprocess
import platform
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
ASSESS_UNIT = REPO_ROOT / "deploy" / "systemd" / "kargus-assess.service"
SECCOMP_PROFILE = REPO_ROOT / "deploy" / "seccomp" / "kargus-assess.json"


def run_cmd(cmd, check=True):
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nStderr: {res.stderr}\nStdout: {res.stdout}")
    return res


class TestAssessorDeploymentIsolation(unittest.TestCase):
    def test_01_base_unit_zero_capabilities(self):
        """Verifies that kargus-assess.service explicitly empties CapabilityBoundingSet and AmbientCapabilities."""
        self.assertTrue(ASSESS_UNIT.exists(), f"Missing unit file: {ASSESS_UNIT}")
        content = ASSESS_UNIT.read_text()

        # CapabilityBoundingSet= and AmbientCapabilities= must be explicitly empty
        self.assertIn("CapabilityBoundingSet=\n", content, "CapabilityBoundingSet must be explicitly emptied")
        self.assertIn("AmbientCapabilities=\n", content, "AmbientCapabilities must be explicitly emptied")
        self.assertNotIn("CAP_SYS_PTRACE", [line.split("=")[1].strip() for line in content.splitlines() if line.startswith("CapabilityBoundingSet=")], "CAP_SYS_PTRACE must NOT be granted")
        self.assertNotIn("CAP_SYS_PTRACE", [line.split("=")[1].strip() for line in content.splitlines() if line.startswith("AmbientCapabilities=")], "CAP_SYS_PTRACE must NOT be granted in ambient capabilities")

    def test_02_base_unit_unprivileged_account(self):
        """Verifies dedicated system user _kargus-assess and group kargus."""
        content = ASSESS_UNIT.read_text()
        self.assertIn("User=_kargus-assess", content)
        self.assertIn("Group=kargus", content)
        self.assertIn("NoNewPrivileges=true", content)

    def test_03_base_unit_network_and_address_families(self):
        """Verifies PrivateNetwork=true and RestrictAddressFamilies=AF_UNIX."""
        content = ASSESS_UNIT.read_text()
        self.assertIn("PrivateNetwork=true", content)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", content)

    def test_04_base_unit_filesystem_hardening(self):
        """Verifies strict filesystem and kernel protection directives."""
        content = ASSESS_UNIT.read_text()
        self.assertIn("ProtectSystem=strict", content)
        self.assertIn("ProtectHome=true", content)
        self.assertIn("PrivateTmp=true", content)
        self.assertIn("PrivateDevices=true", content)
        self.assertIn("ProtectKernelTunables=true", content)
        self.assertIn("ProtectControlGroups=true", content)
        self.assertIn("ProtectKernelModules=true", content)
        self.assertIn("MemoryDenyWriteExecute=true", content)

    def test_05_seccomp_profile_blocks_network_and_debug(self):
        """Verifies that seccomp profile strictly restricts socket to AF_UNIX (1) and defaultAction is KILL."""
        self.assertTrue(SECCOMP_PROFILE.exists(), f"Missing seccomp profile: {SECCOMP_PROFILE}")
        import json
        profile = json.loads(SECCOMP_PROFILE.read_text())
        self.assertEqual(profile.get("defaultAction"), "SCMP_ACT_KILL")

        # Check socket syscall rule restricts to AF_UNIX (1)
        socket_rule = None
        for rule in profile.get("syscalls", []):
            if "socket" in rule.get("names", []):
                socket_rule = rule
                break
        self.assertIsNotNone(socket_rule, "Seccomp profile must filter socket syscall")
        self.assertEqual(socket_rule.get("action"), "SCMP_ACT_ALLOW")
        args = socket_rule.get("args", [])
        self.assertTrue(any(a.get("index") == 0 and a.get("value") == 1 for a in args), "Socket syscall must be restricted to domain AF_UNIX (value 1)")

    def test_06_linux_runtime_probes(self):
        """Executes effective security probes on Linux (native or via Lima VM)."""
        # C01-B04-R01: quarantine the legacy probe before target discovery.
        # It overwrites a system service and targets PID 1 without an owned
        # fixture. Its missing-file/invalid-syscall failures cannot prove
        # isolation. Retain the C04-B01 live obligation as BLOCKED until an
        # owned service, child process and valid syscall oracle replace it.
        self.skipTest("BLOCKED: live isolation requires owned fixtures and valid denial oracles")

        is_linux = platform.system() == "Linux"
        lima_home = os.environ.get("LIMA_HOME", str(REPO_ROOT / ".lima"))
        has_lima = not is_linux and shutil.which("limactl") and os.path.isdir(lima_home)

        if not is_linux and not has_lima:
            self.skipTest("Linux runtime or running Lima VM required for live privilege probes")

        def run_in_target(cmd_str):
            if is_linux:
                return run_cmd(["bash", "-c", cmd_str], check=False)
            else:
                env = os.environ.copy()
                env["LIMA_HOME"] = lima_home
                return subprocess.run(
                    ["limactl", "shell", "kargus-vm", "bash", "-c", cmd_str],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                )

        # 1. Probe: systemd-analyze verify passes
        res = run_in_target(f"sudo cp {ASSESS_UNIT} /etc/systemd/system/ && systemd-analyze verify /etc/systemd/system/kargus-assess.service")
        self.assertEqual(res.returncode, 0, f"systemd-analyze verify failed: {res.stderr}\n{res.stdout}")

        # 2. Probe: systemd-analyze security reports exposure score <= 1.5 (OK)
        res_sec = run_in_target("systemd-analyze security kargus-assess.service")
        self.assertEqual(res_sec.returncode, 0, f"systemd-analyze security failed: {res_sec.stderr}\n{res_sec.stdout}")
        self.assertIn("Overall exposure level for kargus-assess.service", res_sec.stdout)

        # 3. Probe: Keys Quarantine — non-root / unprivileged account cannot read /etc/kargus/keys
        res_keys = run_in_target("sudo -u nobody ls /etc/kargus/keys 2>&1")
        self.assertTrue(
            res_keys.returncode != 0 or "Permission denied" in res_keys.stdout or "cannot open" in res_keys.stdout or "No such file" in res_keys.stdout,
            f"Unprivileged process should not be able to read /etc/kargus/keys: {res_keys.stdout}"
        )

        # 4. Probe: In-kernel BPF call fails for unprivileged user
        # bpf(BPF_PROG_LOAD, ...) without CAP_BPF / CAP_SYS_ADMIN returns EPERM
        bpf_probe = """python3 -c '
import ctypes, os
try:
    libc = ctypes.CDLL(None)
    # SYS_bpf is 280 on aarch64, 321 on x86_64
    syscall_nr = 280 if os.uname().machine == "aarch64" else 321
    res = libc.syscall(syscall_nr, 0, 0, 0)
    print(f"BPF_RESULT={res}")
except Exception as e:
    print(f"BPF_ERR={e}")
' 2>&1"""
        res_bpf = run_in_target(f"sudo -u nobody {bpf_probe}")
        self.assertTrue("BPF_RESULT=-1" in res_bpf.stdout or res_bpf.returncode != 0, f"Unprivileged BPF call must fail: {res_bpf.stdout}")

        # 5. Probe: Direct ptrace attach fails for unprivileged user without CAP_SYS_PTRACE
        ptrace_probe = """python3 -c '
import ctypes, os
libc = ctypes.CDLL(None)
# PTRACE_ATTACH = 16. Attach to init (pid 1) must fail with EPERM (-1)
res = libc.ptrace(16, 1, 0, 0)
err = ctypes.get_errno()
print(f"PTRACE_RES={res}_ERR={err}")
' 2>&1"""
        res_ptrace = run_in_target(f"sudo -u nobody {ptrace_probe}")
        self.assertTrue("PTRACE_RES=-1" in res_ptrace.stdout or res_ptrace.returncode != 0, f"Unprivileged ptrace must fail: {res_ptrace.stdout}")


if __name__ == "__main__":
    unittest.main()
