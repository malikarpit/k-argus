"""Native-prerequisite and active-LSM oracles; no BPF syscalls or host mutation."""
import importlib.util
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


class LimaReadinessTests(unittest.TestCase):
    def test_compiled_support_cannot_substitute_for_exact_active_bpf_lsm(self):
        config = (ROOT / "testbed/lima/kargus-vm.yaml").read_text()
        match = re.search(r"(?ms)^probes:\n.*?^    script: \|\n((?:^      .*?\n)+)", config)
        self.assertIsNotNone(match)
        script = textwrap.dedent(match.group(1))
        with tempfile.TemporaryDirectory(prefix="ka-lsm-") as name:
            owned = Path(name)
            lsm = owned / "lsm"
            (owned / "config-fixture").write_text("CONFIG_BPF_LSM=y\n")
            script = script.replace("/sys/kernel/security/lsm", shlex.quote(str(lsm)))
            script = script.replace("/boot/config-*", shlex.quote(str(owned)) + "/config-*")
            for active, expected in [(None, False), ("lockdown,capability,yama", False),
                                     ("capability,mybpf", False), ("capability,bpf", True)]:
                with self.subTest(active=active):
                    if active is None:
                        if lsm.exists(): lsm.unlink()
                    else:
                        lsm.write_text(active + "\n")
                    result = subprocess.run(["bash", "-c", script], capture_output=True, timeout=3)
                    self.assertEqual(result.returncode == 0, expected)


class NativePreflightTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / "tools/deployment/linux_observation_preflight.py"
        spec = importlib.util.spec_from_file_location("linux_preflight_under_test", path)
        self.probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.probe)

    def run_fixture(self, machine="x86_64", release="5.15.0-test", lsm=b"capability,bpf\n",
                    btf=b"\x9f\xeb\x01\x00" + (24).to_bytes(4, "little") + bytes(16), controllers=b"cpu memory pids\n", missing_tool=None):
        contents = {"/sys/kernel/security/lsm": lsm, "/sys/kernel/btf/vmlinux": btf,
                    "/sys/fs/cgroup/cgroup.controllers": controllers}
        def read(path, limit):
            value = contents[str(path)]
            if isinstance(value, Exception): raise value
            return value[:limit]
        with mock.patch.object(self.probe.platform, "system", return_value="Linux"), \
             mock.patch.object(self.probe.platform, "machine", return_value=machine), \
             mock.patch.object(self.probe.platform, "release", return_value=release), \
             mock.patch.object(self.probe, "read_prefix", side_effect=read), \
             mock.patch.object(self.probe.shutil, "which", side_effect=lambda tool: None if tool == missing_tool else "/fixture/" + tool):
            return self.probe.collect()

    def test_complete_fixture_is_prerequisites_only(self):
        report = self.run_fixture()
        self.assertEqual(report["result"], "PREREQUISITES_PRESENT")
        self.assertEqual(report["runtime_acceptance"], "NOT_RUN")
        self.assertEqual(report["pinned_toolchain"], "NOT_VERIFIED")

    def test_arm_cannot_qualify_x86_acceptance(self):
        self.assertEqual(self.run_fixture(machine="aarch64")["result"], "BLOCKED")

    def test_missing_denied_inactive_and_substring_lsm_are_blocked(self):
        for value in [FileNotFoundError(), PermissionError(), b"capability,mybpf", b"CONFIG_BPF_LSM=y"]:
            with self.subTest(value=type(value).__name__):
                self.assertEqual(self.run_fixture(lsm=value)["result"], "BLOCKED")

    def test_old_or_unparseable_kernel_is_blocked(self):
        for release in ["5.14.99", "4.19.0", "not-a-kernel"]:
            self.assertEqual(self.run_fixture(release=release)["result"], "BLOCKED")

    def test_absent_truncated_or_wrong_btf_is_blocked(self):
        for value in [FileNotFoundError(), b"", b"not BTF", b"\x9f\xeb\x02\x00" + bytes(20), b"\x9f\xeb\x01\x00" + bytes(20)]:
            self.assertEqual(self.run_fixture(btf=value)["result"], "BLOCKED")

    def test_cgroup_or_native_tool_absence_is_blocked(self):
        self.assertEqual(self.run_fixture(controllers=FileNotFoundError())["result"], "BLOCKED")
        self.assertEqual(self.run_fixture(missing_tool="bpftool")["result"], "BLOCKED")

    def test_non_linux_does_not_read_kernel_files_or_resolve_tools(self):
        with mock.patch.object(self.probe.platform, "system", return_value="Darwin"), \
             mock.patch.object(self.probe, "read_prefix", side_effect=AssertionError("kernel file accessed")) as read, \
             mock.patch.object(self.probe.shutil, "which", side_effect=AssertionError("tool resolved")) as which:
            self.assertEqual(self.probe.collect()["result"], "BLOCKED")
            read.assert_not_called()
            which.assert_not_called()

    def test_small_text_input_is_bounded(self):
        with tempfile.TemporaryDirectory(prefix="ka-text-") as name:
            path = Path(name) / "bounded"
            path.write_bytes(b"x" * 4097)
            with self.assertRaises(ValueError): self.probe.read_small_text(path)


if __name__ == "__main__":
    unittest.main()
