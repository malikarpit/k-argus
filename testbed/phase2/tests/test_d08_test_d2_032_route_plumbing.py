import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SERVICE_PLAN = load_module(
    ROOT / "docs/project-state/demo-phase-2-2026-11-02/execution/D04-M3/native_service_plan.py",
    "d08_test_d2_032_native_service_plan",
)
HOST_RUNNER = load_module(
    ROOT / "docs/project-state/demo-phase-2-2026-11-02/execution/D04-M3/host_native_stack.py",
    "d08_test_d2_032_host_native_stack",
)


class D08TestD2032RoutePlumbingTests(unittest.TestCase):
    def service_plan(self, root, number=1, **kwargs):
        return SERVICE_PLAN.service_plan(
            root,
            number,
            70000,
            root / "owner.sock",
            [peer for peer in range(1, 11) if peer != number],
            **kwargs,
        )

    def test_auth_basis_route_is_opt_in_and_node_local(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "run"
            for number in range(1, 11):
                with self.subTest(node=number):
                    ordinary = self.service_plan(root, number)
                    self.assertNotIn("--basis-file", ordinary["argv"]["auth"])
                    self.assertIn("--daemon", ordinary["argv"]["auth"])
                    expected = root / f"nodes/{number:02}/auth/d08-test-d2-032-node-{number:02}-basis.json"
                    routed = self.service_plan(root, number, test_d2_032_basis=True)
                    self.assertEqual(routed, {
                        **ordinary, "argv": {
                            **ordinary["argv"],
                            "auth": [*ordinary["argv"]["auth"], "--basis-file", str(expected)],
                        },
                    })

    def test_basis_route_requires_an_explicit_boolean(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "run"
            root.mkdir()
            with self.assertRaisesRegex(ValueError, "explicitly enabled"):
                self.service_plan(root, test_d2_032_basis=1)

    def make_task_vm_root(self, root):
        vm_root = root / "phase2-vm"
        (vm_root / "tmp").mkdir(parents=True)
        lima_home = vm_root / "lima"
        for vm in ("kargus-demo", "kargus-vm"):
            config_dir = lima_home / vm
            config_dir.mkdir(parents=True)
            (config_dir / "lima.yaml").write_text("{}\n")
        return vm_root, lima_home

    def test_d08_lima_commands_and_config_reads_use_only_task_vm_home(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            vm_root, lima_home = self.make_task_vm_root(root)
            support = SimpleNamespace(LIMA="/old/limactl", ENV={"LIMA_HOME": "/old/.lima"})

            configs = HOST_RUNNER.d08_task_vm_configs(support, root)

            self.assertEqual(set(configs), {"a", "b"})
            self.assertEqual(support.LIMA, "/old/limactl")
            self.assertEqual(support.ENV["LIMA_HOME"], str(lima_home))
            self.assertEqual(support.ENV["TMPDIR"], str(vm_root / "tmp"))
            self.assertEqual(configs["a"], lima_home / "kargus-demo/lima.yaml")
            self.assertEqual(configs["b"], lima_home / "kargus-vm/lima.yaml")

    def test_symlinked_task_vm_directory_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vm_root, _ = self.make_task_vm_root(root)
            (vm_root / "tmp").rmdir()
            (vm_root / "tmp").symlink_to(root)
            support = SimpleNamespace(LIMA="/old/limactl", ENV={"LIMA_HOME": "/old/.lima"})

            with self.assertRaisesRegex(RuntimeError, "directory is missing or escapes"):
                HOST_RUNNER.d08_task_vm_configs(support, root)

            self.assertEqual(support.LIMA, "/old/limactl")
            self.assertEqual(support.ENV["LIMA_HOME"], "/old/.lima")

    def test_missing_task_vm_config_does_not_fall_back_to_shared_lima_home(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vm_root, _ = self.make_task_vm_root(root)
            (vm_root / "lima/kargus-vm/lima.yaml").unlink()
            (root / ".lima").mkdir()
            (root / ".lima/kargus-vm").mkdir()
            (root / ".lima/kargus-vm/lima.yaml").write_text("{}\n")
            support = SimpleNamespace(LIMA="/old/limactl", ENV={"LIMA_HOME": "/old/.lima"})

            with self.assertRaisesRegex(RuntimeError, "config is missing or escapes"):
                HOST_RUNNER.d08_task_vm_configs(support, root)

            self.assertEqual(support.ENV, {"LIMA_HOME": "/old/.lima"})

    def test_linked_config_cannot_mutate_a_file_outside_task_vm_home(self):
        for hardlink in (False, True):
            with self.subTest(hardlink=hardlink), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _, lima_home = self.make_task_vm_root(root)
                config = lima_home / "kargus-vm/lima.yaml"
                external = root / "outside.yaml"
                config.rename(external)
                if hardlink:
                    config.hardlink_to(external)
                else:
                    config.symlink_to(external)
                support = SimpleNamespace(ENV={"LIMA_HOME": "/old/.lima"})

                with self.assertRaisesRegex(RuntimeError, "config is missing or escapes"):
                    HOST_RUNNER.d08_task_vm_configs(support, root)

                self.assertEqual(support.ENV, {"LIMA_HOME": "/old/.lima"})
                self.assertEqual(external.read_text(), "{}\n")

    def test_incomplete_basis_case_is_refused_before_runner_setup(self):
        args = ["host_native_stack.py", "10", "startup-test", "--test-d2-032-basis"]
        with patch.object(HOST_RUNNER.sys, "argv", args), patch.object(HOST_RUNNER, "load_module") as load:
            with self.assertRaisesRegex(SystemExit, "usage:"):
                HOST_RUNNER.main()
            load.assert_not_called()


if __name__ == "__main__":
    unittest.main()
