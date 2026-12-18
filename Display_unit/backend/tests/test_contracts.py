import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller import Controller, ready
from records import RunStore, fingerprint
from vm import DemoVM

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("guest_control", ROOT / "Display_unit/backend/guest/guest.py")
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


class BoundaryTest(unittest.TestCase):
    def test_preparation_fingerprint_covers_schema_and_build_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "proto").mkdir()
            (root / "services").mkdir()
            (root / "Display_unit/backend").mkdir(parents=True)
            (root / "Display_unit/app/src").mkdir(parents=True)
            (root / "Display_unit/app/scripts").mkdir(parents=True)
            schema = root / "proto/event.proto"
            schema.write_text("message A {}")
            build = root / "services/CMakeLists.txt"
            build.write_text("project(A)")
            backend_py = root / "Display_unit/backend/app.py"
            backend_py.write_text("x = 1")
            app_js = root / "Display_unit/app/src/main.js"
            app_js.write_text("export const x = 1;")
            script_mjs = root / "Display_unit/app/scripts/serve.mjs"
            script_mjs.write_text("export const y = 1;")

            for target, new_content in (
                (schema, "message B {}"),
                (build, "project(B)"),
                (backend_py, "x = 2"),
                (app_js, "export const x = 2;"),
                (script_mjs, "export const y = 2;"),
            ):
                before = fingerprint(root)
                target.write_text(new_content)
                self.assertNotEqual(before, fingerprint(root))

    def test_mount_or_credential_forwarding_blocks_guest_operations(self):
        vm = DemoVM(ROOT)
        for config in (
            {"mounts": [{"location": "/"}]},
            {"ssh": {"forwardAgent": True}},
            {"ssh": {"loadDotSSHPubKeys": True}},
        ):
            with patch.object(vm, "info", return_value={"config": config}):
                with self.assertRaisesRegex(RuntimeError, "isolation"):
                    vm.verify_isolation()

    def test_upload_rejects_path_traversal_archive_and_wrong_architecture_before_execution(self):
        for name, data in (
            ("../attack.sh", b"echo x"),
            ("attack.zip", b"PK"),
            ("attack", b"\x7fELF\x02\x01" + b"\x00" * 32),
        ):
            with patch.object(guest.subprocess, "Popen") as process:
                with self.assertRaises(ValueError):
                    guest.upload({"name": name, "content": base64.b64encode(data).decode()})
                process.assert_not_called()

    def test_canonical_seal_rejects_later_artifact_corruption(self):
        class VM:
            def invoke(self, *args, **kwargs):
                return {"readiness": {}}

        with tempfile.TemporaryDirectory() as directory:
            controller = Controller(ROOT, state=Path(directory), vm=VM())
            job = controller.submit("refresh", {}, "packet-test-12345")
            deadline = time.monotonic() + 3
            while controller.active and time.monotonic() < deadline:
                time.sleep(0.01)
            rid = job["run_id"]
            self.assertIn("packet", controller.store.snapshot(rid))
            self.assertEqual(controller.packet_errors(rid), [])
            artifact = Path(directory) / "packets" / rid / "artifacts/raw/run.json"
            artifact.chmod(0o600)
            artifact.write_text("{}")
            self.assertTrue(any("hash mismatch" in e for e in controller.packet_errors(rid)))

    def test_shutdown_rejects_new_work(self):
        with tempfile.TemporaryDirectory() as directory:
            controller = Controller(ROOT, state=Path(directory), vm=object())
            controller.closed.set()
            with self.assertRaises(BlockingIOError):
                controller.submit("refresh", {}, "shutdown-test-12345")


class PresentationContracts(unittest.TestCase):
    def test_all_services_are_required_for_ready(self):
        flags = dict.fromkeys(("vm", "bpf", "signed_ingress", "authority", "proof_pep", "normal_pep", "workloads"), True)
        self.assertTrue(ready({"readiness": flags}))
        for missing in ("workloads", "normal_pep"):
            self.assertFalse(ready({"readiness": {**flags, missing: False}}), missing)

    def test_reloaded_run_history_is_newest_first(self):
        with tempfile.TemporaryDirectory() as directory:
            store = RunStore(Path(directory), "source")
            with (
                patch("records.uuid.uuid4", return_value=uuid.UUID("ffffffff-ffff-4fff-8fff-ffffffffffff")),
                patch("records.utc", return_value="2026-01-01T00:00:00+00:00"),
            ):
                store.create("old")
            with (
                patch("records.uuid.uuid4", return_value=uuid.UUID("00000000-0000-4000-8000-000000000001")),
                patch("records.utc", return_value="2026-11-02T00:00:00+00:00"),
            ):
                store.create("new")
            self.assertEqual(RunStore(Path(directory), "source").summaries()[0]["scenario"], "new")

    def test_upload_capture_excludes_root_staging_writer(self):
        code = b'print("upload test")\n'
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "uploads").mkdir()
            path = state / "uploads" / (hashlib.sha256(code).hexdigest() + ".py")
            lines = "\n".join(
                json.dumps({"payload": {"File": {"file_path": str(path), "open_flags": flags, "anchor": {"host_pid": pid}}}})
                for pid, flags in ((123, 1), (456, 0))
            )
            process = SimpleNamespace(stdout=io.BytesIO(b"ok"), wait=lambda **_: 0)
            with (
                patch.object(guest, "STATE", state),
                patch.object(guest.subprocess, "Popen", return_value=process),
                patch.object(guest.time, "sleep"),
                patch.object(guest, "journal", return_value=lines),
                patch.object(guest, "capture", return_value={}) as captured,
            ):
                guest.upload({"name": "upload.py", "content": base64.b64encode(code).decode()})
            self.assertEqual(captured.call_args.kwargs["pids"], {456})


class StartupContracts(unittest.TestCase):
    def test_startup_rejects_mutation_before_creating_a_run(self):
        with tempfile.TemporaryDirectory() as directory:
            controller = Controller(ROOT, state=Path(directory), vm=object())
            controller.booting.set()
            with self.assertRaisesRegex(BlockingIOError, "startup"):
                controller.submit("reset", {}, "startup-race-12345")
            self.assertEqual(controller.store.summaries(), [])


if __name__ == "__main__":
    unittest.main()
