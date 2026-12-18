import json
import io
import shutil
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace
from contextlib import redirect_stdout
from pathlib import Path

from testbed.phase2.native import two_kernel_procedures as registry


class RegistryTests(unittest.TestCase):
    def test_registry_pins_present_sources_and_oracles(self):
        self.assertEqual(registry.validate()["status"], "PASS_REGISTRY")

    def test_prepare_is_code_only_and_refuses_collision(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = registry.PROCEDURES["D10-M2"]["source_dir"].parent / ("native-test-" + Path(temp).name)
            try:
                prepared = registry.prepare("D10-M2", dest)
                self.assertEqual({p.name for p in prepared.iterdir()},
                                 {"host_receipts.py", "guest_stack.py", "host_support.py", "PREPARED.json"})
                self.assertFalse(json.loads((prepared / "PREPARED.json").read_text())["executed"])
                with self.assertRaises(FileExistsError):
                    registry.prepare("D10-M2", dest)
            finally:
                shutil.rmtree(dest, ignore_errors=True)

    def test_fresh_verify_refuses_missing_result_without_old_packet_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = registry.PROCEDURES["D10-M2"]["source_dir"].parent / ("native-test-" + Path(temp).name)
            out = Path(temp) / "reports"
            try:
                registry.prepare("D10-M2", dest)
                with self.assertRaisesRegex(ValueError, "fresh prepared result"):
                    registry.verify_prepared("D10-M2", dest, out)
                self.assertFalse(out.exists())
            finally:
                shutil.rmtree(dest, ignore_errors=True)

    def test_fresh_verify_rejects_old_packet_without_prepared_source_binding(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = registry.PROCEDURES["D10-M2"]["source_dir"].parent / ("native-test-" + Path(temp).name)
            out = Path(temp) / "reports"
            try:
                registry.prepare("D10-M2", dest)
                shutil.copyfile(registry.PROCEDURES["D10-M2"]["packet"], dest / "result.json")
                with self.assertRaisesRegex(ValueError, "not bound to prepared template"):
                    registry.verify_prepared("D10-M2", dest, out)
                self.assertFalse(out.exists())
            finally:
                shutil.rmtree(dest, ignore_errors=True)

    def test_rehashed_prepared_helper_cannot_replace_frozen_template(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = registry.PROCEDURES["D10-M2"]["source_dir"].parent / ("native-test-" + Path(temp).name)
            out = Path(temp) / "reports"
            try:
                registry.prepare("D10-M2", dest)
                helper = dest / "host_support.py"
                helper.write_text(helper.read_text() + "\n# altered copy\n")
                manifest_path = dest / "PREPARED.json"
                manifest = json.loads(manifest_path.read_text())
                manifest["templates"]["host_support.py"] = registry.sha(helper)
                manifest_path.write_text(json.dumps(manifest))
                packet = {"input_pins": {str((dest / name).resolve()): registry.sha(dest / name)
                                         for name in ("host_receipts.py", "guest_stack.py", "host_support.py")}}
                (dest / "result.json").write_text(json.dumps(packet))
                with mock.patch.object(registry.subprocess, "run") as run:
                    with self.assertRaisesRegex(ValueError, "prepared controller/helper binding"):
                        registry.verify_prepared("D10-M2", dest, out)
                    run.assert_not_called()
                self.assertFalse(out.exists())
            finally:
                shutil.rmtree(dest, ignore_errors=True)

    def test_changed_oracle_pin_refuses_before_oracle_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = registry.PROCEDURES["D10-M2"]["source_dir"].parent / ("native-test-" + Path(temp).name)
            try:
                registry.prepare("D10-M2", dest)
                altered = {gate: dict(rows) for gate, rows in registry.PINNED.items()}
                oracle_key = next(key for key in altered["D10-M2"] if key.endswith("receipt-verification-1/verify.py"))
                altered["D10-M2"][oracle_key] = "0" * 64
                with mock.patch.object(registry, "PINNED", altered), \
                     mock.patch.object(registry.subprocess, "run") as run:
                    with self.assertRaisesRegex(ValueError, "changed pinned input"):
                        registry.verify_prepared("D10-M2", dest, Path(temp) / "reports")
                    run.assert_not_called()
            finally:
                shutil.rmtree(dest, ignore_errors=True)

    def test_each_transitive_oracle_pin_refuses_before_execution(self):
        dependency_paths = {
            "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke4-verification-2/verify.py",
            "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke4-verification-2/oracle.py",
            "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke3-startup-verification-2/verify.py",
            "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-oracle-implementation-1/oracle.py",
            "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/receipt-verification-1/verify.py",
            "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/receipt-fault-verification-2/verify.py",
        }
        for dependency in sorted(dependency_paths):
            gate = next(g for g, pins in registry.PINNED.items() if dependency in pins)
            with self.subTest(dependency=dependency), tempfile.TemporaryDirectory() as temp:
                altered = {name: dict(rows) for name, rows in registry.PINNED.items()}
                altered[gate][dependency] = "0" * 64
                out = Path(temp) / "fresh"
                with mock.patch.object(registry, "PINNED", altered), \
                     mock.patch.object(registry.subprocess, "run") as run:
                    with self.assertRaisesRegex(ValueError, "changed pinned input"):
                        registry.verify_recorded(out, (gate,))
                    run.assert_not_called()
                self.assertFalse(out.exists())

    def test_blake3_oracle_sources_are_pinned_for_every_gate(self):
        paths = ("testbed/phase2/guest/d06_reconcile.py", "testbed/phase2/native/d06_hash.c",
                 "services/kargus-assess/include/blake3.h", "services/kargus-assess/include/blake3_impl.h",
                 "services/kargus-assess/src/crypto/blake3.c", "services/kargus-assess/src/crypto/blake3_dispatch.c",
                 "services/kargus-assess/src/crypto/blake3_portable.c")
        for gate, pins in registry.PINNED.items():
            for path in paths:
                with self.subTest(gate=gate, path=path):
                    self.assertEqual(pins.get(path), registry.sha(registry.ROOT / path))

    def test_changed_blake3_inputs_refuse_before_execution(self):
        for dependency in registry.ORACLE_HASH_INPUTS:
            for gate in registry.PROCEDURES:
                with self.subTest(dependency=dependency, gate=gate), tempfile.TemporaryDirectory() as temp:
                    altered = {name: dict(rows) for name, rows in registry.PINNED.items()}
                    altered[gate][dependency] = "0" * 64
                    out = Path(temp) / "fresh"
                    with mock.patch.object(registry, "PINNED", altered), mock.patch.object(registry.subprocess, "run") as run:
                        with self.assertRaisesRegex(ValueError, "changed pinned input"):
                            registry.verify_recorded(out, (gate,))
                        run.assert_not_called()
                    self.assertFalse(out.exists())

    def test_recorded_cli_propagates_failed_child_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "fresh"
            def failed_child(command, **kwargs):
                Path(command[command.index("--report") + 1]).write_text(json.dumps({"status": "FAIL"}))
                return SimpleNamespace(returncode=1, stdout="child verifier stdout failure", stderr="child verifier stderr failure")
            stream = io.StringIO()
            with mock.patch.object(registry.subprocess, "run", side_effect=failed_child), redirect_stdout(stream):
                exit_code = registry.main(["verify-recorded", str(out)])
            rendered = stream.getvalue()
            self.assertEqual(exit_code, 1)
            self.assertIn("NOT_PASS_RECORDED_NATIVE_PROCEDURES", rendered)
            self.assertIn("child verifier stdout failure", rendered)
            self.assertIn("child verifier stderr failure", rendered)
            recorded = json.loads((out / "verification.json").read_text())
            self.assertEqual(recorded["status"], "NOT_PASS_RECORDED_NATIVE_PROCEDURES")

    def test_fresh_verify_passes_exact_prepared_packet_to_oracle(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = registry.PROCEDURES["D10-M2"]["source_dir"].parent / ("native-test-" + Path(temp).name)
            out = Path(temp) / "reports"
            try:
                registry.prepare("D10-M2", dest)
                packet = {"input_pins": {str((dest / name).resolve()): registry.sha(dest / name)
                                         for name in ("host_receipts.py", "guest_stack.py", "host_support.py")}}
                (dest / "result.json").write_text(json.dumps(packet))
                def fake_run(command, **kwargs):
                    self.assertIn(str(dest / "result.json"), command)
                    report = {"status": "FAIL", "input_result_sha256": registry.sha(dest / "result.json"),
                              "checks": {}}
                    Path(command[command.index("--report") + 1]).write_text(json.dumps(report))
                    return SimpleNamespace(returncode=1, stdout="expected verifier refusal\n", stderr="")
                with mock.patch.object(registry.subprocess, "run", side_effect=fake_run):
                    result = registry.verify_prepared("D10-M2", dest, out)
                oracle_report = json.loads((out / "oracle-report.json").read_text())
                self.assertEqual(oracle_report["input_result_sha256"], registry.sha(dest / "result.json"))
                self.assertEqual(result["status"], "NOT_PASS_FRESH_PREPARED_PROCEDURE")
            finally:
                shutil.rmtree(dest, ignore_errors=True)

    def test_prepare_refuses_wrong_parent(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "sibling"):
                registry.prepare("D10-M2", Path(temp) / "prepared")

    def test_validation_rejects_missing_or_changed_pins(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for pins in registry.PINNED.values():
                for relative in pins:
                    src = registry.ROOT / relative
                    target = root / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(src.read_bytes())
            p = Path("docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/receipt-verification-1/verify.py")
            (root / p).unlink()
            with self.assertRaisesRegex(ValueError, "missing/empty"):
                registry.validate(root)

    def test_validation_rejects_changed_pinned_binding(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for pins in registry.PINNED.values():
                for relative in pins:
                    src = registry.ROOT / relative
                    target = root / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(src.read_bytes())
            p = next(iter(registry.PINNED["D10-M2"]))
            (root / p).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "changed pinned input"):
                registry.validate(root)

    def test_report_binding_must_be_actual_and_nonempty(self):
        p = registry.PROCEDURES["D10-M2"]
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "report.json"
            report.write_text(json.dumps({"status": "PASS", "input_result_sha256": registry.sha(p["packet"]),
                                          "checks": {"a_to_b": {"status": "PASS"},
                                                     "b_to_a": {"status": "PASS"}}}))
            with self.assertRaisesRegex(ValueError, "directional event/request"):
                registry.validate(reports={"D10-M2": report})

    def test_actual_d10_and_d11_oracles_reverify_frozen_packets(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "fresh"
            result = registry.verify_recorded(out, ("D10-M2", "D11-M2"))
            self.assertEqual(result["procedures"]["D10-M2"]["status"], "PASS")
            self.assertEqual(result["procedures"]["D11-M2"]["status"],
                             "PASS_SCOPED_DURABLE_LOST_ACK_DELIVERY")
            self.assertTrue((out / "verification.json").is_file())


if __name__ == "__main__":
    unittest.main()
