# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Host-only readiness and manifest tests for the D08/M3 offline ARM64 build runner."""
from __future__ import annotations

import importlib.util
import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from testbed.phase2.guest import d08_test_d2_032_basis as basis


ROOT = Path(__file__).resolve().parents[3]
HOST_BUILD_PATH = ROOT / "phase2-vm/runs/d08-test-d2-032-helper-build-runner-1/host_build.py"
CONSOLIDATED_HOST_BUILD_PATH = ROOT / "phase2-vm/runs/m3-consolidated-linux-build-1/host_build.py"


def _load_host_build(path: Path = HOST_BUILD_PATH, name: str = "d08_helper_host_build"):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestD08HelperBuildRunner(unittest.TestCase):
    def test_prepare_only_validates_inputs_and_task_vm_readiness_without_running_vm(self):
        host_build = _load_host_build()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = host_build.main([])
        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "PREPARED_ONLY")
        self.assertEqual(payload["vm_readiness"]["vm_process_query"], "NOT_RUN")
        self.assertEqual(
            payload["inputs"]["source_archive_sha256"],
            "4a603867a28858ce4492525a69474284b5312f467f0b3ef0a9314ffed3042b17",
        )
        self.assertEqual(
            payload["inputs"]["cargo_seed_sha256"],
            "c60050be7345c1aede7536e18e3e8daee84835dd432eb3c193ccbf3c6fc98134",
        )
        for vm in ("kargus-vm", "kargus-demo"):
            self.assertEqual(
                payload["vm_readiness"]["configs"][vm]["sha256"],
                host_build.EXPECTED_PROFILE_SHA256,
            )
        self.assertIn("--activate", payload["authorization"]["command"])

    def test_check_task_vm_readiness_fails_closed_on_symlinked_config(self):
        host_build = _load_host_build()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            vm_root = root / "phase2-vm"
            (vm_root / "tmp").mkdir(parents=True)
            for vm in ("kargus-vm", "kargus-demo"):
                (vm_root / "lima" / vm).mkdir(parents=True)
                (vm_root / "lima" / vm / "lima.yaml").write_text("{}\n")
            (vm_root / "lima/kargus-vm/lima.yaml").unlink()
            outside = root / "outside.yaml"
            outside.write_text("{}\n")
            (vm_root / "lima/kargus-vm/lima.yaml").symlink_to(outside)
            with self.assertRaisesRegex(RuntimeError, "missing, symlinked, or hardlinked"):
                host_build.check_task_vm_readiness(root=root)

    def test_guest_manifest_schema_matches_basis_encoder_artifact_checker(self):
        host_build = _load_host_build()
        elf = bytearray(64)
        elf[:8] = b"\x7fELF\x02\x01\x01\x00"
        struct.pack_into("<HHI", elf, 16, 3, 183, 1)
        struct.pack_into("<H", elf, 52, 64)
        manifest = json.dumps({
            "schema": "kargus.d08.basis-encoder.v1",
            "binary": "d17_prepare_basis",
            "target": "aarch64-unknown-linux-gnu",
            "sha256": basis._digest(bytes(elf)),
            "bytes": len(elf),
            "source_archive_sha256": host_build.INPUT_PINS["source.tar"],
        }).encode()
        checked = basis.check_encoder_artifact(bytes(elf), manifest, basis._digest(manifest))
        self.assertEqual(checked, basis._digest(bytes(elf)))

    def test_consolidated_m3_build_prepare_only_and_merge_exports(self):
        import hashlib
        import tarfile

        mod = _load_host_build(CONSOLIDATED_HOST_BUILD_PATH, "m3_consolidated_host_build")
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = mod.main([])
        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "PREPARED_ONLY")
        self.assertEqual(payload["vm_readiness"]["vm_process_query"], "NOT_RUN")
        self.assertEqual(set(payload["inputs"]["targets_covered"]), set(mod.EXPECTED_TARGETS))
        self.assertEqual(
            payload["inputs"]["cargo_seed_sha256"],
            "c60050be7345c1aede7536e18e3e8daee84835dd432eb3c193ccbf3c6fc98134",
        )
        for vm in ("kargus-vm", "kargus-demo"):
            self.assertEqual(
                payload["vm_readiness"]["configs"][vm]["sha256"],
                mod.EXPECTED_PROFILE_SHA256,
            )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            vm_targets = [t for t in mod.EXPECTED_TARGETS if t != "probe.o"]
            vm_files = {}
            with tarfile.open(root / "vm.tar", "w", format=tarfile.USTAR_FORMAT) as tf:
                for t in vm_targets:
                    raw = f"elf-{t}".encode()
                    info = tarfile.TarInfo(t)
                    info.size = len(raw)
                    info.mode = 0o755
                    tf.addfile(info, io.BytesIO(raw))
                    vm_files[t] = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "mode": 0o755}
            (root / "vm.json").write_text(json.dumps({
                "archive_sha256": mod.sha256_file(root / "vm.tar"),
                "files": vm_files,
            }))
            bpf_raw = b"bpf-probe"
            with tarfile.open(root / "bpf.tar", "w", format=tarfile.USTAR_FORMAT) as tf:
                info = tarfile.TarInfo("probe.o")
                info.size = len(bpf_raw)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(bpf_raw))
            (root / "bpf.json").write_text(json.dumps({
                "archive_sha256": mod.sha256_file(root / "bpf.tar"),
                "btf_vmlinux_sha256": "a" * 64,
                "files": {"probe.o": {"sha256": hashlib.sha256(bpf_raw).hexdigest(), "bytes": len(bpf_raw), "mode": 0o644}},
            }))
            out_dir = root / "merged"
            out_dir.mkdir()
            merged = mod._merge_exports(root / "vm.tar", root / "vm.json", root / "bpf.tar", root / "bpf.json", out_dir, "b" * 64)
            self.assertEqual(set(merged["files"]), set(mod.EXPECTED_TARGETS))
            self.assertTrue((out_dir / "artifacts.tar").is_file())
            self.assertTrue((out_dir / "artifacts.json").is_file())


if __name__ == "__main__":
    unittest.main()