"""Build orchestration controls use fake tools; real BPF compilation is a separate Linux lane."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


MAKEFILE = Path(__file__).resolve().parents[1] / "Makefile"


class BuildContractTests(unittest.TestCase):
    def setUp(self):
        self.owned = tempfile.TemporaryDirectory(prefix="kargus-bpf-build-control-")
        self.root = Path(self.owned.name)
        self.source = self.root / "source"
        self.source.mkdir()
        shutil.copyfile(MAKEFILE, self.source / "Makefile")
        for directory in ["src", "include", "tests"]:
            (self.source / directory).mkdir()
        for name in ["kargus_lsm_exec", "kargus_xdp_filter"]:
            (self.source / "src" / (name + ".bpf.c")).write_text("int fixture;\n")
            (self.source / (name + ".bpf.o")).write_bytes(b"OLD_OBJECT")
            (self.source / "include" / (name + ".skel.h")).write_bytes(b"OLD_SKELETON")
        (self.source / "include/vmlinux.h").write_bytes(b"OLD_HEADER")
        self.btf = self.root / "kernel.btf"
        self.btf.write_bytes(b"owned synthetic BTF input")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls.jsonl"
        self.tool = self.bin / "fake-tool"
        self.tool.write_text("#!" + sys.executable + "\n" + '''import json,os,sys
from pathlib import Path
name=Path(sys.argv[0]).name;args=sys.argv[1:]
with Path(os.environ['CALL_LOG']).open('a') as log:log.write(json.dumps([name,args])+'\\n')
if name=='uname':
 print('Linux' if '-s' in args else 'aarch64');sys.exit(0)
if name=='clang':
 target=Path(args[args.index('-o')+1]);target.write_bytes(b'NEW_OBJECT')
 sys.exit(1 if os.environ.get('FAIL_COMPILE') or (os.environ.get('FAIL_SECOND_COMPILE') and target.name=='xdp.o') else 0)
if name=='llvm-strip':
 if os.environ.get('FAIL_STRIP') or (os.environ.get('FAIL_SECOND_STRIP') and Path(args[-1]).name=='xdp.o'):
  Path(args[-1]).write_bytes(b'CORRUPTED_STRIP_OUTPUT');sys.exit(1)
 sys.exit(0)
if name=='bpftool':
 if args[:2]==['btf','dump']:
  print('NEW_HEADER');sys.exit(1 if os.environ.get('FAIL_BTF') else 0)
 print('NEW_SKELETON');sys.exit(1 if os.environ.get('FAIL_SKELETON') or (os.environ.get('FAIL_SECOND_SKELETON') and 'xdp' in args[-1]) else 0)
sys.exit(3)
''')
        self.tool.chmod(0o755)
        for name in ["uname", "clang", "llvm-strip", "bpftool"]:
            (self.bin / name).symlink_to(self.tool.name)
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ.get("PATH", ""), CALL_LOG=str(self.log))

    def tearDown(self):
        self.owned.cleanup()

    def run_make(self, target="build-linux", extra=(), flags=None):
        env = self.env.copy()
        env.update(flags or {})
        return subprocess.run(
            ["make", target, "BTF_FILE=" + str(self.btf), *extra],
            cwd=self.source, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=15, check=False,
        )

    def assert_old_objects(self):
        for name in ["kargus_lsm_exec", "kargus_xdp_filter"]:
            self.assertEqual((self.source / (name + ".bpf.o")).read_bytes(), b"OLD_OBJECT")

    def test_build_flags_keep_bpf_target_and_warning_errors_when_optimization_changes(self):
        result = self.run_make(extra=("CFLAGS=-O0",))
        self.assertEqual(result.returncode, 0, result.stdout)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        compilers = [args for name, args in calls if name == "clang"]
        self.assertEqual(len(compilers), 2)
        for args in compilers:
            for flag in ["-Wall", "-Wextra", "-Werror", "-target", "bpf"]:
                self.assertIn(flag, args)

    def test_output_directory_does_not_overwrite_default_artifacts(self):
        output = self.root / "separate"
        result = self.run_make(extra=("BUILD_DIR=" + str(output),))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assert_old_objects()
        self.assertEqual((output / "kargus_lsm_exec.bpf.o").read_bytes(), b"NEW_OBJECT")
        self.assertEqual((output / "include/vmlinux.h").read_bytes(), b"NEW_HEADER\n")

    def test_failed_compile_preserves_previously_published_objects(self):
        result = self.run_make(flags={"FAIL_COMPILE": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assert_old_objects()

    def test_failed_strip_preserves_previously_published_objects(self):
        result = self.run_make(flags={"FAIL_STRIP": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assert_old_objects()

    def test_second_object_failures_do_not_publish_the_first_object(self):
        for failure in ("FAIL_SECOND_COMPILE", "FAIL_SECOND_STRIP"):
            with self.subTest(failure=failure):
                result = self.run_make(flags={failure: "1"})
                self.assertNotEqual(result.returncode, 0)
                self.assert_old_objects()
                self.assertEqual(list(self.source.glob(".objects.*")), [])

    def test_failed_btf_generation_preserves_previous_header(self):
        result = self.run_make("vmlinux", flags={"FAIL_BTF": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.source / "include/vmlinux.h").read_bytes(), b"OLD_HEADER")

    def test_missing_btf_cannot_reuse_an_old_header_as_success(self):
        self.btf.unlink()
        result = self.run_make()
        self.assertNotEqual(result.returncode, 0)
        self.assert_old_objects()

    def test_failed_skeleton_generation_preserves_previous_skeletons(self):
        result = self.run_make("skeleton", flags={"FAIL_SKELETON": "1"})
        self.assertNotEqual(result.returncode, 0)
        for name in ["kargus_lsm_exec", "kargus_xdp_filter"]:
            self.assertEqual((self.source / "include" / (name + ".skel.h")).read_bytes(), b"OLD_SKELETON")

    def test_second_skeleton_failure_does_not_publish_the_first_header(self):
        result = self.run_make("skeleton", flags={"FAIL_SECOND_SKELETON": "1"})
        self.assertNotEqual(result.returncode, 0)
        for name in ["kargus_lsm_exec", "kargus_xdp_filter"]:
            self.assertEqual((self.source / "include" / (name + ".skel.h")).read_bytes(), b"OLD_SKELETON")
        self.assertEqual(list((self.source / "include").glob(".skeletons.*")), [])

    def test_clean_does_not_remove_unrelated_object_files(self):
        unrelated = self.source / "user-object.o"
        unrelated.write_bytes(b"UNRELATED_WORK")
        result = self.run_make("clean")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(unrelated.is_file(), "clean removed unrelated user work")
        self.assertEqual(unrelated.read_bytes(), b"UNRELATED_WORK")

    def test_build_all_separates_architecture_directories(self):
        result = self.run_make("build-all")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue((self.source / "x86_64" / "kargus_lsm_exec.bpf.o").exists())
        self.assertTrue((self.source / "arm64" / "kargus_lsm_exec.bpf.o").exists())
        self.assertTrue((self.source / "x86_64" / "kargus_xdp_filter.bpf.o").exists())
        self.assertTrue((self.source / "arm64" / "kargus_xdp_filter.bpf.o").exists())

