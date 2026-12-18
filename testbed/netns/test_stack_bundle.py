"""Host-only S2 source/archive/provenance oracles; no build is executed."""
import copy
from contextlib import contextmanager
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from contextlib import ExitStack
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('stack_bundle', HERE / 'stack_bundle.py')
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)
ADAPTER = HERE.parents[1] / 'docs/project-state/demo-phase-2-2026-11-02/execution/D04-M1/source-s2-1/build_adapter.py'


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d04-bundle-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / 'repo'
        self.root.mkdir()
        for name in ('crates', 'services/kargus-assess', 'kernel/bpf', 'contracts', 'proto',
                     'tests', 'testbed', 'tools', 'deploy',
                     'Display_unit/backend/guest', 'Display_unit/backend/native'):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        self.write('Cargo.toml', '[workspace]\nmembers=["crates/a","testbed/chaos","tools/oracle"]\n')
        self.write('Cargo.lock', 'version = 3\n')
        self.write('rust-toolchain.toml', '[toolchain]\nchannel="1.94.1"\n')
        for name in ('crates/a', 'testbed/chaos', 'tools/oracle', 'vendor/dep'):
            text = '[package]\nname="' + name.replace('/', '-') + '"\nversion="0.1.0"\n'
            if name == 'crates/a':
                text += '[dependencies]\ndep={path="../../vendor/dep"}\n'
            self.write(name + '/Cargo.toml', text)
            self.write(name + '/src/lib.rs', 'pub fn marker() {}\n')
        self.write('crates/a/build.rs', 'fn main(){println!("cargo:rerun-if-changed=../../proto/event.proto");}\n')
        self.write('proto/event.proto', 'syntax="proto3";\n')
        self.write('services/kargus-assess/CMakeLists.txt', 'add_executable(sample src/main.cpp)\n')
        self.write('services/kargus-assess/src/main.cpp', 'int main(){return 0;}\n')
        self.write('kernel/bpf/Makefile', 'build-linux:\n\tfalse\n')
        self.write('kernel/bpf/src/probe.bpf.c', 'int sample;\n')
        self.write('deploy/systemd/sample.service', '[Service]\nUser=unprivileged\n')
        self.write('testbed/netns/sample.py', '# source, not a process\n')
        self.write('Display_unit/backend/guest/prepare.sh', '# historical build selection only\n')
        self.write('Display_unit/backend/native/explain.cpp', 'int explain;\n')
        self.write('docs/project-state/demo-phase-2-2026-11-02/execution/D04-M1/source-s2-1/build_adapter.py', '# pinned adapter source\n')

    def write(self, path, data):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data.encode() if isinstance(data, str) else data)
        return target

    def test_complete_dirty_workspace_path_closure_and_large_file_are_pinned(self):
        large = b'x' * (4 * 1024**2 + 1)
        self.write('crates/a/src/large.dat', large)
        manifest = bundle.inventory(self.root)
        self.assertEqual(manifest['workspace_members'], ['crates/a', 'testbed/chaos', 'tools/oracle'])
        self.assertEqual(manifest['cargo_packages'], ['crates/a', 'testbed/chaos', 'tools/oracle', 'vendor/dep'])
        files = {e['source_path']: e for e in manifest['files']}
        self.assertEqual(files['crates/a/src/large.dat']['bytes'], 4194305)
        self.assertEqual(files['crates/a/src/large.dat']['sha256'], hashlib.sha256(large).hexdigest())
        large_archive = self.base / 'large.tar'
        bundle.write_bundle(self.root, large_archive, manifest)
        with tarfile.open(large_archive, 'r:') as archive:
            self.assertEqual(archive.extractfile('crates/a/src/large.dat').read(), large)
        for name in ('crates/a/build.rs', 'proto/event.proto', 'vendor/dep/src/lib.rs',
                     'deploy/systemd/sample.service', 'testbed/netns/sample.py'):
            self.assertIn(name, files)
        before = bundle.manifest_digest(manifest)
        self.write('vendor/dep/src/lib.rs', 'pub fn current_dirty_bytes() {}\n')
        self.assertNotEqual(bundle.manifest_digest(bundle.inventory(self.root)), before)

    def test_deterministic_tar_and_readback_have_independent_file_header_hash_oracles(self):
        manifest = bundle.inventory(self.root)
        digest = bundle.manifest_digest(manifest)
        first, second = self.base / 'one.tar', self.base / 'two.tar'
        bundle.write_bundle(self.root, first, manifest)
        bundle.write_bundle(self.root, second, manifest)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        expected = {entry['archive_path']: entry for entry in manifest['files']}
        with tarfile.open(first, 'r:') as archive:
            members = archive.getmembers()
            self.assertEqual([member.name for member in members], sorted(expected))
            for member in members:
                self.assertTrue(member.isfile())
                self.assertEqual((member.uid, member.gid, member.mtime), (0, 0, 0))
                self.assertEqual((member.uname, member.gname), ('', ''))
                payload = archive.extractfile(member).read()
                self.assertEqual(payload, (self.root / member.name).read_bytes())
                self.assertEqual(hashlib.sha256(payload).hexdigest(), expected[member.name]['sha256'])
        self.assertEqual(bundle.verify_archive(first, manifest, digest)['status'], 'ARCHIVE_MATCH_ONLY')
        readback = self.base / 'readback'
        result = bundle.extract_bundle(first, readback, manifest, digest)
        self.assertEqual(result['status'], 'HOST_READBACK_MATCH_ONLY')
        self.assertEqual(result['guest_readback'], 'NOT_RUN')
        self.assertEqual(len(result['files']), len(expected))
        self.assertEqual(bundle.verify_readback(readback, manifest, digest), result)

    def test_manifest_omission_source_mutation_and_untrusted_digest_are_refused(self):
        manifest = bundle.inventory(self.root)
        omitted = copy.deepcopy(manifest)
        omitted['files'] = [e for e in omitted['files'] if not e['source_path'].endswith('src/lib.rs')]
        omitted['total_bytes'] = sum(e['bytes'] for e in omitted['files'])
        with self.assertRaises(bundle.Refusal):
            bundle.verify_source(self.root, omitted)
        self.write('crates/a/src/lib.rs', 'changed after input freeze')
        with self.assertRaises(bundle.Refusal):
            bundle.write_bundle(self.root, self.base / 'must-not-exist.tar', manifest)
        self.assertFalse((self.base / 'must-not-exist.tar').exists())
        manifest = bundle.inventory(self.root)
        archive = self.base / 'valid.tar'
        bundle.write_bundle(self.root, archive, manifest)
        with self.assertRaises(bundle.Refusal):
            bundle.verify_archive(archive, manifest, '0' * 64)

    def test_explicit_exclusions_do_not_hide_required_compiler_inputs(self):
        self.write('crates/a/target/cache.bin', b'cache')
        self.write('crates/a/private.key', b'private bytes must not be read')
        manifest = bundle.inventory(self.root)
        excluded = {e['path'] for e in manifest['exclusions']}
        self.assertIn('crates/a/target', excluded)
        self.assertIn('crates/a/private.key', excluded)
        self.write('crates/a/src/lib.rs', 'const BYTES: &[u8] = include_bytes!("../private.key");\n')
        with self.assertRaises(bundle.Refusal):
            bundle.inventory(self.root)

    def test_missing_symlink_escape_hardlink_and_oversize_inputs_refuse(self):
        for change in ('missing', 'symlink', 'parent_symlink', 'escape', 'hardlink', 'oversize'):
            with self.subTest(change=change):
                if change == 'missing':
                    path = self.root / 'proto/event.proto'
                    before = path.read_bytes()
                    path.unlink()
                    self.addCleanup(path.write_bytes, before)
                elif change == 'symlink':
                    path = self.root / 'crates/a/src/link.rs'
                    path.symlink_to(self.root / 'Cargo.toml')
                    self.addCleanup(path.unlink)
                elif change == 'parent_symlink':
                    path = self.base / 'link-root'
                    path.symlink_to(self.root, target_is_directory=True)
                    with self.assertRaises((bundle.Refusal, OSError)):
                        bundle.inventory(path)
                    continue
                elif change == 'escape':
                    path = self.root / 'crates/a/Cargo.toml'
                    before = path.read_bytes()
                    path.write_text('[package]\nname="a"\nversion="0.1.0"\n[dependencies]\nbad={path="../../../outside"}\n')
                    self.addCleanup(path.write_bytes, before)
                elif change == 'hardlink':
                    path = self.root / 'crates/a/src/link.rs'
                    os.link(self.root / 'Cargo.toml', path)
                    self.addCleanup(path.unlink)
                else:
                    path = self.root / 'crates/a/src/huge.dat'
                    with path.open('wb') as output:
                        output.truncate(32 * 1024**2 + 1)
                    self.addCleanup(path.unlink)
                with self.assertRaises((bundle.Refusal, OSError)):
                    bundle.inventory(self.root)
                # Restore per-subcase immediately, keeping an independent valid control.
                if change in ('missing', 'escape'):
                    path.write_bytes(before)
                else:
                    path.unlink()
                self._cleanups.pop()
                bundle.inventory(self.root)

    def test_hostile_archives_refuse_before_any_extraction(self):
        manifest = bundle.inventory(self.root)
        digest = bundle.manifest_digest(manifest)
        valid = self.base / 'valid.tar'
        bundle.write_bundle(self.root, valid, manifest)
        original = valid.read_bytes()
        sentinel = self.base / 'outside'
        sentinel.write_bytes(b'preserve')
        for kind in ('truncated', 'trailer', 'content', 'duplicate', 'omission', 'extra',
                     'traversal', 'absolute', 'symlink', 'hardlink', 'device', 'metadata'):
            with self.subTest(kind=kind):
                if kind == 'truncated':
                    raw = original[:-1]
                elif kind == 'trailer':
                    raw = original + b'UNTRUSTED'
                elif kind == 'content':
                    raw = bytearray(original)
                    raw[512] ^= 1
                    raw = bytes(raw)
                else:
                    output = io.BytesIO()
                    with tarfile.open(fileobj=io.BytesIO(original), mode='r:') as source:
                        members = source.getmembers()
                        with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as target:
                            for index, member in enumerate(members):
                                if kind == 'omission' and index == 0:
                                    continue
                                payload = source.extractfile(member).read()
                                if index == 0:
                                    if kind == 'traversal':
                                        member.name = '../outside'
                                    elif kind == 'absolute':
                                        member.name = str(sentinel)
                                    elif kind in ('symlink', 'hardlink', 'device'):
                                        member.type = {'symlink': tarfile.SYMTYPE, 'hardlink': tarfile.LNKTYPE,
                                                       'device': tarfile.CHRTYPE}[kind]
                                        member.linkname, member.size = str(sentinel), 0
                                    elif kind == 'metadata':
                                        member.uid = 123
                                target.addfile(member, io.BytesIO(payload) if member.isfile() else None)
                            if kind == 'duplicate':
                                target.addfile(members[-1], io.BytesIO(source.extractfile(members[-1]).read()))
                            elif kind == 'extra':
                                extra = tarfile.TarInfo('unexpected')
                                extra.size = 1
                                target.addfile(extra, io.BytesIO(b'x'))
                    raw = output.getvalue()
                hostile = self.base / (kind + '.tar')
                hostile.write_bytes(raw)
                destination = self.base / ('extract-' + kind)
                with self.assertRaises(bundle.Refusal):
                    bundle.extract_bundle(hostile, destination, manifest, digest)
                self.assertFalse(destination.exists())
                self.assertEqual(sentinel.read_bytes(), b'preserve')

    def test_collision_and_readback_changes_preserve_existing_paths(self):
        manifest = bundle.inventory(self.root)
        digest = bundle.manifest_digest(manifest)
        archive = self.base / 'valid.tar'
        bundle.write_bundle(self.root, archive, manifest)
        before = archive.read_bytes()
        with self.assertRaises(FileExistsError):
            bundle.write_bundle(self.root, archive, manifest)
        self.assertEqual(archive.read_bytes(), before)
        collision = self.base / 'collision'
        collision.mkdir()
        sentinel = collision / 'sentinel'
        sentinel.write_bytes(b'untouched')
        with self.assertRaises(FileExistsError):
            bundle.extract_bundle(archive, collision, manifest, digest)
        self.assertEqual(sentinel.read_bytes(), b'untouched')
        link = self.base / 'alias'
        link.symlink_to(collision, target_is_directory=True)
        with self.assertRaises(OSError):
            bundle.extract_bundle(archive, link / 'must-not-exist', manifest, digest)
        self.assertFalse((collision / 'must-not-exist').exists())
        readback = self.base / 'readback'
        bundle.extract_bundle(archive, readback, manifest, digest)
        path = readback / 'Cargo.lock'
        original = path.read_bytes()
        for kind in ('mutation', 'omission', 'extra', 'mode', 'symlink'):
            with self.subTest(kind=kind):
                if kind == 'mutation':
                    path.write_bytes(b'wrong')
                elif kind in ('omission', 'symlink'):
                    path.unlink()
                    if kind == 'symlink':
                        path.symlink_to(sentinel)
                elif kind == 'extra':
                    (readback / 'unexpected').mkdir()
                else:
                    path.chmod(0o755)
                with self.assertRaises((bundle.Refusal, OSError)):
                    bundle.verify_readback(readback, manifest, digest)
                if kind in ('omission', 'symlink'):
                    if path.is_symlink():
                        path.unlink()
                    path.write_bytes(original)
                elif kind == 'extra':
                    (readback / 'unexpected').rmdir()
                else:
                    path.write_bytes(original)
                    path.chmod(0o644)
                bundle.verify_readback(readback, manifest, digest)

    @unittest.skipUnless(ADAPTER.is_file(), "Internal phase-2 build_adapter.py omitted from public export")
    def test_adapter_is_pure_bounded_and_cannot_promote_declared_receipts(self):
        spec = importlib.util.spec_from_file_location('d04_build_adapter', ADAPTER)
        adapter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(adapter)
        manifest = bundle.inventory(self.root)
        digest = bundle.manifest_digest(manifest)
        request = {'manifest': manifest, 'manifest_sha256': digest, 'run_id': 'a' * 32}
        with ExitStack() as sentinels:
            for owner, name in ((subprocess, 'Popen'), (subprocess, 'run'), (os, 'system'),
                                (socket, 'socket'), (os, 'open'), (Path, 'write_bytes'),
                                (Path, 'write_text'), (os, 'mkdir')):
                sentinels.enter_context(mock.patch.object(owner, name, side_effect=AssertionError('side effect')))
            recipe = adapter.plan(request)
            self.assertEqual(recipe['status'], 'SOURCE_RECIPE_ONLY')
            self.assertEqual(recipe['native_build'], 'NOT_RUN')
            self.assertEqual(recipe['manifest_sha256'], digest)
            rust, configure, cpp, bpf = recipe['steps']
            self.assertEqual(rust['argv'][1:6], ['+1.94.1', 'build', '--offline', '--locked', '--jobs=2'])
            self.assertIn('-DKARGUS_CRYPTO_LIB=' + recipe['output_root'] + '/cargo/debug/libkargus_crypto.a', configure['argv'])
            self.assertIn('BTF_FILE=/sys/kernel/btf/vmlinux', bpf['argv'])
            self.assertIn('INCLUDES=-I' + recipe['output_root'] + '/bpf/include -Iinclude', bpf['argv'])
            self.assertEqual(cpp['argv'][-2:], ['-j', '2'])
            self.assertEqual(recipe['environment']['RUSTUP_AUTO_INSTALL'], '0')
            self.assertEqual(recipe['environment']['CARGO_NET_OFFLINE'], 'true')
            receipt = adapter.receipt_template(recipe)
            self.assertEqual(adapter.validate_receipt(recipe, receipt), receipt)
            for field in receipt['observations']:
                changed = copy.deepcopy(receipt)
                changed['observations'][field] = 'PASS'
                with self.assertRaises(adapter.Refusal):
                    adapter.validate_receipt(recipe, changed)
            encoded = adapter.respond(json.dumps(request).encode())
            self.assertLessEqual(len(encoded), adapter.MAX_RESPONSE_BYTES)
            self.assertEqual(json.loads(encoded)['recipe'], recipe)
            for raw in (b'{', b'{"manifest":1,"manifest":2}', b'[]',
                        b'x' * (adapter.MAX_REQUEST_BYTES + 1), b'{"value":NaN}'):
                with self.assertRaises(adapter.Refusal):
                    adapter.respond(raw)
            with mock.patch.object(adapter, 'MAX_RESPONSE_BYTES', 1), self.assertRaises(adapter.Refusal):
                adapter.respond(json.dumps(request).encode())
            for run_id in ('../escape', '', 'A' * 32, 'b' * 33):
                with self.assertRaises(adapter.Refusal):
                    adapter.plan(dict(request, run_id=run_id))
            with self.assertRaises(adapter.Refusal):
                adapter.plan(dict(request, executor='run'))
            with self.assertRaises(adapter.Refusal):
                adapter.plan(dict(request, manifest_sha256='0' * 64))

    @unittest.skipUnless(ADAPTER.is_file(), "Internal phase-2 build_adapter.py omitted from public export")
    def test_adapter_cli_refusals_emit_zero_stdout_and_bounded_codes(self):
        manifest = bundle.inventory(self.root)
        request = {'manifest': manifest, 'manifest_sha256': bundle.manifest_digest(manifest),
                   'run_id': 'b' * 32}
        for raw, expected in ((json.dumps(request).encode(), 0), (b'{', 2),
                              (b'x' * (2 * 1024**2 + 4097), 2),
                              (json.dumps(dict(request, run_id='../escape')).encode(), 2)):
            result = subprocess.run([sys.executable, '-B', str(ADAPTER)], input=raw,
                                    capture_output=True, timeout=10,
                                    env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
            self.assertEqual(result.returncode, expected)
            if expected:
                self.assertEqual(result.stdout, b'')
                self.assertIn(result.stderr, (b'INVALID_INPUT\n', b'RESOURCE_LIMIT\n'))
            else:
                self.assertEqual(result.stderr, b'')
                self.assertEqual(json.loads(result.stdout)['recipe']['native_build'], 'NOT_RUN')

    def test_manifest_schema_inherited_paths_and_resource_bounds(self):
        cargo = self.root / 'Cargo.toml'
        cargo.write_text(cargo.read_text() + '[workspace.dependencies]\ndep={path="vendor/dep"}\n')
        self.write('testbed/chaos/Cargo.toml', '[package]\nname="chaos"\nversion="0.1.0"\n'
                   '[target."cfg(unix)".build-dependencies]\ndep={workspace=true}\n')
        manifest = bundle.inventory(self.root)
        self.assertIn(['testbed/chaos', 'dep', 'vendor/dep'], manifest['path_edges'])
        digest = bundle.manifest_digest(manifest)
        bundle.validate_manifest(manifest, digest)
        for kind in ('unknown', 'duplicate', 'mode', 'traversal', 'oversize', 'qualification'):
            changed = copy.deepcopy(manifest)
            if kind == 'unknown':
                changed['executor'] = 'native'
            elif kind == 'duplicate':
                changed['files'].append(changed['files'][0])
            elif kind == 'mode':
                changed['files'][0]['mode'] = 0o4755
            elif kind == 'traversal':
                changed['files'][0]['source_path'] = '../escape'
            elif kind == 'oversize':
                changed['files'][0]['bytes'] = 32 * 1024**2 + 1
            else:
                changed['native_build'] = 'PASS'
            with self.subTest(kind=kind), self.assertRaises(bundle.Refusal):
                bundle.validate_manifest(changed, bundle.manifest_digest(changed))
        with mock.patch.object(bundle, 'MAX_TOTAL_BYTES', 1), self.assertRaises(bundle.Refusal):
            bundle.inventory(self.root)
        with mock.patch.object(bundle, 'MAX_FILES', 1), self.assertRaises(bundle.Refusal):
            bundle.inventory(self.root)
        real_scandir = os.scandir
        @contextmanager
        def bounded_directory(fd):
            with real_scandir(fd) as entries:
                def stream():
                    for index, entry in enumerate(entries):
                        if index > 1:
                            raise AssertionError('enumerated beyond refusal bound')
                        yield entry
                yield stream()
        with mock.patch.object(bundle, 'MAX_FILES', 1), mock.patch.object(os, 'scandir', bounded_directory):
            with self.assertRaises(bundle.Refusal):
                bundle.inventory(self.root)
        with mock.patch.object(bundle, 'MAX_ARCHIVE_BYTES', 1), self.assertRaises(bundle.Refusal):
            bundle.write_bundle(self.root, self.base / 'oversize.tar', manifest)
        self.assertFalse((self.base / 'oversize.tar').exists())

    def test_unrepresentable_ustar_path_refuses_without_archive_output(self):
        self.write('crates/a/src/' + 'x' * 110, 'bounded path with an overlong USTAR leaf')
        manifest = bundle.inventory(self.root)
        output = self.base / 'must-not-exist.tar'
        with self.assertRaises(bundle.Refusal):
            bundle.write_bundle(self.root, output, manifest)
        self.assertFalse(output.exists())


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.fixture = BundleTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.base = self.fixture.root, self.fixture.base

    def archive(self):
        manifest = bundle.inventory(self.root)
        output = self.base / 'source.tar'
        bundle.write_bundle(self.root, output, manifest)
        return manifest, output, bundle.manifest_digest(manifest)

    def test_declared_evidence_module_and_children_reach_the_archive(self):
        self.fixture.write('crates/a/src/lib.rs', 'pub mod evidence;\n')
        self.fixture.write('crates/a/src/evidence/mod.rs', 'pub mod framing;\n')
        self.fixture.write('crates/a/src/evidence/framing.rs', 'pub fn frame() {}\n')
        self.fixture.write('testbed/results/evidence/old.json', 'historical output')
        self.fixture.write('crates/a/src/evidence/private.key', 'excluded credential name')
        self.fixture.write('crates/a/target/cache.bin', 'excluded cache')
        manifest, output, _ = self.archive()
        with tarfile.open(output, 'r:') as archive:
            # Expected paths follow real Rust declarations, independently of
            # the inventory/exclusion implementation.
            for path in ('crates/a/src/lib.rs', 'crates/a/src/evidence/mod.rs',
                         'crates/a/src/evidence/framing.rs'):
                self.assertEqual(archive.extractfile(path).read(), (self.root / path).read_bytes())
            self.assertNotIn('crates/a/src/evidence/private.key', archive.getnames())
            self.assertNotIn('testbed/results/evidence/old.json', archive.getnames())
        self.assertIn('crates/a/target', {entry['path'] for entry in manifest['exclusions']})

    def test_replaced_root_refuses_before_writing_foreign_members(self):
        manifest, archive, digest = self.archive()
        destination, parked, foreign = self.base / 'landing', self.base / 'parked', self.base / 'foreign'
        foreign.mkdir(mode=0o700)
        (foreign / 'sentinel').write_bytes(b'PRESERVE')
        foreign_identity = (foreign.stat().st_dev, foreign.stat().st_ino)
        real_open = os.open
        fired = False
        def replace(path, flags, *args, **kwargs):
            nonlocal fired
            if path == destination.name and flags & os.O_DIRECTORY and kwargs.get('dir_fd') is not None and not fired:
                fired = True
                destination.rename(parked)
                foreign.rename(destination)
            return real_open(path, flags, *args, **kwargs)
        with mock.patch.object(os, 'open', side_effect=replace):
            with self.assertRaises((bundle.Refusal, OSError)):
                bundle.extract_bundle(archive, destination, manifest, digest)
        self.assertTrue(fired)
        self.assertEqual((destination.stat().st_dev, destination.stat().st_ino), foreign_identity)
        self.assertEqual(sorted(p.name for p in destination.iterdir()), ['sentinel'])
        self.assertEqual((destination / 'sentinel').read_bytes(), b'PRESERVE')
        self.assertEqual(list(parked.iterdir()), [])

    def test_unprotected_parent_refuses_before_creating_destination(self):
        manifest, archive, digest = self.archive()
        parent = self.base / 'unprotected'
        parent.mkdir()
        for mode in (0o777, 0o770):
            with self.subTest(mode=oct(mode)):
                parent.chmod(mode)
                destination = parent / 'must-not-exist'
                with self.assertRaises(bundle.Refusal):
                    bundle.extract_bundle(archive, destination, manifest, digest)
                self.assertFalse(destination.exists())
        parent.chmod(0o700)
        self.assertEqual(bundle.extract_bundle(archive, parent / 'positive', manifest, digest)['status'],
                         'HOST_READBACK_MATCH_ONLY')

    def test_exact_source_archive_and_readback_modes(self):
        executable = self.fixture.write('crates/a/src/executable.sh', '#!/bin/sh\nexit 0\n')
        executable.chmod(0o755)
        manifest, archive, digest = self.archive()
        destination = self.base / 'readback'
        bundle.extract_bundle(archive, destination, manifest, digest)
        for entry in manifest['files']:
            self.assertEqual(stat.S_IMODE((destination / entry['archive_path']).stat().st_mode), entry['mode'])
        source = self.root / 'Cargo.lock'
        target = destination / 'Cargo.lock'
        for mode in (0o600, 0o664, 0o666, 0o744, 0o4755, 0o2644, 0o1644):
            with self.subTest(mode=oct(mode)):
                target.chmod(mode)
                if stat.S_IMODE(target.stat().st_mode) != 0o644:
                    with self.assertRaises(bundle.Refusal):
                        bundle.verify_readback(destination, manifest, digest)
                else:
                    bundle.verify_readback(destination, manifest, digest)
                target.chmod(0o644)
                source.chmod(mode)
                observed = stat.S_IMODE(source.stat().st_mode)
                if observed & 0o7000:
                    with self.assertRaises(bundle.Refusal):
                        bundle.inventory(self.root)
                else:
                    current = bundle.inventory(self.root)
                    self.assertEqual(next(e['source_mode'] for e in current['files'] if e['source_path'] == 'Cargo.lock'), observed)
                if observed != 0o644:
                    with self.assertRaises(bundle.Refusal):
                        bundle.verify_source(self.root, manifest)
                else:
                    bundle.verify_source(self.root, manifest)
                source.chmod(0o644)
        executable.chmod(0o775)
        changed = bundle.inventory(self.root)
        declared = next(e for e in changed['files'] if e['source_path'] == 'crates/a/src/executable.sh')
        self.assertEqual((declared['source_mode'], declared['mode']), (0o775, 0o755))
        with self.assertRaises(bundle.Refusal):
            bundle.verify_source(self.root, manifest)
        executable.chmod(0o755)
        bundle.verify_source(self.root, manifest)
        bundle.verify_readback(destination, manifest, digest)
        # Some hosts clear set-ID at chmod. Inject those observed stat bits at
        # the OS boundary as a separate synthetic check, never Linux evidence.
        real_fstat = os.fstat
        for special in (0o4000, 0o2000):
            def observed_stat(fd):
                info = real_fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    return info
                values = {name: getattr(info, name) for name in ('st_mode', 'st_nlink', 'st_size',
                          'st_dev', 'st_ino', 'st_mtime_ns', 'st_ctime_ns')}
                values['st_mode'] |= special
                return SimpleNamespace(**values)
            with self.subTest(observed_special=oct(special)), mock.patch.object(os, 'fstat', side_effect=observed_stat):
                with self.assertRaises(bundle.Refusal):
                    bundle.inventory(self.root)
                with self.assertRaises(bundle.Refusal):
                    bundle.verify_readback(destination, manifest, digest)

    def test_case_collisions_and_file_directory_bindings_refuse_before_writes(self):
        manifest = bundle.inventory(self.root)
        for alias in ('cargo.lock', 'crates/A/src/alternate.rs', 'crates/a/src/lib.rs/child'):
            with self.subTest(alias=alias):
                hostile = copy.deepcopy(manifest)
                entry = copy.deepcopy(next(e for e in manifest['files'] if e['source_path'] == 'Cargo.lock'))
                entry['source_path'] = entry['archive_path'] = alias
                hostile['files'].append(entry)
                hostile['files'].sort(key=lambda e: e['archive_path'])
                hostile['total_bytes'] += entry['bytes']
                raw = io.BytesIO()
                with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as archive:
                    for item in hostile['files']:
                        payload = (self.root / ('Cargo.lock' if item['archive_path'] == alias else item['archive_path'])).read_bytes()
                        member = tarfile.TarInfo(item['archive_path'])
                        member.size, member.mode, member.mtime = len(payload), item['mode'], 0
                        member.uid = member.gid = 0
                        member.uname = member.gname = ''
                        archive.addfile(member, io.BytesIO(payload))
                archive_path = self.base / ('case-' + str(hostile['total_bytes']) + '.tar')
                archive_path.write_bytes(raw.getvalue())
                destination = self.base / 'must-not-exist'
                digest = bundle.manifest_digest(hostile)
                with self.assertRaises(bundle.Refusal):
                    bundle.verify_archive(archive_path, hostile, digest)
                with self.assertRaises(bundle.Refusal):
                    bundle.extract_bundle(archive_path, destination, hostile, digest)
                self.assertFalse(destination.exists())
        cargo = self.root / 'Cargo.toml'
        cargo.write_text('[workspace]\nmembers=["crates/a","crates/A"]\n')
        with self.assertRaises(bundle.Refusal):
            bundle.inventory(self.root)


    def test_source_added_during_payload_reads_refuses_before_publication(self):
        manifest = bundle.inventory(self.root)
        output = self.base / 'must-not-exist.tar'
        real_open = os.open
        reads = 0
        def add_on_payload(path, flags, *args, **kwargs):
            nonlocal reads
            fd = real_open(path, flags, *args, **kwargs)
            if path == 'Cargo.lock' and not flags & (os.O_CREAT | os.O_WRONLY | os.O_RDWR):
                reads += 1
                if reads == 2:  # First read is the pre-pack source verification.
                    self.fixture.write('crates/a/src/added_during_payload.rs', 'pub fn added() {}\n')
            return fd
        with mock.patch.object(os, 'open', side_effect=add_on_payload):
            with self.assertRaises(bundle.Refusal):
                bundle.write_bundle(self.root, output, manifest)
        self.assertGreaterEqual(reads, 2)
        self.assertTrue((self.root / 'crates/a/src/added_during_payload.rs').exists())
        self.assertFalse(output.exists())
        current = bundle.inventory(self.root)
        bundle.write_bundle(self.root, output, current)
        with tarfile.open(output, 'r:') as archive:
            self.assertIn('crates/a/src/added_during_payload.rs', archive.getnames())


if __name__ == '__main__':
    unittest.main()
