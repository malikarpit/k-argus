"""Host-safe public input-seam tests for the D03/M1 target fixture."""
import importlib.util
import errno
from contextlib import contextmanager
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SCRIPT = Path(__file__).with_name('owned_target.py')
SPEC = importlib.util.spec_from_file_location('owned_target', SCRIPT)
owned_target = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owned_target)


class OwnedTargetInputTests(unittest.TestCase):
    def test_layout_is_derived_only_from_a_canonical_run_id(self):
        run_id = '0123456789abcdef0123456789abcdef'
        self.assertEqual(
            owned_target.layout(run_id),
            {
                'parent': '/sys/fs/cgroup/kargus-d03-' + run_id,
                'target': '/sys/fs/cgroup/kargus-d03-' + run_id + '/target',
                'sibling': '/sys/fs/cgroup/kargus-d03-' + run_id + '/sibling',
            },
        )

    def test_noncanonical_run_ids_are_refused_before_path_derivation(self):
        for run_id in ('', '../escape', 'A' * 32, '0' * 31, '0' * 33, '0' * 32 + '/x'):
            with self.subTest(run_id=run_id), self.assertRaises(owned_target.Refusal):
                owned_target.layout(run_id)

    def test_partial_start_journals_only_created_children_and_stop_resumes(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = self.make_fixture(Path(temp))
            with self.host_identity(fixture):
                Path(fixture.paths['parent']).parent.mkdir(parents=True)
                def create(path):
                    path = Path(path)
                    if path == Path(fixture.paths['sibling']):
                        raise OSError('injected failure before sibling creation')
                    path.mkdir(mode=0o711)
                    for control in ('cgroup.freeze', 'cgroup.procs', 'cgroup.events'):
                        (path / control).write_text('' if control == 'cgroup.procs' else '0\n')
                fixture._create_cgroup = create
                original_remove = fixture._remove_cgroup
                def remove_virtual_cgroup(path):
                    path = Path(path)
                    for control in ('cgroup.freeze', 'cgroup.procs', 'cgroup.events'):
                        (path / control).unlink(missing_ok=True)
                    original_remove(path)
                fixture._remove_cgroup = remove_virtual_cgroup
                with mock.patch.object(owned_target.os, 'chown'):
                    with self.assertRaisesRegex(OSError, 'injected failure'):
                        fixture.start()
                manifest = fixture.load()
                self.assertEqual(manifest['state'], 'FAILED')
                self.assertEqual(set(manifest['resources']), {
                    'parent', 'target', 'target_freeze', 'target_freeze_expected'})
                stopped = fixture.stop()
                self.assertEqual(stopped['state'], 'STOPPED')
                self.assertFalse(Path(fixture.paths['parent']).exists())

    def test_partial_target_freeze_journal_gap_resumes_from_owned_cgroup(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = self.make_fixture(Path(temp))
            with self.host_identity(fixture):
                parent = Path(fixture.paths['parent'])
                parent.mkdir(parents=True)
                target = Path(fixture.paths['target'])
                target.mkdir()
                for path in (parent, target):
                    for control in ('cgroup.freeze', 'cgroup.procs', 'cgroup.events'):
                        (path / control).write_text('' if control == 'cgroup.procs' else '0\n')
                fixture.root.mkdir(mode=0o700, parents=True)
                manifest = {'schema': owned_target.SCHEMA, 'run_id': fixture.run_id,
                            'boot_id': fixture.boot, 'layout': fixture.paths,
                            'root_identity': owned_target.identity(fixture.root), 'generation': 1,
                            'state': 'CREATING',
                            'resources': {'parent': owned_target.identity(parent),
                                          'target': owned_target.identity(target)},
                            'process': None, 'events': []}
                fixture.save(manifest, 'target_created_before_control_identity')
                fixture._remove_cgroup = self.remove_virtual_cgroup
                stopped = fixture.stop()
                self.assertEqual(stopped['state'], 'STOPPED')
                self.assertFalse(parent.exists())

    def test_stop_resumes_after_removal_before_journal_write(self):
        for cut in ('target_removed', 'sibling_removed', 'parent_removed'):
            with self.subTest(cut=cut), tempfile.TemporaryDirectory() as temp:
                probe = self.make_fixture(Path(temp))
                with self.host_identity(probe):
                    fixture = self.make_complete_fixture(Path(temp))
                    save = fixture.save
                    def interrupt_after_remove(manifest, event):
                        if event == cut:
                            raise RuntimeError('injected interruption after ' + cut)
                        save(manifest, event)
                    fixture.save = interrupt_after_remove
                    with self.assertRaisesRegex(RuntimeError, 'injected interruption'):
                        fixture.stop()
                    self.assertFalse(Path(fixture.paths[cut.removesuffix('_removed')]).exists())
                    resumed = self.make_fixture(Path(temp))
                    resumed._remove_cgroup = fixture._remove_cgroup
                    stopped = resumed.stop()
                    self.assertEqual(stopped['state'], 'STOPPED')
                    self.assertFalse(Path(fixture.paths['parent']).exists())

    def test_failed_worker_placement_terminates_and_reaps_exact_child(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = self.make_fixture(Path(temp))
            with self.host_identity(fixture):
                Path(fixture.paths['parent']).parent.mkdir(parents=True)
                fixture._create_cgroup = self.create_virtual_cgroup
                fixture._remove_cgroup = self.remove_virtual_cgroup
                fixture._current_cgroup = lambda: '0::/test-runner'
                fixture._place_worker = mock.Mock(side_effect=OSError('injected cgroup.procs refusal'))
                worker = mock.Mock()
                worker.pid = 4242
                worker.wait.return_value = -15
                identity = {'pid': 4242, 'start_ticks': 77, 'uid': fixture.worker.pw_uid,
                            'cgroup': '0::/test-runner', 'net_ns_inode': 101, 'mount_ns_inode': 102,
                            'exe_device': 103, 'exe_inode': 104, 'no_new_privs': 1, 'cap_eff': 0}
                pidfd, write_fd = owned_target.os.pipe()
                owned_target.os.close(write_fd)
                with mock.patch.object(owned_target.os, 'chown'), \
                        mock.patch.object(owned_target.subprocess, 'Popen', return_value=worker), \
                        mock.patch.object(owned_target.os, 'pidfd_open', return_value=pidfd, create=True), \
                        mock.patch.object(owned_target, 'process_identity', return_value=identity), \
                        mock.patch.object(owned_target, 'terminate_pidfd') as terminate:
                    with self.assertRaisesRegex(OSError, 'injected cgroup.procs refusal'):
                        fixture.start()
                terminate.assert_called_once_with(pidfd)
                worker.wait.assert_called_once_with(timeout=1)
                with self.assertRaises(OSError):
                    owned_target.os.fstat(pidfd)
                manifest = fixture.load()
                self.assertEqual(manifest['state'], 'FAILED')
                self.assertEqual(manifest['process']['placement_state'], 'SPAWNED')
                self.assertEqual(manifest['process']['cleanup_state'], 'EXITED')
                stopped = fixture.stop()
                self.assertEqual(stopped['state'], 'STOPPED')

    def test_pidfd_open_failure_uses_exact_popen_child_and_journals_exit(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = self.make_fixture(Path(temp))
            with self.host_identity(fixture):
                Path(fixture.paths['parent']).parent.mkdir(parents=True)
                fixture._create_cgroup = self.create_virtual_cgroup
                fixture._remove_cgroup = self.remove_virtual_cgroup
                fixture._current_cgroup = lambda: '0::/test-runner'
                worker = mock.Mock()
                worker.pid = 5151
                worker.poll.return_value = None
                worker.wait.return_value = -15
                with mock.patch.object(owned_target.os, 'chown'), \
                        mock.patch.object(owned_target.subprocess, 'Popen', return_value=worker), \
                        mock.patch.object(owned_target.os, 'pidfd_open',
                                          side_effect=OSError('injected pidfd open failure'), create=True):
                    with self.assertRaisesRegex(OSError, 'injected pidfd open failure'):
                        fixture.start()
                worker.terminate.assert_called_once_with()
                worker.wait.assert_called_once_with(timeout=1)
                manifest = fixture.load()
                self.assertEqual(manifest['process']['placement_state'], 'IDENTITY_PENDING')
                self.assertEqual(manifest['process']['cleanup_state'], 'EXITED')
                self.assertEqual(fixture.stop()['state'], 'STOPPED')

    def test_unverified_worker_exit_is_reported_unknown_and_keeps_resources(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = self.make_fixture(Path(temp))
            with self.host_identity(fixture):
                Path(fixture.paths['parent']).parent.mkdir(parents=True)
                fixture._create_cgroup = self.create_virtual_cgroup
                fixture._current_cgroup = lambda: '0::/test-runner'
                fixture._place_worker = mock.Mock(side_effect=OSError('injected placement failure'))
                worker = mock.Mock()
                worker.pid = 6161
                worker.wait.side_effect = owned_target.subprocess.TimeoutExpired('worker', 1)
                identity = {'pid': 6161, 'start_ticks': 88, 'uid': fixture.worker.pw_uid,
                            'cgroup': '0::/test-runner', 'net_ns_inode': 201, 'mount_ns_inode': 202,
                            'exe_device': 203, 'exe_inode': 204, 'no_new_privs': 1, 'cap_eff': 0}
                pidfd, write_fd = owned_target.os.pipe()
                owned_target.os.close(write_fd)
                with mock.patch.object(owned_target.os, 'chown'), \
                        mock.patch.object(owned_target.subprocess, 'Popen', return_value=worker), \
                        mock.patch.object(owned_target.os, 'pidfd_open', return_value=pidfd, create=True), \
                        mock.patch.object(owned_target, 'process_identity', return_value=identity), \
                        mock.patch.object(owned_target, 'terminate_pidfd'):
                    with self.assertRaises(owned_target.Refusal) as refused:
                        fixture.start()
                self.assertEqual(refused.exception.code, 'PARTIAL_OR_UNKNOWN_EFFECT')
                manifest = fixture.load()
                self.assertEqual(manifest['process']['cleanup_state'], 'UNKNOWN')
                self.assertTrue(Path(fixture.paths['parent']).exists())

    def test_stop_preserves_unjournaled_foreign_child(self):
        with tempfile.TemporaryDirectory() as temp:
            probe = self.make_fixture(Path(temp))
            with self.host_identity(probe):
                fixture = self.make_complete_fixture(Path(temp))
                foreign = Path(fixture.paths['parent']) / 'foreign'
                foreign.mkdir()
                with self.assertRaisesRegex(owned_target.Refusal, 'Foreign cgroup child'):
                    fixture.stop()
                self.assertTrue(foreign.is_dir())
                self.assertTrue(Path(fixture.paths['target']).is_dir())
                self.assertTrue(Path(fixture.paths['sibling']).is_dir())

    def test_stop_preserves_replaced_journaled_target(self):
        with tempfile.TemporaryDirectory() as temp:
            probe = self.make_fixture(Path(temp))
            with self.host_identity(probe):
                fixture = self.make_complete_fixture(Path(temp))
                target = Path(fixture.paths['target'])
                displaced = target.with_name('target-original')
                target.rename(displaced)
                replacement = target
                replacement.mkdir()
                with self.assertRaisesRegex(owned_target.Refusal, 'Cgroup identity mismatch: target'):
                    fixture.stop()
                self.assertTrue(displaced.is_dir())
                self.assertTrue(replacement.is_dir())

    @staticmethod
    def make_fixture(root):
        fixture = object.__new__(owned_target.OwnedTarget)
        fixture.run_id = '0123456789abcdef0123456789abcdef'
        parent = root / 'cgroup' / ('kargus-d03-' + fixture.run_id)
        fixture.paths = {'parent': str(parent), 'target': str(parent / 'target'),
                         'sibling': str(parent / 'sibling')}
        fixture.root = root / 'registry' / fixture.run_id
        fixture.boot = 'test-boot-id'
        fixture.pep = SimpleNamespace(pw_uid=owned_target.os.getuid(), pw_gid=owned_target.os.getgid())
        fixture.worker = SimpleNamespace(pw_uid=2002, pw_gid=2002)
        fixture.assessor = SimpleNamespace(pw_uid=2003, pw_gid=2003)
        fixture.lock = None
        return fixture

    @classmethod
    def make_complete_fixture(cls, root):
        fixture = cls.make_fixture(root)
        for path in fixture.paths.values():
            path = Path(path)
            path.mkdir(parents=True, exist_ok=True)
            for control in ('cgroup.freeze', 'cgroup.procs', 'cgroup.events'):
                (path / control).write_text('' if control == 'cgroup.procs' else '0\n')
        resources = {key: owned_target.identity(path) for key, path in fixture.paths.items()}
        resources['target_freeze'] = owned_target.identity(Path(fixture.paths['target']) / 'cgroup.freeze')
        fixture.root.mkdir(mode=0o700, parents=True)
        manifest = {'schema': owned_target.SCHEMA, 'run_id': fixture.run_id, 'boot_id': fixture.boot,
                    'layout': fixture.paths, 'root_identity': owned_target.identity(fixture.root),
                    'generation': 1, 'state': 'STOPPING', 'resources': resources,
                    'process': None, 'events': []}
        fixture.save(manifest, 'prepared_for_stop')
        fixture._remove_cgroup = cls.remove_virtual_cgroup
        return fixture

    @staticmethod
    def create_virtual_cgroup(path):
        path = Path(path)
        path.mkdir(mode=0o711)
        for control in ('cgroup.freeze', 'cgroup.procs', 'cgroup.events'):
            (path / control).write_text('' if control == 'cgroup.procs' else '0\n')

    @staticmethod
    def remove_virtual_cgroup(path):
        path = Path(path)
        for control in ('cgroup.freeze', 'cgroup.procs', 'cgroup.events'):
            (path / control).unlink(missing_ok=True)
        path.rmdir()

    @staticmethod
    @contextmanager
    def host_identity(fixture):
        original = owned_target.identity
        def identity_with_root_registry(path):
            result = original(path)
            if Path(path) == fixture.root:
                result['uid'] = 0
            return result
        original_fstat = owned_target.os.fstat
        def fstat_with_root_owned_files(fd):
            values = list(original_fstat(fd))
            values[4] = 0
            return owned_target.os.stat_result(values)
        with mock.patch.object(owned_target, 'identity', identity_with_root_registry), \
                mock.patch.object(owned_target.os, 'fstat', fstat_with_root_owned_files):
            yield


class ProcessIdentityReadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d03-proc-identity-')
        self.addCleanup(self.temp.cleanup)
        self.proc_root = Path(self.temp.name)
        self.path_patch = mock.patch.object(owned_target, 'Path', return_value=self.proc_root)
        self.path_patch.start()
        self.addCleanup(self.path_patch.stop)

    def make_process(self, pid=4242):
        proc = self.proc_root / str(pid)
        (proc / 'ns').mkdir(parents=True)
        fields = ['S'] + ['0'] * 18 + ['77']
        (proc / 'stat').write_text(f'{pid} (worker (identity)) ' + ' '.join(fields))
        (proc / 'status').write_text('NoNewPrivs:\t1\nCapEff:\t00000000\n')
        (proc / 'cgroup').write_text('0::/owned-target\n')
        for name in ('exe', 'ns/net', 'ns/mnt'):
            (proc / name).write_bytes(b'identity fixture')
        return proc

    def test_reaped_child_has_no_process_identity(self):
        child = subprocess.Popen([sys.executable, '-c', 'pass'])
        self.addCleanup(child.wait)
        proc = self.proc_root / str(child.pid)
        proc.mkdir()
        (proc / 'stat').write_text('temporary live identity placeholder')
        self.assertEqual(child.wait(timeout=3), 0)
        (proc / 'stat').unlink()
        proc.rmdir()
        # Real child is reaped; the missing initial stat models Linux procfs on
        # hosts without /proc. No pidfd, signal or ownership check is replaced.
        self.assertIsNone(owned_target.process_identity(child.pid))

    def test_readable_identity_keeps_all_canonical_fields(self):
        proc = self.make_process()
        result = owned_target.process_identity(4242)
        self.assertEqual(set(result), owned_target.PROCESS_IDENTITY_FIELDS)
        self.assertEqual(result['start_ticks'], 77)
        self.assertEqual(result['uid'], proc.stat().st_uid)
        self.assertEqual(result['cgroup'], '0::/owned-target')
        self.assertEqual((result['no_new_privs'], result['cap_eff']), (1, 0))
        self.assertEqual(result['exe_inode'], (proc / 'exe').stat().st_ino)

    def test_initial_stat_read_errors_are_not_confirmed_absence(self):
        for error in (PermissionError(errno.EACCES, 'denied stat'),
                      OSError(errno.EIO, 'stat I/O failure'),
                      NotADirectoryError(errno.ENOTDIR, 'invalid proc path')):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(Path, 'read_text', side_effect=error):
                with self.assertRaises(type(error)) as raised:
                    owned_target.process_identity(4242)
                self.assertIs(raised.exception, error)

    def test_malformed_stat_is_not_confirmed_absence(self):
        proc = self.make_process()
        for text in ('', '4242 (worker) S',
                     '4242 (worker) ' + ' '.join(['S'] + ['0'] * 18 + ['bad_ticks'])):
            with self.subTest(text=text):
                (proc / 'stat').write_text(text)
                with self.assertRaises((IndexError, ValueError)):
                    owned_target.process_identity(4242)

    def test_missing_secondary_identity_files_are_not_confirmed_absence(self):
        proc = self.make_process()
        for name in ('exe', 'status', 'cgroup', 'ns/net', 'ns/mnt'):
            with self.subTest(name=name):
                path = proc / name
                before = path.read_bytes()
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    owned_target.process_identity(4242)
                path.write_bytes(before)


if __name__ == '__main__':
    unittest.main()
