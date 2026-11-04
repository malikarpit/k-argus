"""D03/M1 Linux DAC and identity tests for the real local cgroup-v2 target."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import unittest
from unittest import mock

CLI = Path(__file__).with_name('owned_target.py')
CGROUP_ROOT = Path('/sys/fs/cgroup')
SPEC = importlib.util.spec_from_file_location('owned_target_native', CLI)
owned_target = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owned_target)


def proc_stat_start_ticks(stat_text):
    """Read Linux stat field 22 after the final comm closing parenthesis."""
    close = stat_text.rfind(')')
    if close < 0:
        raise ValueError('proc stat has no comm terminator')
    fields = stat_text[close + 1:].split()
    if len(fields) <= 19:
        raise ValueError('proc stat is missing starttime field')
    return int(fields[19])


class ProcStatParserTests(unittest.TestCase):
    def test_start_ticks_parser_handles_parentheses_in_comm(self):
        # Fields after comm start at field 3 (state); starttime is field 22.
        after_comm = ['S'] + [str(n) for n in range(4, 23)]
        sample = '123 (worker (nested) name) ' + ' '.join(after_comm)
        self.assertEqual(proc_stat_start_ticks(sample), 22)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0 and
                     str(CLI) == '/run/d03-code/owned_target.py',
                     'Requires the reviewed disposable D03 diagnostic boot')
class OwnedTargetNativeTests(unittest.TestCase):
    def register_terminal_check(self, run_id):
        self.addCleanup(self.cleanup_and_assert_terminal, run_id)

    def cleanup_and_assert_terminal(self, run_id):
        result = subprocess.run([sys.executable, str(CLI), 'stop', run_id],
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        value = json.loads(result.stdout)
        self.assertEqual(value.get('outcome'), 'OK', value)
        self.assertEqual(value.get('state'), 'STOPPED', value)
        parent = CGROUP_ROOT / ('kargus-d03-' + run_id)
        self.assertFalse(os.path.lexists(parent))
        manifest_path = Path('/run/kargus-phase2/d03') / run_id / 'manifest.json'
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(manifest.get('state'), 'STOPPED')
            process = manifest.get('process')
            if process:
                self.assertEqual(process.get('cleanup_state'), 'EXITED', manifest)
                proc = Path('/proc') / str(process['pid'])
                if proc.exists():
                    fields = (proc / 'stat').read_text().rpartition(')')[2].split()
                    if int(fields[19]) == process['start_ticks']:
                        self.assertNotEqual((proc / 'cgroup').read_text().strip(),
                                            '0::' + parent.as_posix().removeprefix('/sys/fs/cgroup'))

    def remove_test_owned_empty_cgroup(self, path, expected_identity):
        if os.path.lexists(path):
            self.assertEqual(owned_target.identity(path), expected_identity)
            Path(path).rmdir()

    def invoke(self, operation, run_id):
        result = subprocess.run([sys.executable, str(CLI), operation, run_id],
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        value = json.loads(result.stdout)
        self.assertEqual(value.get('outcome'), 'OK', value)
        return value

    def as_identity_probe(self, account, path, operation='open'):
        identity = pwd.getpwnam(account)
        pid = os.fork()
        if pid == 0:
            try:
                os.setgroups([])
                os.setresgid(identity.pw_gid, identity.pw_gid, identity.pw_gid)
                os.setresuid(identity.pw_uid, identity.pw_uid, identity.pw_uid)
                if operation == 'mkdir':
                    os.mkdir(path)
                else:
                    fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
                    os.close(fd)
                os._exit(0)
            except OSError as error:
                os._exit(77 if error.errno in (1, 13) else 78)
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status)

    def test_owned_leaf_delegates_only_one_control_and_binds_live_target(self):
        run_id = hashlib.sha256((self.id() + os.urandom(16).hex()).encode()).hexdigest()[:32]
        self.register_terminal_check(run_id)
        manifest = self.invoke('start', run_id)
        paths = manifest['layout']
        target = Path(paths['target'])
        worker = pwd.getpwnam('_kd_work')
        pep = pwd.getpwnam('_kd_pep')
        assessor = pwd.getpwnam('_kd_assess')

        self.assertEqual(manifest['state'], 'RUNNING')
        self.assertEqual(manifest['boot_id'], Path('/proc/sys/kernel/random/boot_id').read_text().strip())
        self.assertEqual(os.stat(paths['target'], follow_symlinks=False).st_ino,
                         manifest['resources']['target']['inode'])
        process = manifest['process']
        proc = Path('/proc', str(process['pid']))
        self.assertEqual(proc.stat().st_uid, worker.pw_uid)
        # Sample the live kernel incarnation independently of the CLI/helper
        # while the worker is still RUNNING. Linux stat field 22 is starttime;
        # splitting after the final ')' preserves comm values containing ')'.
        live_start_ticks = proc_stat_start_ticks((proc / 'stat').read_text())
        self.assertEqual(live_start_ticks, process['start_ticks'])
        live_status = {}
        for line in (proc / 'status').read_text().splitlines():
            key, separator, value = line.partition(':')
            if separator:
                live_status[key] = value.strip()
        self.assertEqual(int(live_status['NoNewPrivs']), process['no_new_privs'])
        self.assertEqual(int(live_status['NoNewPrivs']), 1)
        self.assertEqual(int(live_status['CapEff'], 16), process['cap_eff'])
        self.assertEqual(int(live_status['CapEff'], 16), 0)
        self.assertEqual((proc / 'cgroup').read_text().strip(), '0::' + target.as_posix().removeprefix('/sys/fs/cgroup'))
        self.assertEqual((proc / 'ns/net').stat().st_ino, process['net_ns_inode'])
        self.assertEqual((proc / 'ns/mnt').stat().st_ino, process['mount_ns_inode'])
        self.assertEqual((target / 'cgroup.procs').read_text().split(), [str(process['pid'])])

        # Open the authorized file with O_WRONLY, then close it without writing.
        self.assertEqual(self.as_identity_probe('_kd_pep', str(target / 'cgroup.freeze')), 0)
        denied = (
            (str(Path(paths['parent']) / 'cgroup.freeze'), 'open'),
            (str(target / 'cgroup.procs'), 'open'),
            (str(Path(paths['sibling']) / 'cgroup.freeze'), 'open'),
            (str(target / 'new-child'), 'mkdir'),
        )
        for path, operation in denied:
            with self.subTest(path=path, operation=operation):
                self.assertEqual(self.as_identity_probe('_kd_pep', path, operation), 77)
        self.assertEqual(self.as_identity_probe('_kd_work', str(target / 'cgroup.freeze')), 77)
        self.assertEqual(self.as_identity_probe('_kd_assess', str(target / 'cgroup.freeze')), 77)

        self.assertEqual(self.invoke('status', run_id)['process'], process)
        self.assertEqual(self.invoke('start', run_id)['process'], process)
        stopped = self.invoke('stop', run_id)
        self.assertEqual(stopped['state'], 'STOPPED')
        self.assertFalse(os.path.lexists(paths['parent']))
        self.assertEqual(self.invoke('stop', run_id)['state'], 'STOPPED')

    def test_registered_cleanup_runs_after_an_assertion_failure(self):
        run_id = hashlib.sha256((self.id() + os.urandom(16).hex()).encode()).hexdigest()[:32]
        outer = self

        class InjectedFailure(unittest.TestCase):
            def runTest(self):
                self.addCleanup(outer.cleanup_and_assert_terminal, run_id)
                self.assertEqual(outer.invoke('start', run_id)['state'], 'RUNNING')
                self.fail('injected assertion to exercise unittest cleanup')

        result = unittest.TestResult()
        InjectedFailure().run(result)
        self.assertEqual(len(result.failures), 1, result.failures)
        self.assertEqual(result.errors, [], result.errors)

    def test_failed_placement_terminates_and_reaps_recorded_worker(self):
        run_id = hashlib.sha256((self.id() + os.urandom(16).hex()).encode()).hexdigest()[:32]
        self.register_terminal_check(run_id)
        fixture = owned_target.OwnedTarget(run_id)
        self.addCleanup(fixture.lock.close)
        with mock.patch.object(fixture, '_place_worker', side_effect=OSError('injected placement failure')):
            with self.assertRaisesRegex(OSError, 'injected placement failure'):
                fixture.start()
        manifest = fixture.load()
        process = manifest['process']
        self.assertEqual(manifest['state'], 'FAILED')
        self.assertEqual(process['placement_state'], 'SPAWNED')
        self.assertEqual(process['cleanup_state'], 'EXITED')
        self.assertIsNone(owned_target.process_identity(process['pid']))
        self.assertEqual(fixture.stop()['state'], 'STOPPED')

    def test_pidfd_open_failure_reaps_exact_popen_child(self):
        run_id = hashlib.sha256((self.id() + os.urandom(16).hex()).encode()).hexdigest()[:32]
        self.register_terminal_check(run_id)
        fixture = owned_target.OwnedTarget(run_id)
        self.addCleanup(fixture.lock.close)
        with mock.patch.object(owned_target.os, 'pidfd_open',
                               side_effect=OSError('injected pidfd open failure')):
            with self.assertRaisesRegex(OSError, 'injected pidfd open failure'):
                fixture.start()
        manifest = fixture.load()
        process = manifest['process']
        self.assertEqual(process['placement_state'], 'IDENTITY_PENDING')
        self.assertEqual(process['cleanup_state'], 'EXITED')
        self.assertIsNone(owned_target.process_identity(process['pid']))
        self.assertEqual(fixture.stop()['state'], 'STOPPED')

    def test_partial_start_recovers_only_journaled_parent_and_target(self):
        run_id = hashlib.sha256((self.id() + os.urandom(16).hex()).encode()).hexdigest()[:32]
        self.register_terminal_check(run_id)
        fixture = owned_target.OwnedTarget(run_id)
        self.addCleanup(fixture.lock.close)
        create = fixture._create_cgroup
        def fail_before_sibling(path):
            if Path(path) == Path(fixture.paths['sibling']):
                raise OSError('injected failure before sibling creation')
            create(path)
        fixture._create_cgroup = fail_before_sibling
        with self.assertRaisesRegex(OSError, 'injected failure before sibling creation'):
            fixture.start()
        manifest = fixture.load()
        self.assertEqual(manifest['state'], 'FAILED')
        self.assertNotIn('sibling', manifest['resources'])
        self.assertEqual(fixture.stop()['state'], 'STOPPED')

    def test_stop_resumes_after_target_removal_before_journal_event(self):
        for cut in ('target_removed', 'sibling_removed', 'parent_removed'):
            with self.subTest(cut=cut):
                run_id = hashlib.sha256((self.id() + cut + os.urandom(16).hex()).encode()).hexdigest()[:32]
                self.register_terminal_check(run_id)
                fixture = owned_target.OwnedTarget(run_id)
                self.addCleanup(fixture.lock.close)
                fixture.start()
                save = fixture.save
                def interrupt_after_remove(manifest, event):
                    if event == cut:
                        raise KeyboardInterrupt('injected stop interruption after ' + cut)
                    save(manifest, event)
                fixture.save = interrupt_after_remove
                with self.assertRaisesRegex(KeyboardInterrupt, 'injected stop interruption'):
                    fixture.stop()
                removed = cut.removesuffix('_removed')
                self.assertFalse(os.path.lexists(fixture.paths[removed]))
                fixture.lock.close()
                resumed = owned_target.OwnedTarget(run_id)
                self.addCleanup(resumed.lock.close)
                self.assertEqual(resumed.stop()['state'], 'STOPPED')

    def test_foreign_child_is_preserved_and_blocks_cleanup(self):
        run_id = hashlib.sha256((self.id() + os.urandom(16).hex()).encode()).hexdigest()[:32]
        self.register_terminal_check(run_id)
        fixture = owned_target.OwnedTarget(run_id)
        self.addCleanup(fixture.lock.close)
        manifest = fixture.start()
        foreign = Path(manifest['layout']['parent']) / 'foreign'
        foreign.mkdir()
        foreign_identity = owned_target.identity(foreign)
        self.addCleanup(self.remove_test_owned_empty_cgroup, foreign, foreign_identity)
        with self.assertRaisesRegex(owned_target.Refusal, 'Foreign cgroup child'):
            fixture.stop()
        self.assertTrue(foreign.is_dir())
        foreign.rmdir()
        fixture.lock.close()
        resumed = owned_target.OwnedTarget(run_id)
        self.addCleanup(resumed.lock.close)
        self.assertEqual(resumed.stop()['state'], 'STOPPED')

    def test_replaced_journaled_sibling_is_preserved_and_blocks_cleanup(self):
        run_id = hashlib.sha256((self.id() + os.urandom(16).hex()).encode()).hexdigest()[:32]
        self.register_terminal_check(run_id)
        fixture = owned_target.OwnedTarget(run_id)
        self.addCleanup(fixture.lock.close)
        manifest = fixture.start()
        sibling = Path(manifest['layout']['sibling'])
        original_identity = manifest['resources']['sibling']
        sibling.rmdir()
        sibling.mkdir(mode=0o711)
        replacement_identity = owned_target.identity(sibling)
        self.addCleanup(self.remove_test_owned_empty_cgroup, sibling, replacement_identity)
        self.assertNotEqual(replacement_identity, original_identity)
        with self.assertRaisesRegex(owned_target.Refusal, 'Cgroup identity mismatch: sibling'):
            fixture.stop()
        self.assertTrue(sibling.is_dir())
        sibling.rmdir()
        fixture.lock.close()
        resumed = owned_target.OwnedTarget(run_id)
        self.addCleanup(resumed.lock.close)
        self.assertEqual(resumed.stop()['state'], 'STOPPED')


if __name__ == '__main__':
    unittest.main()
