#!/usr/bin/env python3
"""D03/M1 disposable local target-leaf ownership fixture; Linux-only effects."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time

SCHEMA = 'kargus.testbed.owned-target.v1'
BASE = Path('/run/kargus-phase2/d03')
CGROUP_ROOT = Path('/sys/fs/cgroup')


class Refusal(Exception):
    def __init__(self, code, detail):
        self.code, self.detail = code, detail
        super().__init__(detail)


def require(ok, detail, code='UNAUTHORIZED'):
    if not ok:
        raise Refusal(code, detail)


def layout(run_id):
    require(bool(re.fullmatch(r'[0-9a-f]{32}', run_id)), 'Invalid run identity', 'INVALID_INPUT')
    parent = str(CGROUP_ROOT / ('kargus-d03-' + run_id))
    return {'parent': parent, 'target': parent + '/target', 'sibling': parent + '/sibling'}


def identity(path):
    value = os.stat(path, follow_symlinks=False)
    require(not stat.S_ISLNK(value.st_mode), 'Resource path is a symlink')
    return {'device': value.st_dev, 'inode': value.st_ino, 'mode': stat.S_IMODE(value.st_mode),
            'uid': value.st_uid, 'gid': value.st_gid}


def process_identity(pid):
    proc = Path('/proc') / str(pid)
    try:
        stat_text = (proc / 'stat').read_text()
    except FileNotFoundError:
        return None  # An already-reaped process has no initial proc stat record.
    fields = stat_text.rpartition(')')[2].split()
    if fields[0] == 'Z':
        return None
    exe = os.stat(proc / 'exe')
    status = (proc / 'status').read_text().splitlines()
    return {'pid': pid, 'start_ticks': int(fields[19]), 'uid': proc.stat().st_uid,
            'cgroup': (proc / 'cgroup').read_text().strip(),
            'net_ns_inode': (proc / 'ns/net').stat().st_ino,
            'mount_ns_inode': (proc / 'ns/mnt').stat().st_ino,
            'exe_device': exe.st_dev, 'exe_inode': exe.st_ino,
            'no_new_privs': int(next(line.split(':', 1)[1] for line in status if line.startswith('NoNewPrivs:'))),
            'cap_eff': int(next(line.split(':', 1)[1] for line in status if line.startswith('CapEff:')), 16)}


def target_worker(run_id):
    require(sys.platform == 'linux' and os.geteuid() == pwd.getpwnam('_kd_work').pw_uid,
            'Invalid target worker identity')
    require(bool(re.fullmatch(r'[0-9a-f]{32}', run_id)), 'Invalid run identity', 'INVALID_INPUT')
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        time.sleep(1)
    return 0


def pidfd_exited(pidfd, timeout_ms):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return bool(poller.poll(timeout_ms))


def terminate_pidfd(pidfd):
    if pidfd_exited(pidfd, 0):
        return
    signal.pidfd_send_signal(pidfd, signal.SIGTERM)
    if not pidfd_exited(pidfd, 1500):
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        require(pidfd_exited(pidfd, 1000), 'Owned worker exit is unknown', 'PARTIAL_OR_UNKNOWN_EFFECT')


PROCESS_IDENTITY_FIELDS = frozenset((
    'pid', 'start_ticks', 'uid', 'cgroup', 'net_ns_inode', 'mount_ns_inode',
    'exe_device', 'exe_inode', 'no_new_privs', 'cap_eff',
))


class OwnedTarget:
    def __init__(self, run_id):
        self.run_id = run_id
        self.paths = layout(run_id)
        self.root = BASE / run_id
        self.lock = None
        self.boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.pep = pwd.getpwnam('_kd_pep')
        self.worker = pwd.getpwnam('_kd_work')
        self.assessor = pwd.getpwnam('_kd_assess')
        require((CGROUP_ROOT / 'cgroup.controllers').is_file(), 'A cgroup v2 hierarchy is required',
                'DEPENDENCY_UNAVAILABLE')
        BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
        root_identity = identity(BASE)
        require(root_identity['uid'] == 0 and root_identity['mode'] == 0o700,
                'Untrusted D03 lifecycle registry')
        fd = os.open(BASE / ('.lock-' + run_id), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        self.lock = os.fdopen(fd, 'a+')
        require(os.fstat(fd).st_uid == 0 and stat.S_IMODE(os.fstat(fd).st_mode) == 0o600,
                'Untrusted D03 run lock')
        fcntl.flock(fd, fcntl.LOCK_EX)

    def save(self, manifest, event):
        require(len(manifest['events']) < 128, 'Lifecycle journal limit', 'RESOURCE_LIMIT')
        manifest['events'].append({'event': event, 'monotonic_ns': time.monotonic_ns()})
        raw = json.dumps(manifest, sort_keys=True).encode()
        require(len(raw) <= 32768, 'Manifest size limit', 'RESOURCE_LIMIT')
        fd, name = tempfile.mkstemp(prefix='.manifest-', dir=self.root)
        try:
            with os.fdopen(fd, 'wb') as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            os.replace(name, self.root / 'manifest.json')
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def load(self):
        root_id = identity(self.root)
        require(root_id['uid'] == 0 and root_id['mode'] == 0o700, 'Untrusted run directory')
        fd = os.open(self.root / 'manifest.json', os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600, 'Untrusted manifest')
            raw = source.read(32769)
        require(len(raw) <= 32768, 'Oversized manifest', 'RESOURCE_LIMIT')
        try:
            manifest = json.loads(raw)
        except (ValueError, UnicodeError):
            raise Refusal('INVALID_INPUT', 'Malformed target manifest') from None
        require(manifest.get('schema') == SCHEMA and manifest.get('run_id') == self.run_id and
                manifest.get('boot_id') == self.boot and manifest.get('layout') == self.paths and
                manifest.get('root_identity') == root_id,
                'Run, boot or resource identity mismatch')
        require(manifest.get('state') in ('CREATING', 'RUNNING', 'FAILED', 'STOPPING', 'STOPPED'),
                'Unknown lifecycle state; preserve its journal', 'INVALID_INPUT')
        require(isinstance(manifest.get('events'), list) and len(manifest['events']) <= 128,
                'Invalid lifecycle history')
        return manifest

    def preflight(self, require_new_run=True):
        if require_new_run:
            require(not os.path.lexists(self.root), 'Run identity collision', 'RESOURCE_LIMIT')
        for path in self.paths.values():
            require(not os.path.lexists(path), 'Cgroup resource collision', 'RESOURCE_LIMIT')

    def validate_resources(self, manifest, complete=False):
        for key, path in self.paths.items():
            if os.path.lexists(path):
                require(key in manifest['resources'] and identity(path) == manifest['resources'][key],
                        'Cgroup identity mismatch: ' + key)
            else:
                require(not complete, 'Missing owned cgroup: ' + key)
        for key in ('parent', 'target', 'sibling'):
            group = Path(self.paths[key])
            if not group.exists():
                continue
            if key == 'parent':
                expected = {Path(self.paths[child]).name for child in ('target', 'sibling')
                            if child in manifest['resources'] and os.path.lexists(self.paths[child])}
                require({entry.name for entry in group.iterdir() if entry.is_dir()} == expected,
                        'Foreign cgroup child')
            else:
                require(not any(entry.is_dir() for entry in group.iterdir()), 'Foreign target cgroup child')
        freeze = Path(self.paths['target']) / 'cgroup.freeze'
        if os.path.lexists(freeze):
            actual = identity(freeze)
            allowed = [manifest['resources'].get('target_freeze'),
                       manifest['resources'].get('target_freeze_expected')]
            recorded = [value for value in allowed if value is not None]
            if recorded:
                require(actual in recorded, 'Delegated control identity mismatch')
            else:
                require(not complete and 'target' in manifest['resources'] and
                        stat.S_ISREG(os.stat(freeze, follow_symlinks=False).st_mode),
                        'Unjournaled target control; preserve the run', 'PARTIAL_OR_UNKNOWN_EFFECT')
            if complete:
                require(actual == manifest['resources'].get('target_freeze'),
                        'Delegated control is not in its recorded final state')
        if manifest.get('process'):
            group_procs = Path(self.paths['target']) / 'cgroup.procs'
            if group_procs.exists():
                members = set(group_procs.read_text().split())
                require(members.issubset({str(manifest['process']['pid'])}), 'Unrecorded target process')

    def live_process(self, manifest):
        record = manifest.get('process')
        if not record:
            return False
        require(record.get('placement_state') == 'PLACED', 'Target process placement is incomplete',
                'PARTIAL_OR_UNKNOWN_EFFECT')
        try:
            current = process_identity(record['pid'])
        except (FileNotFoundError, ProcessLookupError):
            return False
        if current is None:
            return False
        expected = {key: value for key, value in record.items() if key in PROCESS_IDENTITY_FIELDS}
        require(current == expected and current['uid'] == self.worker.pw_uid and
                current['no_new_privs'] == 1 and current['cap_eff'] == 0 and
                current['cgroup'] == '0::' + self.paths['target'].removeprefix(str(CGROUP_ROOT)),
                'Process incarnation or target scope mismatch')
        return True

    def process_matches_for_cleanup(self, record, current):
        require(PROCESS_IDENTITY_FIELDS.issubset(record),
                'Worker identity was not completely journaled; preserve the run',
                'PARTIAL_OR_UNKNOWN_EFFECT')
        expected = {key: value for key, value in record.items() if key in PROCESS_IDENTITY_FIELDS}
        require({key: value for key, value in current.items() if key != 'cgroup'} ==
                {key: value for key, value in expected.items() if key != 'cgroup'},
                'Worker incarnation changed; preserve the run')
        target_cgroup = '0::' + self.paths['target'].removeprefix(str(CGROUP_ROOT))
        allowed = {target_cgroup}
        if record.get('placement_state') in ('IDENTITY_PENDING', 'SPAWNED'):
            allowed.add(record.get('spawn_cgroup'))
        require(current['cgroup'] in allowed, 'Worker escaped its recorded cgroup scope',
                'PARTIAL_OR_UNKNOWN_EFFECT')

    def _create_cgroup(self, path):
        Path(path).mkdir(mode=0o711)

    def _remove_cgroup(self, path):
        Path(path).rmdir()

    def _place_worker(self, pid):
        (Path(self.paths['target']) / 'cgroup.procs').write_text(str(pid))

    def _current_cgroup(self):
        return Path('/proc/self/cgroup').read_text().strip()

    def _stop_owned_process(self, manifest, worker=None, pidfd=None):
        record = manifest.get('process')
        if not record or record.get('cleanup_state') == 'EXITED':
            return
        if worker is not None:
            if pidfd is not None:
                terminate_pidfd(pidfd)
                worker.wait(timeout=1)
            elif worker.poll() is None:
                worker.terminate()
                try:
                    worker.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait(timeout=1)
            else:
                worker.wait(timeout=1)
            record['cleanup_state'] = 'EXITED'
            self.save(manifest, 'worker_exit_verified_and_reaped')
            return

        try:
            current = process_identity(record['pid'])
        except (FileNotFoundError, ProcessLookupError):
            current = None
        if current is None:
            record['cleanup_state'] = 'EXITED'
            self.save(manifest, 'worker_exit_observed')
            return
        self.process_matches_for_cleanup(record, current)
        fd = os.pidfd_open(record['pid'])
        try:
            try:
                current = process_identity(record['pid'])
            except (FileNotFoundError, ProcessLookupError):
                current = None
            if current is not None:
                self.process_matches_for_cleanup(record, current)
                terminate_pidfd(fd)
            else:
                require(pidfd_exited(fd, 1000), 'Worker exit is unknown', 'PARTIAL_OR_UNKNOWN_EFFECT')
            record['cleanup_state'] = 'EXITED'
            self.save(manifest, 'worker_exit_verified')
        finally:
            os.close(fd)

    def start(self):
        if os.path.lexists(self.root):
            manifest = self.load()
            if manifest['state'] == 'RUNNING':
                self.validate_resources(manifest, True)
                require(self.live_process(manifest), 'Owned target process exited')
                return manifest
            require(manifest['state'] == 'STOPPED', 'Incomplete earlier run; preserve and inspect',
                    'PARTIAL_OR_UNKNOWN_EFFECT')
            self.preflight(require_new_run=False)
            manifest.update(generation=manifest['generation'] + 1, state='CREATING', resources={}, process=None)
        else:
            self.preflight()
            self.root.mkdir(mode=0o700, parents=True)
            manifest = {'schema': SCHEMA, 'run_id': self.run_id, 'boot_id': self.boot,
                        'layout': self.paths, 'root_identity': identity(self.root), 'generation': 1,
                        'state': 'CREATING', 'resources': {}, 'process': None, 'events': []}
        self.save(manifest, 'creating')
        worker = None
        pidfd = None
        try:
            parent = Path(self.paths['parent'])
            self._create_cgroup(parent)
            manifest['resources']['parent'] = identity(parent)
            self.save(manifest, 'parent_created')
            for key in ('target', 'sibling'):
                child = Path(self.paths[key])
                self._create_cgroup(child)
                manifest['resources'][key] = identity(child)
                self.save(manifest, key + '_created')
                if key == 'target':
                    freeze = Path(self.paths['target']) / 'cgroup.freeze'
                    before_delegate = identity(freeze)
                    expected_delegate = dict(before_delegate, uid=self.pep.pw_uid, gid=self.pep.pw_gid)
                    manifest['resources']['target_freeze'] = before_delegate
                    manifest['resources']['target_freeze_expected'] = expected_delegate
                    self.save(manifest, 'target_freeze_identity_recorded')
            os.chown(Path(self.paths['target']) / 'cgroup.freeze', self.pep.pw_uid, self.pep.pw_gid,
                     follow_symlinks=False)
            delegated = identity(Path(self.paths['target']) / 'cgroup.freeze')
            require(delegated == manifest['resources']['target_freeze_expected'],
                    'Target freezer delegation did not match its recorded identity')
            manifest['resources']['target_freeze'] = delegated
            self.save(manifest, 'only_target_freeze_delegated')

            def child_setup():
                os.setgroups([])
                os.setgid(self.worker.pw_gid)
                os.setuid(self.worker.pw_uid)
                import ctypes
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.prctl(38, 1, 0, 0, 0) != 0:
                    raise OSError('PR_SET_NO_NEW_PRIVS setup failed')

            spawn_cgroup = self._current_cgroup()
            worker = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), '_worker', self.run_id],
                                      close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, preexec_fn=child_setup, start_new_session=True)
            manifest['process'] = {'pid': worker.pid, 'placement_state': 'IDENTITY_PENDING',
                                  'spawn_cgroup': spawn_cgroup}
            pidfd = os.pidfd_open(worker.pid)
            self.save(manifest, 'worker_spawned')
            spawned_identity = process_identity(worker.pid)
            require(spawned_identity is not None, 'Target worker exited before identity capture',
                    'DEPENDENCY_UNAVAILABLE')
            manifest['process'].update(spawned_identity, placement_state='SPAWNED', spawn_cgroup=spawn_cgroup)
            self.save(manifest, 'worker_identity_recorded')
            self._place_worker(worker.pid)
            placed_identity = process_identity(worker.pid)
            require(placed_identity is not None, 'Target worker exited during placement', 'DEPENDENCY_UNAVAILABLE')
            require({key: value for key, value in placed_identity.items() if key != 'cgroup'} ==
                    {key: value for key, value in spawned_identity.items() if key != 'cgroup'},
                    'Target worker incarnation changed during placement')
            manifest['process'].update(placed_identity, placement_state='PLACED', spawn_cgroup=spawn_cgroup)
            require(manifest['process'] is not None, 'Target worker exited during placement', 'DEPENDENCY_UNAVAILABLE')
            self.save(manifest, 'process_placed')
            self.validate_resources(manifest, True)
            require(self.live_process(manifest), 'Owned target process is not live')
            manifest['state'] = 'RUNNING'
            self.save(manifest, 'running')
            return manifest
        except BaseException:
            manifest['state'] = 'FAILED'
            cleanup_failed = False
            if worker is not None:
                try:
                    self._stop_owned_process(manifest, worker=worker, pidfd=pidfd)
                except BaseException:
                    cleanup_failed = True
                    if manifest.get('process') is not None:
                        manifest['process']['cleanup_state'] = 'UNKNOWN'
            try:
                self.save(manifest, 'start_failed_preserved')
            except BaseException:
                cleanup_failed = True
            if cleanup_failed:
                raise Refusal('PARTIAL_OR_UNKNOWN_EFFECT',
                              'Target start failed and exact worker cleanup was not fully recorded; preserve the run') from None
            raise
        finally:
            if pidfd is not None:
                os.close(pidfd)

    def status(self):
        manifest = self.load()
        if manifest['state'] == 'RUNNING':
            self.validate_resources(manifest, True)
            require(self.live_process(manifest), 'Owned target process is not live')
        return manifest

    def stop(self):
        if not os.path.lexists(self.root):
            self.preflight()
            return {'schema': SCHEMA, 'run_id': self.run_id, 'state': 'STOPPED', 'never_started': True}
        manifest = self.load()
        if manifest['state'] == 'STOPPED':
            self.preflight(require_new_run=False)
            return manifest
        self.validate_resources(manifest)
        manifest['state'] = 'STOPPING'
        self.save(manifest, 'begin_stop')
        self._stop_owned_process(manifest)
        for key in ('target', 'sibling', 'parent'):
            path = Path(self.paths[key])
            if os.path.lexists(path):
                require(key in manifest['resources'], 'Unjournaled cgroup; preserve the run',
                        'PARTIAL_OR_UNKNOWN_EFFECT')
                require(identity(path) == manifest['resources'][key], 'Cgroup changed during stop')
                self._remove_cgroup(path)
            self.save(manifest, key + '_removed')
        manifest['state'] = 'STOPPED'
        self.save(manifest, 'stopped')
        return manifest


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '_worker':
        return target_worker(sys.argv[2])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('start', 'status', 'stop'))
    parser.add_argument('run_id')
    args = parser.parse_args()
    try:
        require(bool(re.fullmatch(r'[0-9a-f]{32}', args.run_id)), 'run_id must be 32 lowercase hexadecimal characters',
                'INVALID_INPUT')
        require(sys.platform == 'linux' and os.geteuid() == 0,
                'An isolated Linux guest and root testbed operator are required', 'DEPENDENCY_UNAVAILABLE')
        fixture = OwnedTarget(args.run_id)
        result = getattr(fixture, args.operation)()
        print(json.dumps(dict(result, outcome='OK'), sort_keys=True))
        return 0
    except Refusal as error:
        result = {'schema': SCHEMA, 'outcome': 'REFUSED', 'error_code': error.code, 'detail': error.detail}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        result = {'schema': SCHEMA, 'outcome': 'UNKNOWN', 'error_code': 'PARTIAL_OR_UNKNOWN_EFFECT',
                  'detail': 'A lifecycle operation failed; preserve the run journal and inspect the independent oracle'}
    print(json.dumps(result, sort_keys=True))
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
