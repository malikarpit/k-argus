#!/usr/bin/env python3
"""D02/M1 run-owned one-node lifecycle; privileged operations are Linux-only.

ENG-01-B03 / ENG-11-B03; REQ-OPS-001 / REQ-REPRO-001.
Only the trusted root testbed operator may call this CLI. Product components and
an audience console gain no execution authority from its private manifest.
"""
import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import pwd
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

SCHEMA = 'kargus.testbed.owned-node.v1'
BASE = Path('/run/kargus-phase2')

class Refusal(Exception):
    def __init__(self, code, detail):
        self.code, self.detail = code, detail
        super().__init__(detail)

def require(ok, detail, code='UNAUTHORIZED'):
    if not ok:
        raise Refusal(code, detail)

def identity(path):
    s = os.stat(path, follow_symlinks=False)
    require(not stat.S_ISLNK(s.st_mode), 'A resource path is a symlink')
    return {'device': s.st_dev, 'inode': s.st_ino, 'mode': stat.S_IMODE(s.st_mode), 'uid': s.st_uid}

def same(path, saved):
    return identity(path) == saved

def command(argv):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=5)
    if p.returncode:
        raise Refusal('DEPENDENCY_UNAVAILABLE', 'A fixed Linux resource command failed: ' + argv[0])
    return p.stdout

def layout(run_id):
    tag = hashlib.sha256(run_id.encode()).hexdigest()[:10]
    return {'namespace': 'kargus-d2-' + run_id, 'bridge': 'k2' + tag + 'b',
            'host_veth': 'k2' + tag + 'h', 'peer_veth': 'k2' + tag + 'n',
            'cgroup': '/sys/fs/cgroup/kargus-d2-' + run_id}

def process_identity(pid):
    p = Path('/proc') / str(pid)
    tail = (p / 'stat').read_text().rpartition(')')[2].split()
    if tail[0] == 'Z':
        return None
    executable = os.stat(p / 'exe')
    return {'pid': pid, 'start_ticks': int(tail[19]), 'uid': p.stat().st_uid,
            'no_new_privs': int(next(x.split(':',1)[1] for x in (p/'status').read_text().splitlines() if x.startswith('NoNewPrivs:'))),
            'cap_eff': int(next(x.split(':',1)[1] for x in (p/'status').read_text().splitlines() if x.startswith('CapEff:')),16),
            'mount_ns_inode': (p / 'ns/mnt').stat().st_ino,
            'net_ns_inode': (p / 'ns/net').stat().st_ino,
            'cgroup': (p / 'cgroup').read_text().strip(),
            'exe_device': executable.st_dev, 'exe_inode': executable.st_ino}

def keeper(fd, run_id):
    # Only a fixed inert liveness endpoint. The child uses the dedicated workload UID, NoNewPrivileges and no caps.
    listener = socket.socket(fileno=fd)
    listener.listen(1)
    listener.settimeout(1)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            connection, _ = listener.accept()
        except TimeoutError:
            continue
        with connection:
            connection.settimeout(1)
            if connection.recv(16) == b'PING':
                connection.sendall(b'PONG ' + run_id.encode())
    return 0

class OwnedNode:
    def __init__(self, run_id):
        require(bool(re.fullmatch('[0-9a-f]{32}', run_id)), 'Invalid run identity', 'INVALID_INPUT')
        self.run_id, self.names = run_id, layout(run_id)
        self.worker = pwd.getpwnam('_kd_work')
        self.root = BASE / run_id
        self.ns_path = Path('/run/netns') / self.names['namespace']
        self.socket_path = self.root / 'ipc/control.sock'
        self.owner = 'kargus-d02:' + run_id
        self.boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        BASE.mkdir(mode=0o700, exist_ok=True)
        s = identity(BASE)
        require(s['uid'] == 0 and s['mode'] == 0o700, 'Untrusted lifecycle registry')
        fd = os.open(BASE / ('.lock-' + run_id), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        self.lock = os.fdopen(fd, 'a+')
        require(os.fstat(fd).st_uid == 0 and stat.S_IMODE(os.fstat(fd).st_mode) == 0o600, 'Untrusted run lock')
        fcntl.flock(fd, fcntl.LOCK_EX)

    def links(self, namespace=False):
        argv = ['/usr/sbin/ip', '-details', '-json']
        if namespace:
            require(os.path.lexists(self.ns_path), 'Namespace reference missing')
            fd = os.open(self.ns_path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                p = subprocess.run(['/usr/bin/nsenter', '--net=/proc/self/fd/' + str(fd), '--', *argv, 'link', 'show'],
                                   pass_fds=(fd,), capture_output=True, text=True, timeout=5)
                require(p.returncode == 0, 'Namespace inspection failed', 'DEPENDENCY_UNAVAILABLE')
                return json.loads(p.stdout)
            finally:
                os.close(fd)
        return json.loads(command([*argv, 'link', 'show']))

    def link(self, name, namespace=False):
        return next((v for v in self.links(namespace) if v['ifname'] == name), None)

    def link_identity(self, name, namespace=False):
        value = self.link(name, namespace)
        require(value is not None, 'Recorded link missing')
        return {k: value.get(k) for k in ('ifindex', 'ifname', 'address', 'ifalias')}

    def save(self, m, event):
        require(len(m['events']) < 256, 'Lifecycle journal limit', 'RESOURCE_LIMIT')
        m['events'].append({'event': event, 'monotonic_ns': time.monotonic_ns()})
        raw = json.dumps(m, sort_keys=True).encode()
        require(len(raw) <= 65536, 'Manifest size limit', 'RESOURCE_LIMIT')
        fd, name = tempfile.mkstemp(prefix='.manifest-', dir=self.root)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(raw); f.flush(); os.fsync(f.fileno())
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
        s = identity(self.root)
        require(s['uid'] == 0 and s['mode'] == 0o700, 'Untrusted run directory')
        fd = os.open(self.root / 'manifest.json', os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(f.fileno())
            require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600, 'Untrusted manifest')
            raw = f.read(65537)
        require(len(raw) <= 65536, 'Oversized manifest', 'RESOURCE_LIMIT')
        try:
            m = json.loads(raw)
        except (ValueError, UnicodeError):
            raise Refusal('INVALID_INPUT', 'Malformed run manifest') from None
        require(m.get('schema') == SCHEMA and m.get('run_id') == self.run_id and m.get('boot_id') == self.boot,
                'Run or boot identity mismatch')
        require(m.get('state') in ('CREATING', 'RUNNING', 'FAILED', 'STOPPING', 'STOPPED'),
                'Unknown lifecycle state; preserve the journal', 'INVALID_INPUT')
        require(m.get('layout') == self.names and m.get('root_identity') == s, 'Manifest scope mismatch')
        key = self.root / 'keys/owner.secret'
        key_stat = identity(key)
        require(key_stat['uid'] == 0 and key_stat['mode'] == 0o600, 'Untrusted private ownership inventory')
        require(hashlib.sha256(key.read_bytes()).hexdigest() == m.get('key_id'), 'Ownership inventory mismatch')
        require(isinstance(m.get('generation'), int) and 0 < m['generation'] < 100000 and
                isinstance(m.get('events'), list) and len(m['events']) <= 256, 'Invalid lifecycle history')
        return m

    def preflight(self):
        require(not os.path.lexists(self.ns_path), 'Namespace collision', 'RESOURCE_LIMIT')
        for key in ('bridge', 'host_veth', 'peer_veth'):
            require(self.link(self.names[key]) is None, 'Link collision', 'RESOURCE_LIMIT')
        require(not os.path.lexists(self.names['cgroup']), 'Cgroup collision', 'RESOURCE_LIMIT')
        require(not os.path.lexists(self.socket_path), 'Socket collision', 'RESOURCE_LIMIT')

    def validate_resources(self, m, complete=False):
        resources = m['resources']
        for key, path in [('namespace', self.ns_path), ('cgroup', Path(self.names['cgroup'])), ('socket', self.socket_path)]:
            if os.path.lexists(path):
                require(key in resources and same(path, resources[key]), 'Resource identity mismatch: ' + key)
            else:
                require(not complete, 'Missing owned resource: ' + key)
        for key in ('bridge', 'host_veth'):
            value = self.link(self.names[key])
            if value:
                require(key in resources and self.link_identity(self.names[key]) == resources[key] and
                        value.get('ifalias') == self.owner, 'Link ownership mismatch: ' + key)
            else:
                require(not complete, 'Missing owned link: ' + key)
        if os.path.lexists(self.ns_path):
            require(all(v['ifname'] in ('lo', self.names['peer_veth']) for v in self.links(True)),
                    'Foreign namespace link')
            peer = self.link(self.names['peer_veth'], True)
            if peer:
                require('peer_veth' in resources and self.link_identity(self.names['peer_veth'], True) == resources['peer_veth'] and
                        peer.get('ifalias') == self.owner, 'Peer ownership mismatch')
            else:
                require(not complete, 'Missing owned peer')
        # Never delete a bridge with an unrecorded attached interface.
        for value in self.links():
            if value.get('master') in (self.names['bridge'], resources.get('bridge', {}).get('ifindex')):
                require(value['ifname'] == self.names['host_veth'], 'Foreign bridge member')
        group = Path(self.names['cgroup'])
        if os.path.lexists(group):
            require(not any(x.is_dir() for x in group.iterdir()), 'Foreign child cgroup')
            pids = set((group / 'cgroup.procs').read_text().split())
            allowed = {str(m['process']['pid'])} if m.get('process') else set()
            require(pids.issubset(allowed), 'Unrecorded cgroup process')

    def live_process(self, m):
        if not m.get('process'):
            return False
        try:
            current = process_identity(m['process']['pid'])
        except (FileNotFoundError, ProcessLookupError):
            return False
        if current is None:
            return False
        require(current == m['process'] and current['uid'] == self.worker.pw_uid and current['no_new_privs'] == 1 and current['cap_eff'] == 0 and
                current['cgroup'] == '0::/kargus-d2-' + self.run_id, 'Process incarnation or scope mismatch')
        return True

    def ready(self, m):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(1)
            client.connect(str(self.socket_path))
            pid, uid, _ = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(pid == m['process']['pid'] and uid == self.worker.pw_uid, 'IPC peer identity mismatch')
            client.sendall(b'PING')
            require(client.recv(64) == b'PONG ' + self.run_id.encode(), 'IPC ownership response mismatch')

    def start(self):
        if os.path.lexists(self.root):
            m = self.load()
            if m['state'] == 'RUNNING':
                self.validate_resources(m, True)
                require(self.live_process(m), 'Owned process exited')
                self.ready(m)
                return m
            require(m['state'] == 'STOPPED', 'Incomplete earlier run; preserve and reconcile', 'PARTIAL_OR_UNKNOWN_EFFECT')
            self.preflight()
            m.update(generation=m['generation'] + 1, state='CREATING', resources={}, process=None)
        else:
            self.preflight()
            self.root.mkdir(mode=0o700)
            for name in ('state', 'keys', 'ipc'):
                (self.root / name).mkdir(mode=0o700)
            fd = os.open(self.root / 'keys/owner.secret', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(os.urandom(32)); f.flush(); os.fsync(f.fileno())
            m = {'schema': SCHEMA, 'run_id': self.run_id, 'boot_id': self.boot, 'layout': self.names,
                 'root_identity': identity(self.root), 'key_id': hashlib.sha256((self.root / 'keys/owner.secret').read_bytes()).hexdigest(),
                 'key_authority': 'none; private lifecycle inventory only', 'generation': 1,
                 'state': 'CREATING', 'resources': {}, 'process': None, 'events': []}
        self.save(m, 'begin_start')
        try:
            command(['/usr/sbin/ip', 'netns', 'add', self.names['namespace']])
            m['resources']['namespace'] = identity(self.ns_path); self.save(m, 'namespace_created')
            command(['/usr/sbin/ip', 'link', 'add', 'name', self.names['bridge'], 'alias', self.owner, 'type', 'bridge'])
            m['resources']['bridge'] = self.link_identity(self.names['bridge']); self.save(m, 'bridge_created')
            # Pin the kernel-assigned MAC so attaching/removing the first/last port cannot change ownership identity.
            command(['/usr/sbin/ip', 'link', 'set', 'dev', self.names['bridge'], 'alias', self.owner,
                     'address', m['resources']['bridge']['address']])
            m['resources']['bridge'] = self.link_identity(self.names['bridge']); self.save(m, 'bridge_tagged')
            command(['/usr/sbin/ip', 'link', 'add', 'name', self.names['host_veth'], 'alias', self.owner,
                     'type', 'veth', 'peer', 'name', self.names['peer_veth']])
            m['resources']['host_veth'] = self.link_identity(self.names['host_veth']); self.save(m, 'veth_created')
            command(['/usr/sbin/ip', 'link', 'set', 'dev', self.names['host_veth'], 'alias', self.owner])
            m['resources']['host_veth'] = self.link_identity(self.names['host_veth']); self.save(m, 'veth_tagged')
            command(['/usr/sbin/ip', 'link', 'set', 'dev', self.names['host_veth'], 'master', self.names['bridge']])
            command(['/usr/sbin/ip', 'link', 'set', 'dev', self.names['peer_veth'], 'netns', self.names['namespace']])
            command(['/usr/sbin/ip', '-n', self.names['namespace'], 'link', 'set', 'dev', self.names['peer_veth'], 'alias', self.owner])
            m['resources']['peer_veth'] = self.link_identity(self.names['peer_veth'], True); self.save(m, 'peer_moved')
            group = Path(self.names['cgroup']); group.mkdir()
            m['resources']['cgroup'] = identity(group); self.save(m, 'cgroup_created')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(self.socket_path)); os.chmod(self.socket_path, 0o600)
                m['resources']['socket'] = identity(self.socket_path); self.save(m, 'socket_bound')
                ns_fd = os.open(self.ns_path, os.O_RDONLY | os.O_NOFOLLOW)
                def child_setup():
                    os.setns(ns_fd, 0); os.setgroups([]); os.setgid(self.worker.pw_gid); os.setuid(self.worker.pw_uid)
                    libc = ctypes.CDLL(None, use_errno=True)
                    if libc.prctl(38, 1, 0, 0, 0) != 0:
                        raise PermissionError('NoNewPrivileges setup failed')
                try:
                    child = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), '_keeper', str(listener.fileno()), self.run_id],
                                             pass_fds=(listener.fileno(), ns_fd), preexec_fn=child_setup, start_new_session=True,
                                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                finally:
                    os.close(ns_fd)
                require(child.poll() is None, 'Keeper failed before ownership capture', 'DEPENDENCY_UNAVAILABLE')
                (group / 'cgroup.procs').write_text(str(child.pid))
                m['process'] = process_identity(child.pid); self.save(m, 'process_captured')
                deadline = time.monotonic() + 2
                while True:
                    try:
                        self.ready(m); break
                    except (ConnectionError, FileNotFoundError):
                        require(time.monotonic() < deadline, 'Keeper readiness deadline', 'DEPENDENCY_UNAVAILABLE')
                        time.sleep(0.02)
            self.validate_resources(m, True); require(self.live_process(m), 'Keeper exited')
            m['state'] = 'RUNNING'; self.save(m, 'running')
            return m
        except Exception:
            m['state'] = 'FAILED'; self.save(m, 'start_failed_preserved')
            raise

    def stop(self):
        if not os.path.lexists(self.root):
            self.preflight()
            return {'schema': SCHEMA, 'run_id': self.run_id, 'state': 'STOPPED', 'never_started': True}
        m = self.load()
        if m['state'] == 'STOPPED':
            self.preflight()
            return m
        self.validate_resources(m)
        live = self.live_process(m)
        m['state'] = 'STOPPING'; self.save(m, 'begin_stop')
        if live:
            fd = os.pidfd_open(m['process']['pid'])
            try:
                require(self.live_process(m), 'Process changed before pidfd signal')
                signal.pidfd_send_signal(fd, signal.SIGTERM)
                poller = select.poll(); poller.register(fd, select.POLLIN)
                if not poller.poll(1500):
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                    require(bool(poller.poll(1000)), 'Owned process exit unknown', 'PARTIAL_OR_UNKNOWN_EFFECT')
            finally:
                os.close(fd)
        self.save(m, 'process_stopped')
        for key in ('host_veth', 'bridge'):
            if self.link(self.names[key]):
                require(self.link_identity(self.names[key]) == m['resources'][key], 'Link replaced during stop')
                command(['/usr/sbin/ip', 'link', 'del', 'dev', self.names[key]])
            self.save(m, key + '_removed')
        if os.path.lexists(self.ns_path):
            require(same(self.ns_path, m['resources']['namespace']), 'Namespace replaced during stop')
            command(['/usr/sbin/ip', 'netns', 'del', self.names['namespace']])
        self.save(m, 'namespace_removed')
        group = Path(self.names['cgroup'])
        if os.path.lexists(group):
            require(same(group, m['resources']['cgroup']) and not (group / 'cgroup.procs').read_text().strip(), 'Cgroup no longer exclusively owned')
            group.rmdir()
        if os.path.lexists(self.socket_path):
            require(same(self.socket_path, m['resources']['socket']), 'Socket replaced during stop')
            self.socket_path.unlink()
        m['state'] = 'STOPPED'; self.save(m, 'stopped')
        return m

    def status(self):
        m = self.load()
        if m['state'] == 'RUNNING':
            self.validate_resources(m, True); require(self.live_process(m), 'Owned process not live'); self.ready(m)
        elif m['state'] == 'STOPPED':
            self.preflight()
        return m

def main():
    # The fixed internal keeper gets only its inherited socket, not a command.
    if len(sys.argv) == 4 and sys.argv[1] == '_keeper':
        require(sys.platform == 'linux' and os.geteuid() == pwd.getpwnam('_kd_work').pw_uid, 'Invalid keeper platform or identity')
        require(bool(re.fullmatch('[0-9a-f]{32}', sys.argv[3])), 'Invalid keeper run', 'INVALID_INPUT')
        return keeper(int(sys.argv[2]), sys.argv[3])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('start', 'status', 'stop', 'restart'))
    parser.add_argument('run_id')
    args = parser.parse_args()
    try:
        require(bool(re.fullmatch('[0-9a-f]{32}', args.run_id)), 'run_id must be 32 lowercase hexadecimal characters', 'INVALID_INPUT')
        require(sys.platform == 'linux' and os.geteuid() == 0, 'An isolated Linux guest and root testbed operator are required', 'DEPENDENCY_UNAVAILABLE')
        node = OwnedNode(args.run_id)
        if args.operation == 'restart':
            node.stop(); result = node.start()
        else:
            result = getattr(node, args.operation)()
        result = dict(result, outcome='OK')
        print(json.dumps(result, sort_keys=True)); return 0
    except Refusal as e:
        result = {'schema': SCHEMA, 'outcome': 'REFUSED', 'error_code': e.code, 'detail': e.detail}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        result = {'schema': SCHEMA, 'outcome': 'UNKNOWN', 'error_code': 'PARTIAL_OR_UNKNOWN_EFFECT', 'detail': 'A lifecycle operation failed; preserve the run manifest and inspect the independent oracle'}
    print(json.dumps(result, sort_keys=True)); return 1

if __name__ == '__main__':
    raise SystemExit(main())
