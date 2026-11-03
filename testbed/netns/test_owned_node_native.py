"""D02/M1 Linux-only public lifecycle integration tests and kernel oracles.

Run only in an independently supervised disposable diagnostic boot. Failed owned
runs and all class decoys are retained until the carrier kernel powers off.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import stat
import struct
import subprocess
import sys
import unittest

CLI = Path(__file__).with_name('owned_node.py')
BASE = Path('/run/kargus-phase2')
IP = '/usr/sbin/ip'
NFT = '/usr/sbin/nft'

def fixed(argv):
    return subprocess.run(argv, capture_output=True, text=True, check=True, timeout=5).stdout

def names(run):
    tag = hashlib.sha256(run.encode()).hexdigest()[:10]
    return {'namespace': 'kargus-d2-' + run, 'bridge': 'k2' + tag + 'b',
            'host_veth': 'k2' + tag + 'h', 'peer_veth': 'k2' + tag + 'n',
            'cgroup': '/sys/fs/cgroup/kargus-d2-' + run}

def links():
    return json.loads(fixed([IP, '-details', '-json', 'link', 'show']))

def inode(path):
    s = os.stat(path, follow_symlinks=False)
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid)

@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0 and str(CLI) == '/run/d02-code/owned_node.py',
                     'Requires the reviewed disposable D02 diagnostic boot')
class OwnedNodeNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # These deliberately resemble resources unsafe legacy cleanup would touch.
        cls.decoy = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(90)', 'kargus-mesh'])
        cls.decoy_file = Path('/tmp/kargus-node-decoy-state')
        cls.decoy_file.write_bytes(b'foreign lifecycle state: preserve unchanged\n')
        cls.decoy_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        cls.decoy_socket.bind('/tmp/kargus-mesh-decoy.sock'); cls.decoy_socket.listen(1)
        fixed([IP, 'netns', 'add', 'kargus-node-decoy'])
        fixed([IP, 'link', 'add', 'name', 'kargus-decoy-b', 'type', 'bridge'])
        fixed([IP, 'link', 'add', 'name', 'kd-decoy-h', 'type', 'veth', 'peer', 'name', 'kd-decoy-n'])
        cls.decoy_group = Path('/sys/fs/cgroup/kargus-decoy'); cls.decoy_group.mkdir()
        fixed([NFT, 'add', 'table', 'inet', 'kargus_d02_decoy'])
        fixed([NFT, 'add', 'chain', 'inet', 'kargus_d02_decoy', 'forward', '{ type filter hook forward priority 0; policy accept; }'])
        fixed([NFT, 'add', 'rule', 'inet', 'kargus_d02_decoy', 'forward', 'ip', 'saddr', '10.100.0.1', 'ip', 'daddr', '10.100.0.2', 'counter', 'drop'])
        cls.decoy_before = cls.decoy_snapshot()

    @classmethod
    def decoy_snapshot(cls):
        os.kill(cls.decoy.pid, 0)
        return {'pid_stat': Path('/proc', str(cls.decoy.pid), 'stat').read_text().rpartition(')')[2].split()[19],
                'namespace': inode('/run/netns/kargus-node-decoy'),
                'cgroup': inode(cls.decoy_group), 'socket': inode('/tmp/kargus-mesh-decoy.sock'),
                'file': (inode(cls.decoy_file), hashlib.sha256(cls.decoy_file.read_bytes()).hexdigest()),
                'links': [x for x in links() if x['ifname'] in ('kargus-decoy-b', 'kd-decoy-h', 'kd-decoy-n')],
                'firewall': fixed([NFT, '-j', 'list', 'ruleset'])}

    @classmethod
    def tearDownClass(cls):
        # Independent final check while decoys are still live; carrier poweroff is separate.
        if cls.decoy_snapshot() != cls.decoy_before:
            raise AssertionError('Pre-existing decoy changed by the lifecycle campaign')
        cls.decoy_socket.close()

    def setUp(self):
        self.run_id = hashlib.sha256(self.id().encode()).hexdigest()[:32]

    def tearDown(self):
        self.assertIsNone(self.decoy.poll(), 'Foreign named process was killed')
        self.assertEqual(self.decoy_snapshot(), self.decoy_before)

    def invoke(self, operation, run=None, success=True):
        run = run or self.run_id
        p = subprocess.run([sys.executable, str(CLI), operation, run], capture_output=True, text=True, timeout=12)
        self.assertEqual(p.returncode == 0, success, p.stdout + p.stderr)
        result = json.loads(p.stdout)
        self.assertEqual(result.get('outcome') == 'OK', success, result)
        return result

    def assert_running(self, m):
        n = names(m['run_id']); root = BASE / m['run_id']; pid = m['process']['pid']
        status = Path('/proc', str(pid), 'status').read_text()
        self.assertIn('NoNewPrivs:\t1', status)
        self.assertIn('CapEff:\t0000000000000000', status)
        self.assertEqual(Path('/proc', str(pid)).stat().st_uid, pwd.getpwnam('_kd_work').pw_uid)
        self.assertEqual(Path('/proc', str(pid), 'ns/net').stat().st_ino, Path('/run/netns', n['namespace']).stat().st_ino)
        self.assertEqual(Path('/proc', str(pid), 'cgroup').read_text().strip(), '0::/kargus-d2-' + m['run_id'])
        self.assertEqual(Path(n['cgroup'], 'cgroup.procs').read_text().split(), [str(pid)])
        current = {v['ifname']: v for v in links()}
        for key in ('bridge', 'host_veth'):
            self.assertEqual(current[n[key]]['ifalias'], 'kargus-d02:' + m['run_id'])
            self.assertEqual(current[n[key]]['ifindex'], m['resources'][key]['ifindex'])
        self.assertEqual(current[n['host_veth']]['master'], n['bridge'])
        inner = json.loads(fixed([IP, '-n', n['namespace'], '-json', 'link', 'show']))
        self.assertEqual({x['ifname'] for x in inner}, {'lo', n['peer_veth']})
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(1); client.connect(str(root / 'ipc/control.sock'))
            peer = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            self.assertEqual(peer[:2], (pid, pwd.getpwnam('_kd_work').pw_uid))
            client.sendall(b'PING'); self.assertEqual(client.recv(64), b'PONG ' + m['run_id'].encode())
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
        key = root / 'keys/owner.secret'
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
        self.assertEqual(len(key.read_bytes()), 32)
        self.assertEqual(hashlib.sha256(key.read_bytes()).hexdigest(), m['key_id'])

    def assert_stopped(self, m):
        n = names(m['run_id']); root = BASE / m['run_id']
        self.assertEqual(m['state'], 'STOPPED')
        self.assertFalse(os.path.lexists('/run/netns/' + n['namespace']))
        self.assertFalse(Path(n['cgroup']).exists())
        self.assertFalse(os.path.lexists(root / 'ipc/control.sock'))
        self.assertFalse({n['bridge'], n['host_veth'], n['peer_veth']} & {v['ifname'] for v in links()})
        if m.get('process'):
            p = Path('/proc', str(m['process']['pid']), 'stat')
            self.assertTrue(not p.exists() or p.read_text().rpartition(')')[2].split()[0] == 'Z')
        self.assertTrue((root / 'state').is_dir())
        self.assertEqual(hashlib.sha256((root / 'keys/owner.secret').read_bytes()).hexdigest(), m['key_id'])

    def test_start_status_stop_and_restart_are_owned_and_idempotent(self):
        first = self.invoke('start'); self.assert_running(first)
        self.assertEqual(self.invoke('start')['process'], first['process'])
        self.assertEqual(self.invoke('status')['process'], first['process'])
        restarted = self.invoke('restart'); self.assert_running(restarted)
        self.assertNotEqual(restarted['process'], first['process'])
        self.assertEqual(restarted['generation'], first['generation'] + 1)
        self.assertEqual(restarted['key_id'], first['key_id'])
        self.assertGreater(len(restarted['events']), len(first['events']))
        stopped = self.invoke('stop'); self.assert_stopped(stopped)
        self.assertEqual(self.invoke('stop'), stopped)

    def test_collision_refusal_preserves_foreign_resources(self):
        for kind in ('namespace', 'bridge', 'host_veth', 'peer_veth', 'cgroup', 'directory', 'broken_namespace'):
            with self.subTest(kind=kind):
                run = hashlib.sha256((self.run_id + kind).encode()).hexdigest()[:32]
                n = names(run); root = BASE / run
                if kind == 'namespace':
                    fixed([IP, 'netns', 'add', n['namespace']]); path = Path('/run/netns', n['namespace'])
                elif kind in ('bridge', 'host_veth', 'peer_veth'):
                    fixed([IP, 'link', 'add', 'name', n[kind], 'type', 'bridge']); path = Path('/sys/class/net', n[kind])
                elif kind == 'cgroup':
                    path = Path(n['cgroup']); path.mkdir()
                elif kind == 'directory':
                    root.mkdir(mode=0o700); path = root
                else:
                    path = Path('/run/netns', n['namespace']); path.symlink_to('/run/absent-d02-collision')
                before = inode(path)
                self.invoke('start', run, success=False)
                self.assertEqual(inode(path), before)
                if kind != 'directory':
                    self.assertFalse(root.exists(), 'Collision must be refused before run creation')

    def test_broken_run_symlink_never_reports_successful_stop(self):
        BASE.mkdir(mode=0o700, exist_ok=True)
        path = BASE / self.run_id; path.symlink_to('/run/absent-d02-root')
        before = inode(path)
        self.invoke('stop', success=False)
        self.assertEqual(inode(path), before)

    def test_wrong_process_incarnation_refuses_before_teardown(self):
        m = self.invoke('start'); self.assert_running(m)
        path = BASE / self.run_id / 'manifest.json'; original = path.read_bytes()
        tampered = json.loads(original); tampered['process']['start_ticks'] += 1
        path.write_text(json.dumps(tampered))
        self.invoke('stop', success=False)
        self.assert_running(m)
        self.assertEqual(path.read_text(), json.dumps(tampered))
        path.write_bytes(original)
        self.assert_stopped(self.invoke('stop'))

    def test_foreign_bridge_member_refuses_before_signalling(self):
        m = self.invoke('start'); self.assert_running(m)
        fixed([IP, 'link', 'add', 'name', 'kd-foreign-h', 'type', 'veth', 'peer', 'name', 'kd-foreign-n'])
        fixed([IP, 'link', 'set', 'dev', 'kd-foreign-h', 'master', names(self.run_id)['bridge']])
        before = links(); self.invoke('stop', success=False)
        self.assertEqual(links(), before); self.assert_running(m)
        fixed([IP, 'link', 'set', 'dev', 'kd-foreign-h', 'nomaster'])
        self.assert_stopped(self.invoke('stop'))

    def test_foreign_namespace_link_refuses_before_signalling(self):
        m = self.invoke('start'); self.assert_running(m)
        n = names(self.run_id)
        fixed([IP, '-n', n['namespace'], 'link', 'add', 'name', 'kd-inner-h', 'type', 'veth', 'peer', 'name', 'kd-inner-n'])
        before = fixed([IP, '-n', n['namespace'], '-json', 'link', 'show'])
        self.invoke('stop', success=False)
        self.assertEqual(fixed([IP, '-n', n['namespace'], '-json', 'link', 'show']), before)
        os.kill(m['process']['pid'], 0)
        fixed([IP, '-n', n['namespace'], 'link', 'del', 'dev', 'kd-inner-h'])
        self.assert_stopped(self.invoke('stop'))

    def test_foreign_cgroup_process_refuses_before_signalling(self):
        m = self.invoke('start'); self.assert_running(m)
        foreign = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(90)'])
        Path(names(self.run_id)['cgroup'], 'cgroup.procs').write_text(str(foreign.pid))
        self.invoke('stop', success=False)
        self.assertIsNone(foreign.poll()); os.kill(m['process']['pid'], 0)
        foreign.terminate(); foreign.wait(timeout=3)
        self.assert_stopped(self.invoke('stop'))

    def test_stopped_run_never_adopts_a_new_foreign_socket(self):
        m = self.invoke('start'); self.assert_stopped(self.invoke('stop'))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as foreign:
            path = BASE / self.run_id / 'ipc/control.sock'; foreign.bind(str(path)); foreign.listen(1)
            before = inode(path)
            for operation in ('start', 'stop', 'status'):
                self.invoke(operation, success=False)
                self.assertEqual(inode(path), before)
        path.unlink()

    def test_unknown_manifest_state_refuses_without_mutation(self):
        for operation in ('status', 'stop', 'restart', 'start'):
            with self.subTest(operation=operation):
                run = hashlib.sha256((self.run_id + operation).encode()).hexdigest()[:32]
                m = self.invoke('start', run); self.assert_running(m)
                path = BASE / run / 'manifest.json'; original = path.read_bytes()
                bad = json.loads(original); bad['state'] = 'UNRECOGNIZED_CORRUPT_STATE'
                path.write_text(json.dumps(bad)); before = path.read_bytes()
                self.invoke(operation, run, success=False)
                self.assertEqual(path.read_bytes(), before, 'Unknown state must preserve the journal')
                self.assert_running(m)
                path.write_bytes(original)
                self.assert_stopped(self.invoke('stop', run))

    def test_interrupted_teardown_resumes_without_touching_decoys(self):
        for event in ('begin_stop', 'process_stopped', 'host_veth_removed', 'bridge_removed', 'namespace_removed'):
            with self.subTest(event=event):
                run = hashlib.sha256((self.run_id + event).encode()).hexdigest()[:32]
                m = self.invoke('start', run); self.assert_running(m)
                # Narrow crash injection lives in the test only; the shipped CLI has no fault/command hook.
                script = "import importlib.util,os,signal,sys; s=importlib.util.spec_from_file_location('owned',sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); original=m.OwnedNode.save\ndef interrupted(self,record,event):\n original(self,record,event)\n if event==sys.argv[3]: os.kill(os.getpid(),signal.SIGKILL)\nm.OwnedNode.save=interrupted\nm.OwnedNode(sys.argv[2]).stop()\n"
                p = subprocess.run([sys.executable, '-c', script, str(CLI), run, event], capture_output=True, timeout=12)
                self.assertEqual(p.returncode, -signal.SIGKILL, p.stderr)
                retained = json.loads((BASE / run / 'manifest.json').read_text())
                self.assertEqual(retained['state'], 'STOPPING')
                self.assertEqual(retained['events'][-1]['event'], event)
                self.assert_stopped(self.invoke('stop', run))
                self.assertEqual(self.decoy_snapshot(), self.decoy_before)

if __name__ == '__main__':
    unittest.main()
