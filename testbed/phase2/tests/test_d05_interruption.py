import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / 'guest' / 'd05_controlled_workload.py'
spec = importlib.util.spec_from_file_location('fixture', SOURCE)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class Tests(unittest.TestCase):
    def test_normal_and_flood(self):
        rc, out = fixture.run_child([sys.executable, '-c', 'print("ok")'])
        self.assertEqual((rc, out), (0, b'ok\n'))
        with self.assertRaises(fixture.ChildOutputLimit):
            fixture.run_child([sys.executable, '-c', 'import os; os.write(1, b"x" * 1000000)'])

    def test_signal_after_child_exit_overrides_success(self):
        original_popen = subprocess.Popen
        def start(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            poll = child.poll
            delivered = False
            def interrupting_poll():
                nonlocal delivered
                result = poll()
                if result is not None and not delivered:
                    delivered = True
                    os.kill(os.getpid(), signal.SIGINT)
                return result
            child.poll = interrupting_poll
            return child
        with mock.patch.object(fixture.subprocess, 'Popen', side_effect=start):
            with self.assertRaises(fixture.ChildInterrupted):
                fixture.run_child([sys.executable, '-c', 'pass'])

    def test_signal_during_cleanup_overrides_success(self):
        original_popen = subprocess.Popen
        def start(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            wait = child.wait
            def interrupting_wait(*a, **kw):
                result = wait(*a, **kw)
                os.kill(os.getpid(), signal.SIGTERM)
                return result
            child.wait = interrupting_wait
            return child
        with mock.patch.object(fixture.subprocess, 'Popen', side_effect=start):
            with self.assertRaises(fixture.ChildInterrupted):
                fixture.run_child([sys.executable, '-c', 'pass'])

    def test_signal_between_handler_restorations_is_not_lost(self):
        original_signal = signal.signal
        calls = []
        def cut(sig, handler):
            calls.append(sig)
            result = original_signal(sig, handler)
            if len(calls) == 3:
                os.kill(os.getpid(), signal.SIGTERM)
            return result
        with mock.patch.object(fixture.signal, 'signal', side_effect=cut):
            with self.assertRaises(fixture.ChildInterrupted):
                fixture.run_child([sys.executable, '-c', 'pass'])

    def test_kill_failure_is_unknown_and_bounded(self):
        original_popen = subprocess.Popen
        children = []
        def start(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            children.append(child)
            child.kill = mock.Mock(side_effect=PermissionError('test kill refusal'))
            return child
        try:
            with mock.patch.object(fixture.subprocess, 'Popen', side_effect=start):
                with self.assertRaises(fixture.ChildCleanupUnknown):
                    fixture.run_child([sys.executable, '-c', 'import time; time.sleep(10)'], timeout=.1)
        finally:
            for child in children:
                os.kill(child.pid, signal.SIGKILL)
                child.wait(timeout=2)

    def test_partial_handler_install_is_restored(self):
        original_signal = signal.signal
        before = signal.getsignal(signal.SIGINT)
        calls = []
        def cut(sig, handler):
            calls.append(sig)
            if len(calls) == 2:
                raise ValueError('test install failure')
            return original_signal(sig, handler)
        with mock.patch.object(fixture.signal, 'signal', side_effect=cut):
            with self.assertRaises(ValueError):
                fixture.run_child([sys.executable, '-c', 'pass'])
        self.assertEqual(signal.getsignal(signal.SIGINT), before)

    def test_poll_failure_during_cleanup_is_unknown(self):
        original_popen = subprocess.Popen
        def start(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            poll = child.poll
            exited = False
            def cut():
                nonlocal exited
                if exited:
                    raise OSError('test poll failure')
                result = poll()
                if result is not None:
                    exited = True
                return result
            child.poll = cut
            return child
        with mock.patch.object(fixture.subprocess, 'Popen', side_effect=start):
            with self.assertRaises(fixture.ChildCleanupUnknown):
                fixture.run_child([sys.executable, '-c', 'pass'])

    def test_close_failure_is_unknown(self):
        original_popen = subprocess.Popen
        def start(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            close = child.stdout.close
            def fail_close():
                close()
                raise OSError('test close failure')
            child.stdout.close = fail_close
            return child
        with mock.patch.object(fixture.subprocess, 'Popen', side_effect=start):
            with self.assertRaises(fixture.ChildCleanupUnknown):
                fixture.run_child([sys.executable, '-c', 'pass'])

    def test_unconfirmed_reap_is_unknown(self):
        original_popen = subprocess.Popen
        def start(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            wait = child.wait
            def uncertain_wait(*a, **kw):
                wait(*a, **kw)
                raise subprocess.TimeoutExpired(args[0], 1)
            child.wait = uncertain_wait
            return child
        with mock.patch.object(fixture.subprocess, 'Popen', side_effect=start):
            with self.assertRaises(fixture.ChildCleanupUnknown):
                fixture.run_child([sys.executable, '-c', 'pass'])

    def test_actual_fixed_child_refusal_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            proc = subprocess.run([sys.executable, str(SOURCE),
                                   'incident', directory, '1'], capture_output=True,
                                  text=True, timeout=5)
            self.assertEqual(proc.returncode, 1)
            import json
            result = json.loads(proc.stdout)
            self.assertEqual(result['recipe'], 'incident')
            self.assertEqual(result['child_exit'], 1)
            self.assertEqual(json.loads(result['child_output'])['outcome'], 'FAILED')

    def test_timeout_reaps_child_and_preserves_bystander(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / 'pid'
            bystander = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'])
            try:
                script = 'import os,time,sys; open(sys.argv[1],"w").write(str(os.getpid())); time.sleep(15)'
                with self.assertRaises(subprocess.TimeoutExpired):
                    fixture.run_child([sys.executable, '-c', script, str(pid_file)], timeout=0.7)
                pid = int(pid_file.read_text())
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
                self.assertIsNone(bystander.poll())
            finally:
                bystander.terminate()
                bystander.wait(timeout=3)

    def test_sigterm_reaps_child_and_preserves_bystander(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / 'pid'
            wrapper = ROOT / 'd05_signal_wrapper.py'
            proc = subprocess.Popen([sys.executable, str(wrapper), str(pid_file)])
            bystander = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'])
            try:
                deadline = time.monotonic() + 4
                while not pid_file.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                pid = int(pid_file.read_text())
                os.kill(proc.pid, signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=4), 42)
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
                self.assertIsNone(bystander.poll())
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3)
                bystander.terminate()
                bystander.wait(timeout=3)


if __name__ == '__main__':
    unittest.main()
