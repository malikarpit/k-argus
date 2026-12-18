"""Actual unprivileged child/loopback tests; no kernel or authority claims."""
import ast
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "guest" / "d17_live_workload.py"


class LiveWorkloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)
        (self.root / "marker").write_bytes(b"unchanged")
        self.sink = socket.socket()
        self.sink.bind(("127.0.0.1", 0))
        self.sink.listen(1)
        self.sink.settimeout(4)
        self.port = self.sink.getsockname()[1]
        self.process = None

    def tearDown(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            self.process.communicate(timeout=3)
        self.sink.close()
        self.tmp.cleanup()

    def launch(self, duration="1.2", port=None, gate=None):
        args = [sys.executable, str(SCRIPT), str(self.root), str(self.port if port is None else port),
                "--hold-seconds", duration]
        if gate is not None:
            args.extend(("--gate-socket", gate))
        self.process = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return self.process

    def receive(self, peer):
        peer.settimeout(2)
        data = b""
        while not data.endswith(b"\n"):
            chunk = peer.recv(256)
            self.assertTrue(chunk)
            data += chunk
            self.assertLessEqual(len(data), 1024)
        return json.loads(data)

    def finish(self, success):
        out, err = self.process.communicate(timeout=5)
        self.assertEqual(self.process.returncode, 0 if success else 1, (out, err))
        return json.loads(out)

    def test_same_child_heartbeat_advances_then_exits_and_is_reaped(self):
        start = time.monotonic()
        self.launch()
        with self.sink.accept()[0] as peer:
            sender = self.receive(peer)
            self.assertEqual(sender["recipe"], "incident")
            self.assertEqual(sender["ppid"], self.process.pid)
            parent = subprocess.run(["ps", "-o", "ppid=", "-p", str(sender["pid"])],
                                    capture_output=True, text=True, check=True, timeout=2)
            self.assertEqual(int(parent.stdout.strip()), self.process.pid)
            self.assertFalse((self.root / "heartbeat").exists())
            peer.sendall(b"K")
        heartbeat = self.root / "heartbeat"
        deadline = time.monotonic() + 2
        first = None
        while time.monotonic() < deadline:
            try:
                first = int(heartbeat.read_text())
                break
            except (FileNotFoundError, ValueError):
                time.sleep(0.01)
        self.assertIsNotNone(first)
        time.sleep(0.25)
        self.assertIsNone(self.process.poll())
        os.kill(sender["pid"], 0)
        self.assertGreater(int(heartbeat.read_text()), first)
        info = heartbeat.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertLessEqual(info.st_size, 32)
        result = self.finish(True)
        child = json.loads(result["child_output"])
        self.assertEqual(child["pid"], sender["pid"])
        self.assertEqual(child["ppid"], self.process.pid)
        self.assertEqual(child["marker_bytes_read"], 1)
        self.assertEqual(child["heartbeat_count"], int(heartbeat.read_text()))
        self.assertEqual((self.root / "marker").read_bytes(), b"unchanged")
        self.assertGreaterEqual(time.monotonic() - start, 1.2)
        self.assertLess(time.monotonic() - start, 4.2)
        with self.assertRaises(ProcessLookupError):
            os.kill(sender["pid"], 0)

    def test_negative_and_missing_ack_fail_before_heartbeat(self):
        for acknowledgement in (b"N", None):
            with self.subTest(acknowledgement=acknowledgement):
                self.launch()
                with self.sink.accept()[0] as peer:
                    sender = self.receive(peer)
                    if acknowledgement is not None:
                        peer.sendall(acknowledgement)
                    result = self.finish(False)
                self.assertNotEqual(result["child_exit"], 0)
                self.assertFalse((self.root / "heartbeat").exists())
                with self.assertRaises(ProcessLookupError):
                    os.kill(sender["pid"], 0)

    def test_gate_witnesses_child_before_incident_and_refuses_wrong_release(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            gate_path = str(Path(folder) / "gate")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as gate:
                gate.bind(gate_path)
                gate.listen(1)
                gate.settimeout(2)
                self.sink.settimeout(0.1)
                self.launch(gate=gate_path)
                with gate.accept()[0] as connection:
                    connection.settimeout(2)
                    with connection.makefile("rb") as message:
                        ready, pid = message.readline(128).split()
                    self.assertEqual(ready, b"READY")
                    self.assertFalse((self.root / "heartbeat").exists())
                    with self.assertRaises(socket.timeout):
                        self.sink.accept()
                    connection.sendall(b"NO\n")
                self.finish(False)
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(pid), 0)

                self.sink.settimeout(2)
                self.launch(gate=gate_path)
                with gate.accept()[0] as connection:
                    connection.settimeout(2)
                    with connection.makefile("rb") as message:
                        ready, pid = message.readline(128).split()
                    self.assertEqual(ready, b"READY")
                    connection.sendall(b"G")
                    connection.sendall(b"O\n")
                with self.sink.accept()[0] as peer:
                    self.assertEqual(self.receive(peer)["pid"], int(pid))
                    peer.sendall(b"K")
                child = json.loads(self.finish(True)["child_output"])
                self.assertEqual(child["pid"], int(pid))
                self.assertGreater(child["heartbeat_count"], 1)

    def test_invalid_cli_refuses_before_child_or_sink(self):
        for duration, port in (("nan", self.port), ("inf", self.port), ("0.9", self.port),
                               ("45.1", self.port), ("1", 0), ("1", 65536)):
            with self.subTest(duration=duration, port=port):
                self.launch(duration, port)
                out, err = self.process.communicate(timeout=2)
                self.assertEqual(self.process.returncode, 2, (out, err))
                self.assertEqual(out, "")
                self.assertFalse((self.root / "heartbeat").exists())
        self.sink.settimeout(0.1)
        with self.assertRaises(socket.timeout):
            self.sink.accept()

    def test_private_workspace_and_symlink_heartbeat_refuse(self):
        self.root.chmod(0o755)
        self.launch()
        self.finish(False)
        self.assertFalse((self.root / "heartbeat").exists())
        self.root.chmod(0o700)
        (self.root / "heartbeat").symlink_to(self.root / "marker")
        self.launch()
        with self.sink.accept()[0] as peer:
            self.receive(peer)
            peer.sendall(b"K")
        self.finish(False)
        self.assertEqual((self.root / "marker").read_bytes(), b"unchanged")
        self.assertTrue((self.root / "heartbeat").is_symlink())

    def test_package_import_and_python39_syntax(self):
        subprocess.run([sys.executable, "-c", "import testbed.phase2.guest.d17_live_workload"],
                       cwd=str(SCRIPT.parents[3]), check=True, timeout=2)
        for source in (SCRIPT, Path(__file__)):
            ast.parse(source.read_text(), feature_version=(3, 9))


if __name__ == "__main__":
    unittest.main()
