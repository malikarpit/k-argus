import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = str((Path(__file__).resolve().parents[1] / "guest" / "d05_controlled_workload.py").resolve())
spec = importlib.util.spec_from_file_location("d05_controlled_workload", SCRIPT)
controlled_workload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controlled_workload)


class WorkloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "marker").write_bytes(b"untouched")
        self.sink = socket.socket()
        self.sink.bind(("127.0.0.1", 0))
        self.sink.listen(1)
        self.sink.settimeout(4)
        self.port = self.sink.getsockname()[1]

    def tearDown(self):
        self.sink.close()
        self.tmp.cleanup()

    def launch(self, recipe):
        return subprocess.Popen([sys.executable, SCRIPT, recipe, str(self.root), str(self.port)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def exercise(self, recipe):
        process = self.launch(recipe)
        try:
            with self.sink.accept()[0] as peer:
                peer.settimeout(2)
                message = b""
                while not message.endswith(b"\n"):
                    message += peer.recv(256)
                    if len(message) > 1024:
                        self.fail("unexpected message size")
                sender = json.loads(message)
                # Independently sample the live process's parent and command before acknowledging it.
                ps = subprocess.run(["ps", "-o", "ppid=", "-o", "args=", "-p", str(sender["pid"])],
                                    capture_output=True, text=True, check=True, timeout=2).stdout.strip()
                ppid, command = ps.split(None, 1)
                self.assertEqual(int(ppid), sender["ppid"])
                self.assertIn(SCRIPT, command)
                if recipe == "incident":
                    self.assertEqual(int(ppid), process.pid)
                    self.assertIn("_child", command)
                else:
                    self.assertEqual(sender["pid"], process.pid)
                peer.sendall(b"K")
            stdout, stderr = process.communicate(timeout=6)
            self.assertEqual(process.returncode, 0, (stdout, stderr))
            output = json.loads(stdout)
            self.assertEqual(output["recipe"], recipe)
            if recipe == "incident":
                self.assertEqual(output["child_exit"], 0)
                child = json.loads(output["child_output"])
                self.assertEqual(child["pid"], sender["pid"])
                self.assertEqual(child["ppid"], process.pid)
                self.assertEqual(child["marker_bytes_read"], 1)
                self.assertEqual(output["child_argv"], [sys.executable, SCRIPT, "_child", str(self.root), str(self.port)])
            else:
                self.assertEqual(output["marker_bytes_read"], 1)
            self.assertEqual((self.root / "marker").read_bytes(), b"untouched")
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=2)

    def test_benign_single_process(self):
        self.exercise("benign")

    def test_incident_real_child(self):
        self.exercise("incident")

    def test_reads_only_first_byte(self):
        real_read = os.read
        observed = []
        def observed_read(fd, count):
            data = real_read(fd, count)
            observed.append((count, data))
            return data
        with mock.patch.object(controlled_workload.os, "read", side_effect=observed_read):
            self.assertEqual(controlled_workload.touch_marker(str(self.root)), 1)
        self.assertEqual(observed, [(1, b"u")])
        self.assertEqual((self.root / "marker").read_bytes(), b"untouched")

    def test_empty_marker_reports_zero_bytes(self):
        (self.root / "marker").write_bytes(b"")
        process = self.launch("benign")
        try:
            with self.sink.accept()[0] as peer:
                peer.settimeout(2)
                self.assertTrue(peer.recv(256))
                peer.sendall(b"K")
            out, err = process.communicate(timeout=4)
            self.assertEqual(process.returncode, 0, (out, err))
            self.assertEqual(json.loads(out)["marker_bytes_read"], 0)
            self.assertEqual((self.root / "marker").read_bytes(), b"")
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=2)

    def test_symlink_marker_refused_before_sink(self):
        (self.root / "marker").unlink()
        (self.root / "marker").symlink_to("/etc/passwd")
        process = self.launch("benign")
        out, _ = process.communicate(timeout=4)
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(json.loads(out)["outcome"], "FAILED")
        self.sink.settimeout(0.1)
        with self.assertRaises(TimeoutError):
            self.sink.accept()

    def test_refused_sink_and_invalid_port_fail(self):
        self.sink.close()
        process = self.launch("benign")
        out, _ = process.communicate(timeout=4)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(json.loads(out)["outcome"], "FAILED")
        result = subprocess.run([sys.executable, SCRIPT, "benign", str(self.root), "65536"],
                                capture_output=True, text=True, timeout=4)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
