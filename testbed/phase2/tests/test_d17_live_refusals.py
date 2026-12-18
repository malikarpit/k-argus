"""Host Unix-socket proof of bounded D17 refusal-probe transport."""
import hashlib
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from testbed.phase2.guest.d17_live_trial import proposal_type
from testbed.phase2.guest import d17_live_refusals as refusals


class D17LiveRefusalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = proposal_type(Path(__file__).resolve().parents[3])

    def setUp(self):
        proposal = self.schema(proposal_id="fixture", action_type=1, required_target_incarnation=1,
                               consequence_certificate_hash="blake3:" + "a" * 64)
        proposal.target_process.host_pid = 101
        self.original = proposal.SerializeToString()

    def serve(self, listener, handler):
        failures = []
        requests = []
        def read_exact(stream, size):
            result = bytearray()
            while len(result) < size:
                block = stream.recv(size - len(result))
                if not block:
                    raise EOFError("request truncated")
                result.extend(block)
            return bytes(result)
        def worker():
            try:
                for index in range(3):
                    with listener.accept()[0] as stream:
                        stream.settimeout(1)
                        size = struct.unpack(">I", read_exact(stream, 4))[0]
                        requests.append(read_exact(stream, size))
                        if not handler(index, stream):
                            break
            except Exception as exc:
                failures.append(exc)
        thread = threading.Thread(target=worker)
        thread.start()
        self.addCleanup(thread.join, 2)
        return requests, failures, thread

    def test_exact_mutations_and_original_replay_close_without_reply(self):
        with tempfile.TemporaryDirectory(prefix="d17-refuse-") as temporary, socket.socket(socket.AF_UNIX) as listener:
            path = Path(temporary) / "auth.sock"
            listener.bind(str(path))
            listener.listen(3)
            requests, failures, thread = self.serve(listener, lambda *_: True)
            result = refusals.probe_refusals(self.original, self.schema, path, time.monotonic() + 1)
            thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(requests[2], self.original)
        first, second = map(self.schema.FromString, requests[:2])
        self.assertEqual(first.target_process.host_pid, 102)
        first.target_process.host_pid = 101
        self.assertEqual(first.SerializeToString(), self.original)
        self.assertNotEqual(second.consequence_certificate_hash, self.schema.FromString(self.original).consequence_certificate_hash)
        second.consequence_certificate_hash = "blake3:" + "a" * 64
        self.assertEqual(second.SerializeToString(), self.original)
        self.assertEqual([item["case"] for item in result],
                         ["wrong_target_pid", "wrong_certificate_hash", "original_replay"])
        for item, frame in zip(result, requests):
            self.assertEqual(item, {"case": item["case"], "proposal_sha256": hashlib.sha256(frame).hexdigest(),
                                    "outcome": "REJECTED_EOF"})

    def test_any_reply_byte_including_partial_prefix_fails(self):
        for reply in (b"\x00", struct.pack(">I", 5) + b"token"):
            with self.subTest(reply_length=len(reply)):
                with tempfile.TemporaryDirectory(prefix="d17-refuse-") as temporary, socket.socket(socket.AF_UNIX) as listener:
                    path = Path(temporary) / "auth.sock"
                    listener.bind(str(path))
                    listener.listen(1)
                    def handler(_, stream):
                        stream.sendall(reply)
                        return False
                    requests, failures, thread = self.serve(listener, handler)
                    with self.assertRaisesRegex(RuntimeError, "response bytes"):
                        refusals.probe_refusals(self.original, self.schema, path, time.monotonic() + 1)
                    thread.join(1)
                self.assertEqual(len(requests), 1)
                self.assertEqual(failures, [])

    def test_shared_deadline_times_out_stalled_peer(self):
        release = threading.Event()
        with tempfile.TemporaryDirectory(prefix="d17-refuse-") as temporary, socket.socket(socket.AF_UNIX) as listener:
            path = Path(temporary) / "auth.sock"
            listener.bind(str(path))
            listener.listen(1)
            requests, failures, thread = self.serve(listener, lambda *_: release.wait(0.3) and False)
            started = time.monotonic()
            try:
                with self.assertRaises(TimeoutError):
                    refusals.probe_refusals(self.original, self.schema, path, started + 0.04)
                self.assertLess(time.monotonic() - started, 0.5)
            finally:
                release.set()
                thread.join(1)
        self.assertEqual(len(requests), 1)
        self.assertEqual(failures, [])

    def test_incomplete_request_write_propagates_and_expired_budget_never_connects(self):
        with patch.object(refusals.socket, "socket") as factory:
            stream = factory.return_value.__enter__.return_value
            stream.sendall.side_effect = BrokenPipeError("request write interrupted")
            with self.assertRaises(BrokenPipeError):
                refusals.probe_refusals(self.original, self.schema, "/tmp/auth.sock", time.monotonic() + 1)
            stream.recv.assert_not_called()
            self.assertEqual(factory.call_count, 1)
        with patch.object(refusals.socket, "socket") as factory:
            with self.assertRaises(TimeoutError):
                refusals.probe_refusals(self.original, self.schema, "/tmp/auth.sock", time.monotonic() - 1)
            factory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
