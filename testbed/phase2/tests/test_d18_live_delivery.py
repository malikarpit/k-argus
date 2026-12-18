"""Real local-socket boundary tests for the D18 delivery checkpoint."""
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from testbed.phase2.guest import d18_live_delivery as delivery


class DeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.request, cls.token = delivery.load_types(Path(__file__).resolve().parents[3])

    def request_bytes(self):
        token = self.token(capability_id="fixture", target_challenge_nonce=b"n" * 16)
        token.target_process.host_pid = 123
        request = self.request(presenter_public_key=b"p" * 32,
                               proof_of_possession_sig=b"s" * 64, execution_time_ns=17)
        request.envelope.payload_type = "fixture"
        request.envelope.payload = token.SerializeToString()
        return request.SerializeToString()

    def test_mutations_preserve_signed_envelope_and_normal_is_byte_exact(self):
        raw = self.request_bytes()
        for mode in ("normal", "missing-proof", "bad-proof", "replay", "expired"):
            changed = delivery.execution_bytes(raw, self.request, mode)
            original, candidate = self.request.FromString(raw), self.request.FromString(changed)
            self.assertEqual(original.envelope, candidate.envelope)
            self.assertEqual(original.presenter_public_key, candidate.presenter_public_key)
            self.assertEqual(original.execution_time_ns, candidate.execution_time_ns)
            if mode == "missing-proof":
                self.assertEqual(candidate.proof_of_possession_sig, b"")
            elif mode == "bad-proof":
                self.assertNotEqual(candidate.proof_of_possession_sig, original.proof_of_possession_sig)
            else:
                self.assertEqual(changed, raw)

    def test_partial_and_oversized_frames_refuse_without_unbounded_read(self):
        for content, error in ((struct.pack(">I", 0), ValueError),
                               (struct.pack(">I", 1_048_577), ValueError),
                               (struct.pack(">I", 3) + b"ab", EOFError)):
            left, right = socket.socketpair()
            with left, right:
                left.sendall(content)
                left.shutdown(socket.SHUT_WR)
                with self.assertRaises(error):
                    delivery.receive_frame(right, time.monotonic() + 1)

    def exercise(self, mode, expected_deliveries):
        with tempfile.TemporaryDirectory(prefix="d18-") as temporary:
            front_path, pep_path = (Path(temporary) / n for n in ("front.sock", "pep.sock"))
            with socket.socket(socket.AF_UNIX) as front, socket.socket(socket.AF_UNIX) as pep:
                front.bind(str(front_path)); front.listen(2)
                pep.bind(str(pep_path)); pep.listen(3)
                received, failures, outcome = [], [], []
                def backend():
                    try:
                        for index in range(1 + expected_deliveries):
                            pep.settimeout(2)
                            with pep.accept()[0] as stream:
                                received.append(delivery.receive_frame(stream, time.monotonic() + 1))
                                response = b"n" * 16 if index == 0 else struct.pack(">iiQ", 1 if index == 1 else 9, 1, 20)
                                delivery.send_frame(stream, response, time.monotonic() + 1)
                    except Exception as exc:
                        failures.append(exc)
                def relay():
                    try:
                        outcome.append(delivery.serve_pair(front, pep_path, self.request, self.token,
                                                           mode, time.monotonic() + 2, 501))
                    except Exception as exc:
                        failures.append(exc)
                with patch.object(delivery, "peer_uid", return_value=501):
                    workers = [threading.Thread(target=backend), threading.Thread(target=relay)]
                    for worker in workers: worker.start()
                    for content in (b"\x01", self.request_bytes()):
                        with socket.socket(socket.AF_UNIX) as client:
                            client.settimeout(2); client.connect(str(front_path))
                            delivery.send_frame(client, content, time.monotonic() + 1)
                            reply = delivery.receive_frame(client, time.monotonic() + 2)
                            self.assertEqual(reply, b"n" * 16 if content == b"\x01" else struct.pack(">iiQ", 1, 1, 20))
                    for worker in workers: worker.join(3)
                    self.assertTrue(all(not worker.is_alive() for worker in workers))
                self.assertEqual(failures, [])
                self.assertEqual(received[0], b"\x01")
                self.assertEqual(len(received), expected_deliveries + 1)
                self.assertEqual(outcome[0]["request_sha256"], __import__('hashlib').sha256(self.request_bytes()).hexdigest())
                self.assertNotIn(self.request_bytes().hex(), str(outcome))
                if mode == "replay": self.assertEqual(received[1], received[2])
                return outcome[0], received

    def test_exact_challenge_and_execution_forwarded_once(self):
        result, requests = self.exercise("normal", 1)
        self.assertEqual(requests[1], self.request_bytes())
        self.assertEqual(result["deliveries"][0]["outcome_code"], 1)

    def test_replay_uses_exact_same_request_and_retains_both_actual_replies(self):
        result, _ = self.exercise("replay", 2)
        self.assertEqual([x["outcome_code"] for x in result["deliveries"]], [1, 9])

    def test_missing_proof_is_the_only_changed_field(self):
        _, requests = self.exercise("missing-proof", 1)
        candidate = self.request.FromString(requests[1])
        self.assertEqual(candidate.proof_of_possession_sig, b"")

    def test_bad_proof_keeps_original_signed_token(self):
        _, requests = self.exercise("bad-proof", 1)
        candidate = self.request.FromString(requests[1])
        original = self.request.FromString(self.request_bytes())
        self.assertEqual(candidate.envelope, original.envelope)
        self.assertNotEqual(candidate.proof_of_possession_sig, original.proof_of_possession_sig)

    def test_root_gate_refuses_unprivileged_peer_before_sending_target_metadata(self):
        mock = __import__('unittest.mock', fromlist=['Mock']).Mock
        with patch.object(delivery.socket, "socket") as factory, patch.object(delivery, "peer_uid", return_value=501):
            stream = factory.return_value.__enter__.return_value
            with self.assertRaises(PermissionError):
                delivery.root_gate("/tmp/root-gate", {"target_pid": 123}, time.monotonic() + 1)
            stream.sendall.assert_not_called()

    def test_root_gate_requires_exact_release_and_sends_only_public_metadata(self):
        with patch.object(delivery.socket, "socket") as factory, patch.object(delivery, "peer_uid", return_value=0):
            with patch.object(delivery, "receive_frame", return_value=b"wrong"):
                with self.assertRaises(ValueError):
                    delivery.root_gate("/tmp/root-gate", {"target_pid": 123}, time.monotonic() + 1)
            payload = factory.return_value.__enter__.return_value.sendall.call_args.args[0]
            self.assertEqual(payload[4:], b'{"target_pid": 123}')
            with patch.object(delivery, "receive_frame", return_value=b"DELIVER"):
                delivery.root_gate("/tmp/root-gate", {"target_pid": 123}, time.monotonic() + 1)

    def test_wrong_peer_and_expired_budget_never_contact_target(self):
        listener = __import__('unittest.mock', fromlist=['Mock']).Mock()
        connection = socket.socket(socket.AF_UNIX)
        listener.accept.return_value = connection, None
        with patch.object(delivery, "peer_uid", return_value=999), patch.object(delivery, "exchange") as target:
            with self.assertRaises(PermissionError):
                delivery.serve_pair(listener, "/tmp/target", self.request, self.token, "normal", time.monotonic() + 1, 501)
            target.assert_not_called()
        with patch.object(delivery, "exchange") as target:
            with self.assertRaises(TimeoutError):
                delivery.serve_pair(listener, "/tmp/target", self.request, self.token, "normal", time.monotonic() - 1, 501)
            target.assert_not_called()
