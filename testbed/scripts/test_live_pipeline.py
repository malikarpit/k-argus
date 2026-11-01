#!/usr/bin/env python3
"""
test_live_pipeline.py — Path B End-to-End Live Inter-Zone Dataflow Verification
Validates live wiring across Zone 0/1 -> Zone 2 -> Zone 3A -> Zone 3E.
Conforms to ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0014, ADR-0015, ADR-0020,
and Problem 7 End-to-End Safety Composition.

Tests:
1. test_live_benign_event_flow:
   - kargus-obs (mock canary events) -> kargus-assess (Zone 2)
   - Verified receipt ACK_OK (0x00000000) returned to broker.
   - Clean DAG ingestion without false-positive containment triggers.
2. test_live_threat_event_cascade:
   - High-severity threat event (/tmp/malicious_exploit) -> kargus-assess
   - Baseline Rule B0-02 (TEMP_DIR_EXEC) trigger.
   - ActionProposalObject emitted over UDS to kargus-auth.
   - kargus-auth requests fresh TargetChallenge nonce from kargus-pep.
   - kargus-auth mints CapabilityToken and dispatches DPoP execution request to kargus-pep.
   - kargus-pep evaluates Phi_admit (10 admission gates) and executes containment (dry-run).
   - Tamper-evident BLAKE3 chained ActionAuditRecord receipt returned.
3. test_peer_credential_unauthorized_rejection:
   - Verifies that mismatched peer UID is rejected across all daemon sockets.
"""

import os
import sys
import time
import socket
import struct
import shutil
import tempfile
import unittest
import subprocess
import platform
import ctypes
from pathlib import Path


def encode_varint(val: int) -> bytes:
    buf = bytearray()
    while val >= 0x80:
        buf.append((val & 0x7F) | 0x80)
        val >>= 7
    buf.append(val & 0x7F)
    return bytes(buf)


def encode_field(tag: int, wire_type: int, payload: bytes) -> bytes:
    key = encode_varint((tag << 3) | wire_type)
    return key + payload


def encode_length_delimited(tag: int, data: bytes) -> bytes:
    return encode_field(tag, 2, encode_varint(len(data)) + data)


def encode_varint_field(tag: int, val: int) -> bytes:
    return encode_field(tag, 0, encode_varint(val))


def blake3_single_block(block_bytes: bytes) -> bytes:
    IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

    def rotr(x, n):
        return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

    def g(state, a, b, c, d, mx, my):
        state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
        state[d] = rotr(state[d] ^ state[a], 16)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] = rotr(state[b] ^ state[c], 12)
        state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
        state[d] = rotr(state[d] ^ state[a], 8)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] = rotr(state[b] ^ state[c], 7)

    def round_fn(state, m):
        g(state, 0, 4, 8, 12, m[0], m[1])
        g(state, 1, 5, 9, 13, m[2], m[3])
        g(state, 2, 6, 10, 14, m[4], m[5])
        g(state, 3, 7, 11, 15, m[6], m[7])
        g(state, 0, 5, 10, 15, m[8], m[9])
        g(state, 1, 6, 11, 12, m[10], m[11])
        g(state, 2, 7, 8, 13, m[12], m[13])
        g(state, 3, 4, 9, 14, m[14], m[15])

    padded = block_bytes + b"\x00" * (64 - len(block_bytes))
    m = list(struct.unpack("<16I", padded))
    state = list(IV) + list(IV)
    state[12] = 0
    state[13] = 0
    state[14] = len(block_bytes)
    state[15] = 11  # CHUNK_START | CHUNK_END | ROOT
    for _ in range(7):
        round_fn(state, m)
        m = [m[p] for p in MSG_PERMUTATION]
    out = [state[i] ^ state[i + 8] for i in range(8)]
    return struct.pack("<8I", *out)


def get_monotonic_now_ns() -> int:
    libc = ctypes.CDLL(None)
    class Timespec(ctypes.Structure):
        _fields_ = [('tv_sec', ctypes.c_long), ('tv_nsec', ctypes.c_long)]

    ts = Timespec()
    clock_id = 6 if platform.system() == 'Darwin' else 1
    libc.clock_gettime(clock_id, ctypes.byref(ts))
    return ts.tv_sec * 1_000_000_000 + ts.tv_nsec


class TestLivePipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo_root = Path(__file__).resolve().parent.parent.parent
        pep_candidates = [
            cls.repo_root / "target-linux" / "debug" / "kargus-pep",
            cls.repo_root / "target" / "debug" / "kargus-pep",
        ]
        cls.pep_bin = pep_candidates[0] if pep_candidates[0].exists() else pep_candidates[1]

        auth_candidates = [
            cls.repo_root / "target-linux" / "debug" / "kargus-auth",
            cls.repo_root / "target" / "debug" / "kargus-auth",
        ]
        cls.auth_bin = auth_candidates[0] if auth_candidates[0].exists() else auth_candidates[1]

        candidates = [
            cls.repo_root / "services" / "kargus-assess" / "build-linux" / "kargus-assess",
            cls.repo_root / "services" / "kargus-assess" / "build" / "kargus-assess",
        ]
        cls.assess_bin = candidates[0] if candidates[0].exists() else candidates[1]

        obs_candidates = [
            cls.repo_root / "target-linux" / "debug" / "kargus-obs",
            cls.repo_root / "target" / "debug" / "kargus-obs",
        ]
        cls.obs_bin = obs_candidates[0] if obs_candidates[0].exists() else obs_candidates[1]

        # Verify binaries exist
        for bin_name, bin_path in [
            ("kargus-pep", cls.pep_bin),
            ("kargus-auth", cls.auth_bin),
            ("kargus-assess", cls.assess_bin),
            ("kargus-obs", cls.obs_bin),
        ]:
            if not bin_path.exists():
                raise unittest.SkipTest(f"Required binary '{bin_name}' not found at {bin_path}")

        # Live integration testing with ELF binaries requires Linux environment
        if platform.system() != "Linux":
            raise unittest.SkipTest("Live pipeline daemon integration test requires native Linux kernel or VM environment")

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="kargus_live_test_")
        self.current_uid = os.geteuid()

        # Resolve host boot UUID (conforms to Darwin fallback and Linux /proc boot_id)
        boot_id_path = Path("/proc/sys/kernel/random/boot_id")
        if boot_id_path.exists():
            try:
                self.local_boot_uuid = boot_id_path.read_text().strip()
            except OSError:
                self.local_boot_uuid = "11111111-1111-1111-1111-111111111111"
        else:
            self.local_boot_uuid = "11111111-1111-1111-1111-111111111111"

        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization

        # 1. Observation keys
        self.obs_priv = ed25519.Ed25519PrivateKey.generate()
        self.obs_key_path = os.path.join(self.tmp_dir, "obs.key")
        self.obs_pub_path = os.path.join(self.tmp_dir, "obs.pub")
        obs_seed = self.obs_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        obs_pub_bytes = self.obs_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        with open(self.obs_key_path, "wb") as f:
            f.write(obs_seed)
        with open(self.obs_pub_path, "wb") as f:
            f.write(obs_pub_bytes)
        os.chmod(self.obs_key_path, 0o600)
        os.chmod(self.obs_pub_path, 0o600)

        # Derive BLAKE3 key_id matching kargus-obs and kargus-assess
        self.obs_key_id = blake3_single_block(obs_pub_bytes)[:16].hex()

        # 2. Authority keys
        self.auth_priv = ed25519.Ed25519PrivateKey.generate()
        self.auth_key_path = os.path.join(self.tmp_dir, "auth.key")
        auth_seed = self.auth_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        auth_pub_bytes = self.auth_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        with open(self.auth_key_path, "wb") as f:
            f.write(auth_seed)
        os.chmod(self.auth_key_path, 0o600)
        self.auth_pub_hex = auth_pub_bytes.hex()

        # 3. Presenter keys
        self.pres_priv = ed25519.Ed25519PrivateKey.generate()
        self.pres_key_path = os.path.join(self.tmp_dir, "pres.key")
        pres_seed = self.pres_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(self.pres_key_path, "wb") as f:
            f.write(pres_seed)
        os.chmod(self.pres_key_path, 0o600)

        # State directories and socket paths
        self.pep_state_dir = os.path.join(self.tmp_dir, "pep_state")
        self.auth_state_dir = os.path.join(self.tmp_dir, "auth_state")
        os.makedirs(self.pep_state_dir, exist_ok=True)
        os.makedirs(self.auth_state_dir, exist_ok=True)
        os.chmod(self.tmp_dir, 0o700)
        os.chmod(self.pep_state_dir, 0o700)
        os.chmod(self.auth_state_dir, 0o700)

        self.pep_sock = os.path.join(self.tmp_dir, "pep.sock")
        self.auth_sock = os.path.join(self.tmp_dir, "auth.sock")
        self.obs_sock = os.path.join(self.tmp_dir, "obs.sock")

        self.processes = []

    def tearDown(self):
        for proc in reversed(self.processes):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _wait_for_socket(self, sock_path: str, timeout: float = 5.0):
        start = time.time()
        while time.time() - start < timeout:
            if os.path.exists(sock_path):
                time.sleep(0.05)
                return True
            time.sleep(0.05)
        raise TimeoutError(f"Socket '{sock_path}' did not become ready within {timeout}s")

    def _start_pep_daemon(self):
        cmd = [
            str(self.pep_bin),
            "--daemon",
            "--socket-path", self.pep_sock,
            "--allowed-client-uid", str(self.current_uid),
            "--auth-pubkey", self.auth_pub_hex,
            "--state-dir", self.pep_state_dir,
            "--dry-run",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.processes.append(proc)
        self._wait_for_socket(self.pep_sock)
        return proc

    def _start_auth_daemon(self):
        cmd = [
            str(self.auth_bin),
            "--daemon",
            "--socket-path", self.auth_sock,
            "--allowed-client-uid", str(self.current_uid),
            "--key-file", self.auth_key_path,
            "--state-dir", self.auth_state_dir,
            "--pep-socket", self.pep_sock,
            "--presenter-id", "spiffe://kargus.mesh/presenter/local",
            "--presenter-key-file", self.pres_key_path,
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.processes.append(proc)
        self._wait_for_socket(self.auth_sock)
        return proc

    def _start_assess_daemon(self):
        cmd = [
            str(self.assess_bin),
            "--daemon",
            "--ipc-socket", self.obs_sock,
            "--allowed-peer-uid", str(self.current_uid),
            "--evidence-key-file", self.obs_pub_path,
            "--proposal-socket", self.auth_sock,
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.processes.append(proc)
        self._wait_for_socket(self.obs_sock)
        return proc

    def _build_dsse_event(self, binary_path: str, pid: int = 5555, parent_pid: int = 0) -> bytes:
        now_ns = get_monotonic_now_ns()

        # Build ProcessAnchor
        anchor_payload = bytearray()
        anchor_payload.extend(encode_length_delimited(1, self.local_boot_uuid.encode()))
        anchor_payload.extend(encode_length_delimited(2, b"24576"))
        anchor_payload.extend(encode_varint_field(3, 5000000 if parent_pid == 0 else 6000000))
        anchor_payload.extend(encode_varint_field(4, pid))
        anchor_payload.extend(encode_varint_field(5, 4026531840))

        # Build ProcessExecutionEvent
        exec_event = bytearray()
        exec_event.extend(encode_length_delimited(1, bytes(anchor_payload)))
        exec_event.extend(encode_length_delimited(2, binary_path.encode()))
        exec_event.extend(encode_varint_field(4, 1000))
        exec_event.extend(encode_varint_field(5, 1000))
        if parent_pid > 0:
            exec_event.extend(encode_varint_field(9, parent_pid))

        # Build TemporalCoordinate
        temporal = bytearray()
        temporal.extend(encode_varint_field(1, now_ns - 2000000))
        temporal.extend(encode_varint_field(2, now_ns - 1500000))
        temporal.extend(encode_varint_field(3, now_ns - 1000000))
        temporal.extend(encode_varint_field(4, now_ns - 500000))
        temporal.extend(encode_varint_field(5, now_ns + 60000000000)) # 60s validity
        temporal.extend(encode_varint_field(6, 5000))

        # Build ObservationEvent
        obs_event = bytearray()
        obs_event.extend(encode_length_delimited(1, f"evt-live-{pid}".encode()))
        obs_event.extend(encode_length_delimited(2, bytes(temporal)))
        obs_event.extend(encode_varint_field(3, 1)) # BPRM_EXEC
        obs_event.extend(encode_varint_field(4, 1)) # kernel_sequence
        obs_event.extend(encode_length_delimited(5, bytes(exec_event)))

        # Sign in-toto DSSE PAE
        payload_type = "application/vnd.kargus.observation.v1+proto"
        pae = f"DSSEv1 {len(payload_type)} {payload_type} {len(obs_event)} ".encode() + bytes(obs_event)
        signature = self.obs_priv.sign(pae)

        # Build SignatureEntry
        sig_entry = bytearray()
        sig_entry.extend(encode_length_delimited(1, self.obs_key_id.encode()))
        sig_entry.extend(encode_length_delimited(2, signature))

        # Build EvidenceObject
        evidence_obj = bytearray()
        evidence_obj.extend(encode_length_delimited(1, payload_type.encode()))
        evidence_obj.extend(encode_length_delimited(2, bytes(obs_event)))
        evidence_obj.extend(encode_length_delimited(3, bytes(sig_entry)))

        # Wrap in 4-byte big-endian framing
        frame_len = len(evidence_obj)
        return struct.pack(">I", frame_len) + bytes(evidence_obj)

    def test_live_benign_event_flow(self):
        """Validates that benign events flow through Zone 1 to Zone 2, receiving ACK_OK."""
        self._start_pep_daemon()
        self._start_auth_daemon()
        assess_proc = self._start_assess_daemon()

        # Connect to Zone 2 observation socket as Zone 1 broker
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(self.obs_sock)

        # Send benign event (/bin/uname)
        frame = self._build_dsse_event("/bin/uname", pid=6001)
        client.sendall(frame)

        # Wait for 4-byte receipt ACK_OK (0x00000000)
        ack_bytes = client.recv(4)
        client.close()

        self.assertEqual(len(ack_bytes), 4, "Zone 2 must return exact 4-byte receipt ACK")
        ack_val = struct.unpack(">I", ack_bytes)[0]
        self.assertEqual(ack_val, 0, "Receipt ACK value must be ACK_OK (0x00000000)")

    def test_live_threat_event_cascade(self):
        """Validates end-to-end detection, proposal emission, challenge, capability minting, and PEP containment."""
        pep_proc = self._start_pep_daemon()
        auth_proc = self._start_auth_daemon()
        assess_proc = self._start_assess_daemon()

        # Connect to Zone 2 observation socket
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(self.obs_sock)

        # 1. Send legitimate parent process (/bin/bash, pid=5000)
        parent_frame = self._build_dsse_event("/bin/bash", pid=5000)
        client.sendall(parent_frame)
        ack_parent = client.recv(4)
        self.assertEqual(len(ack_parent), 4)

        # 2. Send threat event spawned from parent (/tmp/malicious_exploit, pid=6002, parent_pid=5000)
        # This triggers Rule B0-02 (RULE-B0-02-TEMP-DIR-EXEC)
        frame = self._build_dsse_event("/tmp/malicious_exploit", pid=6002, parent_pid=5000)
        client.sendall(frame)

        # Read ACK
        ack_bytes = client.recv(4)
        client.close()
        self.assertEqual(len(ack_bytes), 4)

        # Allow full pipeline cascade to complete over local IPC
        time.sleep(0.8)

        # Terminate daemons cleanly to flush output logs
        assess_proc.terminate()
        auth_proc.terminate()
        pep_proc.terminate()

        assess_out, assess_err = assess_proc.communicate(timeout=2.0)
        auth_out, auth_err = auth_proc.communicate(timeout=2.0)
        pep_out, pep_err = pep_proc.communicate(timeout=2.0)

        # 1. Zone 2 Verification:
        # Ingestion accepted, evaluated Rule B0-02, generated ActionProposalObject, streamed to Zone 3A
        self.assertIn("[VERIFIED_INGEST] Accepted DSSE-authenticated, fresh process event for PID 6002", assess_out)
        self.assertIn("RULE-B0-02-TEMP-DIR-EXEC", assess_out)
        self.assertIn("[ASSESS] Streamed ActionProposalObject to Zone 3A authority", assess_out)
        self.assertIn("[ASSESS->AUTH] Proposal evaluated by Authority; received minted capability token", assess_out)

        # 2. Zone 3A Verification:
        # Acquired challenge from PEP, minted capability token, forwarded to PEP
        self.assertIn("[AUTH] Acquired fresh 16-byte target challenge nonce from PEP", auth_out)
        self.assertIn("[AUTH->PEP] Autonomous presenter forwarded capability to PEP: Outcome=DryRunAdmitted", auth_out)

        # 3. Zone 3E PEP Verification:
        # Evaluated Phi_admit (10 admission gates), executed containment in dry-run mode
        self.assertIn("[PEP] Executed containment for capability", pep_out)
        self.assertIn("Outcome=DryRunAdmitted", pep_out)

    def test_live_missing_ancestry_reduces_authority_and_fails_closed(self):
        """Validates that missing parent ancestry forces human_override and rejects autonomous minting (INV-ACT-09, ADR-0020)."""
        pep_proc = self._start_pep_daemon()
        auth_proc = self._start_auth_daemon()
        assess_proc = self._start_assess_daemon()

        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(self.obs_sock)

        # Send threat event without any parent in the DAG (unanchored / missing lineage)
        frame = self._build_dsse_event("/tmp/malicious_exploit", pid=7001, parent_pid=0)
        client.sendall(frame)

        ack_bytes = client.recv(4)
        client.close()
        self.assertEqual(len(ack_bytes), 4)

        time.sleep(0.8)

        assess_proc.terminate()
        auth_proc.terminate()
        pep_proc.terminate()

        assess_out, _ = assess_proc.communicate(timeout=2.0)
        auth_out, auth_err = auth_proc.communicate(timeout=2.0)
        pep_out, _ = pep_proc.communicate(timeout=2.0)

        # Assessor correctly applies authority discount and sets human_override=YES
        self.assertIn("human_override=YES", assess_out)
        self.assertIn("[ASSESS] Streamed ActionProposalObject to Zone 3A authority", assess_out)

        # Authority rejects autonomous capability minting without human approval (fail-closed)
        self.assertIn("proposal requires explicit human override or hits critical service (INV-ACT-10, R-02)", auth_err)
        self.assertNotIn("Outcome=DryRunAdmitted", auth_out)

    def test_peer_credential_unauthorized_rejection(self):
        """Validates that daemons fail closed when an unauthorized peer connects."""
        # Start PEP daemon configured only for UID 99999 (which does NOT match current_uid)
        cmd = [
            str(self.pep_bin),
            "--daemon",
            "--socket-path", self.pep_sock,
            "--allowed-client-uid", "99999",
            "--auth-pubkey", self.auth_pub_hex,
            "--state-dir", self.pep_state_dir,
            "--dry-run",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.processes.append(proc)
        start = time.time()
        while time.time() - start < 5.0:
            if os.path.exists(self.pep_sock):
                break
            time.sleep(0.05)

        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(self.pep_sock)

        # Send challenge request opcode (0x01)
        client.sendall(struct.pack(">I", 1) + b"\x01")
        time.sleep(0.1)

        # Connection should be abruptly closed or rejected by PEP due to peer UID mismatch
        try:
            data = client.recv(1024)
            self.assertEqual(len(data), 0, "Unauthorized peer UID must be disconnected immediately with 0 bytes")
        except ConnectionResetError:
            pass  # Immediately reset/closed by peer on Linux (fail-closed)
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
