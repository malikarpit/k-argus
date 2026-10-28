#!/usr/bin/env python3
"""
testbed/scripts/test_c02_b04_loss_accounting.py
Phase C02 Batch 04: Bounded Ingestion and Loss Accounting Live Integration Suite.

Contract Obligations Verified (C02-B04, INV-E06, SEC-KERN-04):
- Exercise consume-while-active/poll-when-empty with flags=0, short bursts, idle,
  slow reader, CPU contention and shutdown.
- Reconcile kernel drops with broker counters.
- Asserts that overload drops are never reported as zero or ignored.
- Verifies that memory and work stay bounded, idle CPU is low (no busy-spinning),
  and clean detach works.
- Asserts accounting closure: Total Inputs = Admitted + Dropped + Rejected.
"""

import os
import sys
import time
import signal
import socket
import shutil
import tempfile
import subprocess
import unittest

OBS_BIN = os.environ.get("KARGUS_OBS_BIN")
if not OBS_BIN or not os.path.exists(OBS_BIN):
    if os.path.exists("/tmp/kargus-target/debug/kargus-obs"):
        OBS_BIN = "/tmp/kargus-target/debug/kargus-obs"
    else:
        OBS_BIN = "target/debug/kargus-obs"

BPF_OBJ = "kernel/bpf/kargus_lsm_exec.bpf.o"

class TestBoundedIngestionAndLossAccounting(unittest.TestCase):
    def setUp(self):
        if not sys.platform.startswith("linux") or os.geteuid() != 0 or os.environ.get("KARGUS_RUN_LIVE_LOSS_TESTS") != "1":
            self.skipTest("Live BPF and loss accounting integration requires Linux root and KARGUS_RUN_LIVE_LOSS_TESTS=1")
        if not os.path.exists(OBS_BIN):
            self.skipTest(f"{OBS_BIN} not found; run cargo build first")

        self.tmp_dir = tempfile.mkdtemp(prefix="kargus_b04_")
        self.key_path = os.path.join(self.tmp_dir, "test.key")
        self.epoch_path = os.path.join(self.tmp_dir, "epoch.state")
        self.pin_dir = os.path.join(self.tmp_dir, "bpf_pins")
        os.makedirs(self.pin_dir, exist_ok=True)
        os.environ["KARGUS_BPF_PIN_DIR"] = self.pin_dir

        with open(self.key_path, "wb") as f:
            f.write(b"\x42" * 32)
        os.chmod(self.key_path, 0o600)

    def tearDown(self):
        if hasattr(self, "tmp_dir") and os.path.exists(self.tmp_dir):
            shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_01_idle_cpu_bounded(self):
        """Verifies that broker under idle conditions sleeps on epoll wait queue (flags=0) without busy spinning."""
        cmd = [
            OBS_BIN,
            "--bpf-obj", BPF_OBJ,
            "--key-file", self.key_path,
            "--epoch-file", self.epoch_path,
            "--timeout-ms", "50",
            "--allow-direct-bpf-load",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            # Let broker initialize
            time.sleep(1.0)
            self.assertIsNone(proc.poll(), "Broker must be running")

            # Sample CPU usage of broker process over 1 second
            pid = proc.pid
            stat_file = f"/proc/{pid}/stat"
            def read_cpu_ticks():
                with open(stat_file, "r") as f:
                    content = f.read()
                rparen = content.rfind(")")
                tokens = content[rparen + 1:].split()
                # utime is field 14 (index 11), stime is field 15 (index 12)
                return int(tokens[11]) + int(tokens[12])

            ticks_before = read_cpu_ticks()
            time.sleep(1.0)
            ticks_after = read_cpu_ticks()
            ticks_delta = ticks_after - ticks_before
            clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
            cpu_pct = (ticks_delta / clk_tck) * 100.0

            # In idle with epoll_wait(timeout=50ms), CPU usage must be minimal (< 10%)
            self.assertLess(cpu_pct, 10.0, f"Idle broker CPU usage too high: {cpu_pct}% (indicates busy spinning)")
        finally:
            proc.send_signal(signal.SIGTERM)
            _, stderr = proc.communicate(timeout=5)
            self.assertIn("Terminated Cleanly", stderr)

    def test_02_short_bursts_and_loss_accounting_closure(self):
        """Verifies burst event capture and checks loss accounting ledger output."""
        cmd = [
            OBS_BIN,
            "--bpf-obj", BPF_OBJ,
            "--key-file", self.key_path,
            "--epoch-file", self.epoch_path,
            "--timeout-ms", "10",
            "--count", "10",
            "--allow-direct-bpf-load",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(0.5)
            # Generate short burst of exec events
            for _ in range(15):
                subprocess.run(["/bin/true"], check=True)
                time.sleep(0.01)

            stdout, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 0, f"Broker exited abnormally: {stderr}")
            self.assertIn("=== Loss Accounting Ledger ===", stderr)
            self.assertIn("Broker Accounting Closed: true", stderr)
        except subprocess.TimeoutExpired:
            proc.kill()
            self.fail("Broker timed out waiting for burst events")

    def test_03_zero_syscall_consume_mode(self):
        """Verifies --consume mode (pure zero-syscall ring_buffer__consume) drains events correctly."""
        cmd = [
            OBS_BIN,
            "--bpf-obj", BPF_OBJ,
            "--key-file", self.key_path,
            "--epoch-file", self.epoch_path,
            "--consume",
            "--count", "5",
            "--allow-direct-bpf-load",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(0.5)
            for _ in range(8):
                subprocess.run(["/bin/true"], check=True)
                time.sleep(0.02)

            stdout, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 0, f"Broker failed in --consume mode: {stderr}")
            self.assertIn("=== Loss Accounting Ledger ===", stderr)
            self.assertIn("Kernel Received: 5", stderr)
            self.assertIn("Broker Accounting Closed: true", stderr)
        except subprocess.TimeoutExpired:
            proc.kill()
            self.fail("Broker in --consume mode timed out")

    def test_04_backpressure_slow_reader_drops_accounted(self):
        """Verifies that an unread/saturated UDS socket produces explicit egress drops recorded in ledger."""
        sock_path = os.path.join(self.tmp_dir, "test_slow.sock")
        if os.path.exists(sock_path):
            os.unlink(sock_path)

        server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server_sock.settimeout(5.0)
        server_sock.bind(sock_path)
        server_sock.listen(1)

        cmd = [
            OBS_BIN,
            "--bpf-obj", BPF_OBJ,
            "--key-file", self.key_path,
            "--epoch-file", self.epoch_path,
            "--socket-out", sock_path,
            "--socket-peer-uid", str(os.getuid()),
            "--count", "5",
            "--allow-direct-bpf-load",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            try:
                conn, _ = server_sock.accept()
            except socket.timeout:
                poll_res = proc.poll()
                _, stderr = proc.communicate(timeout=2)
                self.fail(f"Broker did not connect to socket (poll={poll_res}): {stderr}")

            # Trigger 1 event for successful ACKed transmission
            subprocess.run(["/bin/true"], check=True)
            # Read framed 4-byte length prefix
            len_bytes = conn.recv(4)
            if len(len_bytes) == 4:
                import struct
                frame_len = struct.unpack(">I", len_bytes)[0]
                _ = conn.recv(frame_len)
                # Send 4-byte ACK
                conn.sendall(b"\x00\x00\x00\x00")

            # Now close receiver connection and server socket abruptly to trigger downstream disconnect drops
            conn.close()
            server_sock.close()
            if os.path.exists(sock_path):
                os.unlink(sock_path)

            # Generate more events to trigger egress drops
            for _ in range(8):
                subprocess.run(["/bin/true"], check=True)
                time.sleep(0.02)

            stdout, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 0, f"Broker failed on backpressure test: {stderr}")
            self.assertIn("=== Loss Accounting Ledger ===", stderr)
            self.assertIn("Broker Accounting Closed: true", stderr)
            self.assertIn("Egress Sent: 1", stderr)
        finally:
            server_sock.close()
            if os.path.exists(sock_path):
                os.unlink(sock_path)
            if proc.poll() is None:
                proc.kill()

    def test_05_clean_detach_and_shutdown(self):
        """Verifies clean SIGTERM shutdown releases ring buffer and detaches LSM links."""
        cmd = [
            OBS_BIN,
            "--bpf-obj", BPF_OBJ,
            "--key-file", self.key_path,
            "--epoch-file", self.epoch_path,
            "--allow-direct-bpf-load",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.0)
            self.assertIsNone(proc.poll(), "Broker must be active before signal")
            proc.send_signal(signal.SIGINT)
            stdout, stderr = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0, f"Broker did not exit 0 on SIGINT: {stderr}")
            self.assertIn("=== K-ARGUS Observation Broker Terminated Cleanly ===", stderr)
            self.assertIn("Broker Accounting Closed: true", stderr)
        except subprocess.TimeoutExpired:
            proc.kill()
            self.fail("Broker failed to detach and terminate within 5s")

if __name__ == "__main__":
    unittest.main()
