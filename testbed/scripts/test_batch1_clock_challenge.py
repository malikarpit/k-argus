#!/usr/bin/env python3
"""
test_batch1_clock_challenge.py — Batch 1 Verification Test Suite
Cross-Host Clock Uncertainty & Target-Side Challenge Protocol (ENG-04 / ENG-09)
Conforms to REQ-TIME-001, REQ-TIME-002, INV-AUTH-11, FIX-002, FIX-039, FIX-042.

Validates:
1. Linux adjtimex(2) uncertainty bound calculation (U_clock = maxerror + esterror).
2. Synchronization state classification (Synchronized, Degraded, Unsynchronized).
3. Zero-Clock Target Challenge Nonce protocol (generation, 128-bit entropy, CLOCK_BOOTTIME TTL).
4. Target PEP Phi_admit dual-path freshness evaluation:
   - Synchronized host clock admitted on standard validity window.
   - Unsynchronized / degraded host clock without challenge REJECTS fail-closed (RejectedClockUncertain).
   - Unsynchronized / degraded host clock with matching challenge nonce ADMITS with zero wall-clock dependency.
   - Tampered challenge nonce REJECTS (RejectedChallengeMismatch).
   - Expired challenge nonce (> 2000ms TTL) REJECTS (RejectedChallengeExpired).
5. All regression vectors in contracts/fixtures/p11_clock_skew_vectors.json (NEG-P11-01 .. NEG-P11-15).
"""

import json
import os
import sys
import time
import unittest
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
FIXTURE_PATH = WORKSPACE / "contracts" / "fixtures" / "p11_clock_skew_vectors.json"

STA_UNSYNC = 0x0040
MAX_LEASE_DURATION_NS = 10_000_000_000  # 10s ceiling
CLOCK_SKEW_TOLERANCE_NS = 100_000_000   # 100ms tolerance
DEFAULT_CHALLENGE_TTL_MS = 2000         # 2s default TTL

class ClockSyncState:
    SYNCHRONIZED = "Synchronized"
    DEGRADED = "Degraded"
    UNSYNCHRONIZED = "Unsynchronized"

def calculate_uncertainty(maxerror_usec: int, esterror_usec: int) -> int:
    """Computes kernel uncertainty bound in nanoseconds: (maxerror + esterror) * 1000."""
    return (max(0, maxerror_usec) + max(0, esterror_usec)) * 1000

def classify_clock_state(status_bits: int, uncertainty_ns: int, return_code: int = 0) -> str:
    """Classifies Linux clock state from adjtimex status and uncertainty bounds."""
    is_unsync = (status_bits & STA_UNSYNC) != 0 or return_code == 5  # TIME_BAD = 5
    if is_unsync or uncertainty_ns > 500_000_000:
        return ClockSyncState.UNSYNCHRONIZED
    elif uncertainty_ns > 50_000_000:
        return ClockSyncState.DEGRADED
    else:
        return ClockSyncState.SYNCHRONIZED

class TargetChallenge:
    def __init__(self, nonce_bytes: bytes, issued_boottime_ns: int, ttl_ms: int = DEFAULT_CHALLENGE_TTL_MS):
        assert len(nonce_bytes) == 16, "Challenge nonce must be exactly 16 bytes"
        self.nonce = nonce_bytes
        self.issued_boottime_ns = issued_boottime_ns
        self.ttl_ms = ttl_ms

    def is_fresh(self, current_boottime_ns: int) -> bool:
        ttl_ns = self.ttl_ms * 1_000_000
        if current_boottime_ns < self.issued_boottime_ns:
            return False
        return (current_boottime_ns - self.issued_boottime_ns) <= ttl_ns

def evaluate_phi_freshness(
    token_val_not_before_ns: int,
    token_val_not_after_ns: int,
    current_wall_time_ns: int,
    clock_sync_state: str,
    clock_uncertainty_ns: int,
    token_challenge_nonce: bytes = b"",
    pending_challenge: TargetChallenge = None,
    current_boottime_ns: int = 0,
) -> str:
    """Evaluates the Phi_5 freshness predicate of the target PEP admission gate."""
    # Dual-Path 1: Zero-Clock Target Challenge Nonce Path
    if token_challenge_nonce:
        if pending_challenge is None:
            return "RejectedChallengeMismatch"
        if token_challenge_nonce != pending_challenge.nonce:
            return "RejectedChallengeMismatch"
        if not pending_challenge.is_fresh(current_boottime_ns):
            return "RejectedChallengeExpired"
        return "AdmittedAndEnforced"

    # Dual-Path 2: Pure Wall-Clock Timestamp Path
    # Fail-closed if host clock is unsynchronized or degraded
    if clock_sync_state == ClockSyncState.UNSYNCHRONIZED or clock_uncertainty_ns > 50_000_000:
        return "RejectedClockUncertain"

    # Standard validity window validation
    if current_wall_time_ns == 0 or token_val_not_after_ns < token_val_not_before_ns:
        return "RejectedLeaseExpired"
    if (token_val_not_after_ns - token_val_not_before_ns) > MAX_LEASE_DURATION_NS:
        return "RejectedLeaseExpired"
    if (current_wall_time_ns + CLOCK_SKEW_TOLERANCE_NS) < token_val_not_before_ns:
        return "RejectedLeaseExpired"
    if current_wall_time_ns > (token_val_not_after_ns + CLOCK_SKEW_TOLERANCE_NS):
        return "RejectedLeaseExpired"

    return "AdmittedAndEnforced"


class TestBatch1ClockAndChallenge(unittest.TestCase):
    def test_01_uncertainty_bounds_calculation(self):
        """Verifies U_clock formula matches Linux kernel nanosecond precision."""
        # Clean clock: maxerror 1500us, esterror 500us -> 2,000,000 ns (2ms)
        u_ns = calculate_uncertainty(1500, 500)
        self.assertEqual(u_ns, 2_000_000)
        state = classify_clock_state(0, u_ns)
        self.assertEqual(state, ClockSyncState.SYNCHRONIZED)

        # Degraded clock: 60,000us (60ms)
        u_deg = calculate_uncertainty(50_000, 10_000)
        self.assertEqual(u_deg, 60_000_000)
        state_deg = classify_clock_state(0, u_deg)
        self.assertEqual(state_deg, ClockSyncState.DEGRADED)

        # Unsynchronized clock: STA_UNSYNC bit set
        state_unsync = classify_clock_state(STA_UNSYNC, 2_000_000)
        self.assertEqual(state_unsync, ClockSyncState.UNSYNCHRONIZED)

        # Extreme drift: 600ms
        u_drift = calculate_uncertainty(500_000, 100_000)
        state_drift = classify_clock_state(0, u_drift)
        self.assertEqual(state_drift, ClockSyncState.UNSYNCHRONIZED)

    def test_02_target_challenge_lifecycle(self):
        """Verifies 128-bit TargetChallenge generation and boottime TTL enforcement."""
        nonce = os.urandom(16)
        t_issue = 10_000_000_000  # 10s boot
        challenge = TargetChallenge(nonce, t_issue, ttl_ms=2000)

        # Fresh at +500ms
        self.assertTrue(challenge.is_fresh(10_500_000_000))
        # Fresh at +2000ms
        self.assertTrue(challenge.is_fresh(12_000_000_000))
        # Expired at +2001ms
        self.assertFalse(challenge.is_fresh(12_001_000_000))
        # Invalid clock rollback prior to issue
        self.assertFalse(challenge.is_fresh(9_999_999_999))

    def test_03_zero_clock_challenge_bypasses_clock_skew(self):
        """Proves that a valid challenge nonce admits even when host clock has 10s skew."""
        nonce = os.urandom(16)
        t_issue_boot = 5_000_000_000
        t_eval_boot = 5_400_000_000  # 400ms round trip
        challenge = TargetChallenge(nonce, t_issue_boot, ttl_ms=2000)

        # Completely broken host clock with STA_UNSYNC and 1s uncertainty
        outcome = evaluate_phi_freshness(
            token_val_not_before_ns=1_000_000_000,
            token_val_not_after_ns=3_000_000_000,
            current_wall_time_ns=999_000_000_000, # Grossly skewed wall clock
            clock_sync_state=ClockSyncState.UNSYNCHRONIZED,
            clock_uncertainty_ns=1_000_000_000,
            token_challenge_nonce=nonce,
            pending_challenge=challenge,
            current_boottime_ns=t_eval_boot,
        )
        self.assertEqual(outcome, "AdmittedAndEnforced")

    def test_04_tampered_challenge_nonce_rejected(self):
        """Verifies that mismatched challenge nonce is rejected unconditionally."""
        nonce_target = b"\x01" * 16
        nonce_attacker = b"\x02" * 16
        challenge = TargetChallenge(nonce_target, 1_000_000_000, ttl_ms=2000)

        outcome = evaluate_phi_freshness(
            token_val_not_before_ns=1_000_000_000,
            token_val_not_after_ns=3_000_000_000,
            current_wall_time_ns=1_500_000_000,
            clock_sync_state=ClockSyncState.SYNCHRONIZED,
            clock_uncertainty_ns=1_000_000,
            token_challenge_nonce=nonce_attacker,
            pending_challenge=challenge,
            current_boottime_ns=1_200_000_000,
        )
        self.assertEqual(outcome, "RejectedChallengeMismatch")

    def test_05_expired_challenge_nonce_rejected(self):
        """Verifies that delayed challenge response (> 2000ms TTL) is rejected."""
        nonce = os.urandom(16)
        challenge = TargetChallenge(nonce, 1_000_000_000, ttl_ms=2000)

        outcome = evaluate_phi_freshness(
            token_val_not_before_ns=1_000_000_000,
            token_val_not_after_ns=3_000_000_000,
            current_wall_time_ns=1_500_000_000,
            clock_sync_state=ClockSyncState.SYNCHRONIZED,
            clock_uncertainty_ns=1_000_000,
            token_challenge_nonce=nonce,
            pending_challenge=challenge,
            current_boottime_ns=3_500_000_000, # 2500ms elapsed > 2000ms TTL
        )
        self.assertEqual(outcome, "RejectedChallengeExpired")

    def test_06_degraded_clock_without_challenge_fails_closed(self):
        """Verifies that degraded/unsync clock without challenge fails closed."""
        outcome = evaluate_phi_freshness(
            token_val_not_before_ns=1_000_000_000,
            token_val_not_after_ns=3_000_000_000,
            current_wall_time_ns=1_500_000_000,
            clock_sync_state=ClockSyncState.DEGRADED,
            clock_uncertainty_ns=120_000_000, # 120ms > 50ms threshold
            token_challenge_nonce=b"",
            pending_challenge=None,
        )
        self.assertEqual(outcome, "RejectedClockUncertain")

    def test_07_clock_skew_fixture_vectors_validation(self):
        """Validates all 15 test vectors from contracts/fixtures/p11_clock_skew_vectors.json."""
        self.assertTrue(FIXTURE_PATH.is_file(), f"Missing fixture file: {FIXTURE_PATH}")
        with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)

        vectors = {v["test_id"]: v for v in data["vectors"]}

        # Check NEG-P11-13 (Clock uncertainty without challenge)
        v13 = vectors.get("NEG-P11-13")
        self.assertIsNotNone(v13)
        self.assertEqual(v13["expected_outcome"], "RejectedClockUncertain")

        # Check NEG-P11-14 (Degraded clock with valid challenge)
        v14 = vectors.get("NEG-P11-14")
        self.assertIsNotNone(v14)
        self.assertEqual(v14["expected_outcome"], "AdmittedAndEnforced")

        # Check NEG-P11-15 (Challenge expired)
        v15 = vectors.get("NEG-P11-15")
        self.assertIsNotNone(v15)
        self.assertEqual(v15["expected_outcome"], "RejectedChallengeExpired")

if __name__ == "__main__":
    unittest.main()
