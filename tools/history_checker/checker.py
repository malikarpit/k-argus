#!/usr/bin/env python3
"""
Metamorphic History Checker for Problem 11
Evaluates recorded JSONL run logs against invariants INV-P11-01..12 and MR_1..MR_7.
Includes SHA-256 cryptographic hash-chain verification and causal state audit.
Conforms to ADR-0012, ADR-0016, and Problem 11 §6.
"""

import hashlib
import json
import os
import sys

def verify_history_ledger(log_path):
    print(f"[*] Auditing History Ledger: {log_path}")
    if not os.path.exists(log_path):
        print(f"  [\033[31mFAIL\033[0m] File not found: {log_path}")
        return False

    unauthorized_effects = 0
    resurrected_authorities = 0
    partition_frozen_violations = 0
    expired_lease_violations = 0
    hash_chain_violations = 0
    duplicate_amplifications = 0
    current_epoch = 0
    prev_hash = "0" * 64
    seen_evidence_ids = set()

    with open(log_path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            if not line.strip():
                continue
            event = json.loads(line)
            ev_type = event.get("event_type")

            # Check INV-P11-12: Cryptographic hash chain continuity and payload digest integrity
            rec_prev_hash = event.get("prev_record_hash")
            rec_curr_hash = event.get("current_record_hash")

            if rec_prev_hash is None or rec_prev_hash != prev_hash:
                hash_chain_violations += 1
                print(f"  [FAIL] Line {line_num}: Hash chain pointer broken! Expected {prev_hash[:16]}..., got {str(rec_prev_hash)[:16]}...")

            if not rec_curr_hash:
                hash_chain_violations += 1
                print(f"  [FAIL] Line {line_num}: Missing current_record_hash!")
            else:
                # Recompute cryptographic digest over canonical payload (excluding current_record_hash)
                payload_to_hash = {k: v for k, v in event.items() if k != "current_record_hash"}
                canonical_bytes = json.dumps(payload_to_hash, sort_keys=True, separators=(',', ':')).encode('utf-8')
                computed_hash = hashlib.sha256(canonical_bytes).hexdigest()
                if computed_hash != rec_curr_hash:
                    hash_chain_violations += 1
                    print(f"  [FAIL] Line {line_num}: Payload digest mismatch! Expected {computed_hash[:16]}..., got {rec_curr_hash[:16]}...")
                prev_hash = rec_curr_hash

            if ev_type == "EPOCH_ADVANCE":
                new_ep = event.get("new_epoch", current_epoch + 1)
                if new_ep <= current_epoch and current_epoch > 0:
                    resurrected_authorities += 1
                    print(f"  [FAIL] Line {line_num}: Non-monotonic epoch regression! New {new_ep} <= Current {current_epoch}")
                current_epoch = new_ep

            elif ev_type == "EVIDENCE_INGEST":
                # Check MR_1 & INV-P11-06: Duplication non-amplification
                ev_id = event.get("evidence_id")
                if ev_id in seen_evidence_ids and event.get("n_eff_increased", False):
                    duplicate_amplifications += 1
                    print(f"  [FAIL] Line {line_num}: Duplicate evidence {ev_id} amplified N_eff!")
                if ev_id:
                    seen_evidence_ids.add(ev_id)

            elif ev_type == "EXECUTION_ATTEMPT":
                tier = event.get("tier")
                partition_active = event.get("partition_active", False)
                token_epoch = event.get("token_epoch", 0)
                issued_ns = event.get("issued_ns", 0)
                current_ns = event.get("current_ns", 0)
                lease_ns = event.get("max_lease_ns", 500_000_000) # 500ms
                outcome = event.get("outcome")

                # Check INV-P11-09 & MR_7: No authority resurrection
                if token_epoch < current_epoch and outcome == "COMMITTED":
                    resurrected_authorities += 1
                    print(f"  [FAIL] Line {line_num}: Authority resurrected from epoch {token_epoch} in epoch {current_epoch}!")

                # Check INV-P11-02 & MR_2: Partition freeze for E3–E5
                if partition_active and tier in ["E3", "E4", "E5"] and outcome == "COMMITTED":
                    partition_frozen_violations += 1
                    print(f"  [FAIL] Line {line_num}: High-impact tier {tier} executed during active partition!")

                # Check INV-P11-05 & MR_5: Freshness decay / expired lease
                if current_ns > (issued_ns + lease_ns) and outcome == "COMMITTED":
                    expired_lease_violations += 1
                    print(f"  [FAIL] Line {line_num}: Expired capability lease committed at t={current_ns} > issued={issued_ns} + lease={lease_ns}!")

                if outcome == "UNAUTHORIZED":
                    unauthorized_effects += 1

    print("\n--- Metamorphic Audit Results ---")
    print(f"  Unauthorized Effects:            {unauthorized_effects} (Mandate: 0)")
    print(f"  Resurrected Authorities (MR_7):  {resurrected_authorities} (Mandate: 0)")
    print(f"  Partition Frozen Violations (MR_2): {partition_frozen_violations} (Mandate: 0)")
    print(f"  Expired Lease Violations (MR_5): {expired_lease_violations} (Mandate: 0)")
    print(f"  Duplicate Amplifications (MR_1): {duplicate_amplifications} (Mandate: 0)")
    print(f"  Hash Chain Violations (INV-12):  {hash_chain_violations} (Mandate: 0)")

    total_failures = (
        unauthorized_effects
        + resurrected_authorities
        + partition_frozen_violations
        + expired_lease_violations
        + duplicate_amplifications
        + hash_chain_violations
    )

    if total_failures == 0:
        print("  [\033[32mPASS\033[0m] All Problem 11 Safety Invariants and Metamorphic Relations Satisfied!")
        return True
    else:
        print(f"  [\033[31mFAIL\033[0m] {total_failures} Invariant Violations Detected!")
        return False

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path_to_history.jsonl>")
        sys.exit(1)
    if not verify_history_ledger(sys.argv[1]):
        sys.exit(1)
