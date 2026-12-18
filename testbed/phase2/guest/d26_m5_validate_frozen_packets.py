# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
D26/M5 registered-packet integrity checks.

Checks registered artifact hashes, receipt-file presence and configured secret
patterns. These checks do not establish registry completeness, receipt semantics,
research validity or demo acceptance; those remain separate D26 obligations.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


@dataclasses.dataclass(frozen=True)
class PacketValidationResult:
    pass_dir: str
    pass_id: str
    four_tiers_present: bool
    artifacts_verified: int
    corrupted_artifacts: int
    canaries_found: int
    errors: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pass_dir": self.pass_dir,
            "pass_id": self.pass_id,
            "four_tiers_present": self.four_tiers_present,
            "artifacts_verified": self.artifacts_verified,
            "corrupted_artifacts": self.corrupted_artifacts,
            "canaries_found": self.canaries_found,
            "errors": self.errors,
            "status": "PASS" if (self.four_tiers_present and self.corrupted_artifacts == 0 and self.canaries_found == 0 and len(self.errors) == 0) else "FAIL",
        }


class FrozenPacketValidator:
    """Audits and cryptographically revalidates sealed run packets."""

    CANARY_PATTERN = re.compile(r"CANARY-[A-Za-z0-9_\-]+")
    PRIVATE_KEY_PATTERN = re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----")

    def __init__(
        self,
        execution_base_dir: Optional[str] = None,
        state_file_path: Optional[str] = None,
    ) -> None:
        self.execution_base_dir = execution_base_dir or os.path.join(
            REPO_ROOT, "docs", "project-state", "demo-phase-2-2026-11-02", "execution"
        )
        self.state_file_path = state_file_path or os.path.join(
            REPO_ROOT, ".agents", "plans", "phase-2-demo-state.json"
        )

    def get_registered_canonical_pass_dirs(self, milestone: Optional[str] = None) -> List[Tuple[str, str]]:
        """Extracts canonical pass directories from phase-2-demo-state.json."""
        if not os.path.exists(self.state_file_path):
            return []
        with open(self.state_file_path, "r", encoding="utf-8") as f:
            state = json.load(f)

        canonical_dirs: List[Tuple[str, str]] = []
        seen_dirs: Set[str] = set()

        for card_id, card in state.get("cards", {}).items():
            for p_id, pdata in card.get("passes", {}).items():
                if milestone and not p_id.startswith(milestone):
                    continue
                if pdata.get("status") != "PASS":
                    continue

                evidence = pdata.get("evidence", [])
                for ev in evidence:
                    ev_path = ev if isinstance(ev, str) else ev.get("path", "")
                    p_dir = os.path.dirname(os.path.join(REPO_ROOT, ev_path))
                    if p_dir not in seen_dirs and os.path.exists(p_dir):
                        seen_dirs.add(p_dir)
                        canonical_dirs.append((pdata["id"], p_dir))
                        break

        return canonical_dirs

    def validate_pass_directory(self, pass_id: str, pass_dir: str) -> PacketValidationResult:
        errors: List[str] = []

        required_receipts = [
            "verification-receipt.json",
            "review-receipt.json",
            "artifact-manifest.json",
            "acceptance-receipt.json",
        ]
        present_receipts = [r for r in required_receipts if os.path.exists(os.path.join(pass_dir, r))]
        four_tiers = len(present_receipts) == 4
        if not four_tiers:
            missing = set(required_receipts) - set(present_receipts)
            errors.append(f"Missing receipt tiers: {missing}")

        artifacts_verified = 0
        corrupted = 0
        canaries = 0

        # Validate artifact manifest hashes
        manifest_path = os.path.join(pass_dir, "artifact-manifest.json")
        if os.path.exists(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as f:
                    mdata = json.load(f)
                entries = mdata.get("artifacts") or mdata.get("sealed_artifacts") or mdata.get("files")
                if not isinstance(entries, list) or not entries:
                    raise ValueError("Missing nonempty artifact inventory")
                for art in entries:
                    rel_path = art.get("path")
                    expected_hash = art.get("sha256")
                    expected_bytes = art.get("bytes")
                    abs_path = os.path.join(REPO_ROOT, rel_path) if not os.path.isabs(rel_path) else rel_path

                    if not os.path.exists(abs_path):
                        errors.append(f"Artifact not found on disk: {rel_path}")
                        corrupted += 1
                        continue

                    with open(abs_path, "rb") as af:
                        content = af.read()
                    artifacts_verified += 1
                    if len(content) != expected_bytes:
                        errors.append(f"Byte mismatch in {rel_path}: expected {expected_bytes}, got {len(content)}")
                        corrupted += 1
                    actual_hash = hashlib.sha256(content).hexdigest()
                    if actual_hash != expected_hash:
                        errors.append(f"SHA-256 mismatch in {rel_path}: expected {expected_hash}, got {actual_hash}")
                        corrupted += 1

            except Exception as e:
                errors.append(f"Error parsing artifact manifest: {e}")

        # Security check: scan receipts for canary leaks or private keys
        for r_name in present_receipts:
            r_path = os.path.join(pass_dir, r_name)
            try:
                with open(r_path, "r", encoding="utf-8") as rf:
                    text = rf.read()
                if self.PRIVATE_KEY_PATTERN.search(text):
                    errors.append(f"Private key leaked in {r_name}")
                    canaries += 1
                if self.CANARY_PATTERN.search(text):
                    errors.append(f"Secret canary leaked in {r_name}")
                    canaries += 1
            except Exception as e:
                errors.append(f"Error reading receipt {r_name}: {e}")

        return PacketValidationResult(
            pass_dir=pass_dir,
            pass_id=pass_id,
            four_tiers_present=four_tiers,
            artifacts_verified=artifacts_verified,
            corrupted_artifacts=corrupted,
            canaries_found=canaries,
            errors=errors,
        )

    def run_full_validation(self, milestone: Optional[str] = None) -> Dict[str, Any]:
        t0 = time.perf_counter()
        registered = self.get_registered_canonical_pass_dirs(milestone=milestone)
        results: List[PacketValidationResult] = []

        for pid, pdir in registered:
            results.append(self.validate_pass_directory(pid, pdir))

        all_passed = all(r.to_dict()["status"] == "PASS" for r in results) and len(results) > 0
        total_artifacts = sum(r.artifacts_verified for r in results)
        total_corrupted = sum(r.corrupted_artifacts for r in results)
        total_canaries = sum(r.canaries_found for r in results)

        summary = {
            "validation_timestamp": time.time(),
            "milestone_filtered": milestone or "ALL",
            "canonical_passes_audited": len(results),
            "scope": "REGISTERED_PACKET_INTEGRITY",
            "total_artifacts_recomputed": total_artifacts,
            "corrupted_artifacts": total_corrupted,
            "canaries_leaked": total_canaries,
            "overall_status": "REGISTERED_PACKETS_VALID" if all_passed else "FAIL",
            "claims": {
                "demo_readiness": "NOT_ASSESSED",
                "p13_research_validity": "PENDING",
            },
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "pass_results": [r.to_dict() for r in results],
        }
        return summary
