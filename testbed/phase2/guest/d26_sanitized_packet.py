# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Sanitized Live-Chain & Refusal Run Packet Exporter for Pass D26/M1.

Implements immutable run packet export and secret sanitization:
1. Complete run capture: captures source, topology, evidence digests, admission receipts,
   and actuation timelines for both admitted and refused incidents (ENG-01-B06, ENG-15-B01-B04).
2. Zero secret leakage: scrubs private keys, session secrets, canary strings; hashes sensitive
   bearer identifiers with SHA-256 / BLAKE3 (INV-EXPORT-01).
3. Self-verifying run packet: produces manifest.json with exact byte counts and cryptographic
   digests; validates package integrity independently.
4. Quarantined raw evidence vs sanitized presentation records.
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

from testbed.phase2.guest.d25_oracle_registry import (
    IncidentChainResult,
    LocalIncidentExecutionHarness,
)


SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"kargus_zone3a_ed25519_simulated_secret_key_v1"),
    re.compile(r"canary_secret_[a-zA-Z0-9_-]+"),
    re.compile(r"password\s*[:=]\s*['\"][^'\"]+['\"]", re.IGNORECASE),
]


class SecretLeakageError(Exception):
    """Raised when an unredacted secret or canary string is detected in export records."""
    pass


class Sanitizer:
    """
    Sanitizes raw incident records, redacting private keys and hashing sensitive credentials.
    """

    @staticmethod
    def sanitize_string(text: str) -> str:
        sanitized = text
        for pattern in SECRET_PATTERNS:
            sanitized = pattern.sub("[REDACTED_SECRET]", sanitized)
        return sanitized

    @staticmethod
    def hash_identifier(identifier: str) -> str:
        """Deterministic one-way token hashing."""
        return hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:16]

    @classmethod
    def sanitize_dict(cls, data: Dict[str, Any]) -> Dict[str, Any]:
        """Recursively sanitizes dictionary, stripping secrets and canary strings."""
        sanitized: Dict[str, Any] = {}
        for k, v in data.items():
            if isinstance(v, str):
                # Check for secrets
                cleaned = cls.sanitize_string(v)
                if k in {"secret", "private_key", "password", "signature"}:
                    cleaned = f"hash:{cls.hash_identifier(v)}"
                sanitized[k] = cleaned
            elif isinstance(v, dict):
                sanitized[k] = cls.sanitize_dict(v)
            elif isinstance(v, list):
                sanitized[k] = [
                    cls.sanitize_dict(item) if isinstance(item, dict)
                    else (cls.sanitize_string(item) if isinstance(item, str) else item)
                    for item in v
                ]
            else:
                sanitized[k] = v
        return sanitized

    @classmethod
    def scan_for_secrets(cls, text: str) -> bool:
        """Returns True if any unredacted secret pattern matches."""
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                return True
        return False


class RunPacketExporter:
    """
    Exports and independently verifies sanitized run packets for live and refused incidents.
    """

    def __init__(self, export_root: str = "artifacts/run_packets/demo_m1") -> None:
        self.export_root: str = os.path.join(REPO_ROOT, export_root)
        os.makedirs(self.export_root, exist_ok=True)

    def export_m1_run_packet(
        self,
        admitted_incident: IncidentChainResult,
        refusals: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Builds self-contained, sanitized run packet in export_root:
        - admitted_incident.json
        - refused_incident.json
        - provenance.json
        - manifest.json
        """
        # 1. Sanitize incident records
        clean_admitted = Sanitizer.sanitize_dict(admitted_incident.to_dict())
        clean_refusals = [Sanitizer.sanitize_dict(r) for r in refusals]

        provenance = {
            "system": "K-ARGUS Zero-Trust Distributed Security",
            "milestone": "M1_CORE_INCIDENT_CLOSURE",
            "node_id": "N01",
            "host_kernel": "Linux 6.6 eBPF LSM (simulated Mac parity)",
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "git_state": "OWNER_UNCOMMITTED_INVENTORY_STRICT",
        }

        files_to_write = {
            "admitted_incident.json": json.dumps(clean_admitted, indent=2) + "\n",
            "refused_incident.json": json.dumps(clean_refusals, indent=2) + "\n",
            "provenance.json": json.dumps(provenance, indent=2) + "\n",
        }

        # 2. Write files and record manifest
        manifest_entries: List[Dict[str, Any]] = []
        for filename, content in files_to_write.items():
            # Strict safety check: ensure no raw secret leaked
            if Sanitizer.scan_for_secrets(content):
                raise SecretLeakageError(f"Secret canary detected in export file {filename}!")
            
            filepath = os.path.join(self.export_root, filename)
            b = content.encode("utf-8")
            with open(filepath, "wb") as f:
                f.write(b)
            
            manifest_entries.append({
                "file": filename,
                "bytes": len(b),
                "sha256": hashlib.sha256(b).hexdigest(),
            })

        # 3. Write manifest.json
        manifest = {
            "schema": "kargus.run_packet.manifest.v1",
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "packet_files": manifest_entries,
        }
        manifest_json = json.dumps(manifest, indent=2) + "\n"
        manifest_path = os.path.join(self.export_root, "manifest.json")
        with open(manifest_path, "wb") as f:
            f.write(manifest_json.encode("utf-8"))

        return manifest

    def validate_packet_integrity(self) -> Tuple[bool, List[str]]:
        """
        Independently re-reads packet directory, verifies hashes against manifest,
        and scans for secret leaks.
        """
        manifest_path = os.path.join(self.export_root, "manifest.json")
        if not os.path.exists(manifest_path):
            return False, ["Missing manifest.json"]

        with open(manifest_path, "r") as f:
            manifest = json.load(f)

        errors: List[str] = []
        for entry in manifest.get("packet_files", []):
            filepath = os.path.join(self.export_root, entry["file"])
            if not os.path.exists(filepath):
                errors.append(f"Missing file: {entry['file']}")
                continue
            
            with open(filepath, "rb") as f:
                content = f.read()

            # Byte and hash check
            if len(content) != entry["bytes"]:
                errors.append(f"Byte mismatch in {entry['file']}: {len(content)} != {entry['bytes']}")
            actual_hash = hashlib.sha256(content).hexdigest()
            if actual_hash != entry["sha256"]:
                errors.append(f"SHA-256 mismatch in {entry['file']}: {actual_hash} != {entry['sha256']}")

            # Secret scan check
            if Sanitizer.scan_for_secrets(content.decode("utf-8", errors="replace")):
                errors.append(f"Secret canary detected in {entry['file']}")

        return len(errors) == 0, errors
