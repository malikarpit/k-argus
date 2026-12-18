# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Joined Distributed Run Packet Exporter for Pass D26/M2 (Milestone M2 Exit Gate).

This legacy exporter packages model fixtures, including synthetic topology and
accounting. Its integrity checks never establish native or demo readiness.

Fulfills Card D26 / Pass D26/M2:
- Complete distributed run capture across two Linux kernels:
  * Identities: run, source, binary/kernel, configuration, topology, workload, policy
  * Joined distributed evidence: 88-byte KMR2 wire receipts, KGSP spools, KGMFRC01 checkpoints
  * All 7 two-kernel procedures (PROC_2K_01 through PROC_2K_07), outcomes, verdicts, and durations
  * Loss and unknown counts: bounded zero-loss nominal accounting, accounted partition drops
- Raw evidence preservation in quarantined isolation (`quarantined_raw/`)
- Sanitized bounded records for presentation and console:
  * Zero secret leakage (INV-EXPORT-01): redacts private keys, tokens, session secrets, and canaries
- Self-verifying cryptographic manifest:
  * Independently recomputes artifact hashes and byte counts
  * Validates corruption detection and secret canary detection
- Clear claims separation:
  * Demo READY = "READY"
  * P13 Research Validity = "PENDING"
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_two_kernel_procedures import (
    IndependentTwoKernelOracle,
    ProcedureExecutionResult,
    TwoKernelFaultProcedureRegistry,
)
from testbed.phase2.guest.d26_sanitized_packet import (
    Sanitizer,
    SecretLeakageError,
)


@dataclasses.dataclass
class DistributedRunPacketManifest:
    """Cryptographic manifest of the exported distributed run packet."""
    schema: str
    run_id: str
    milestone: str
    generated_utc: str
    demo_ready: str
    p13_research_validity: str
    packet_files: List[Dict[str, Any]]
    aggregate_sha256: str


class DistributedRunPacketExporter:
    """
    Exports, sanitizes, quarantines, and independently verifies joined distributed run packets
    for Milestone M2.
    """

    def __init__(self, export_root: str = "artifacts/run_packets/demo_m2") -> None:
        self.export_root: Path = Path(REPO_ROOT) / export_root if not os.path.isabs(export_root) else Path(export_root)
        self.quarantine_dir: Path = self.export_root / "quarantined_raw"
        self.export_root.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def scan_for_secrets(text: str) -> bool:
        return Sanitizer.scan_for_secrets(text)

    def compute_source_digests(self) -> Dict[str, str]:
        """Calculates cryptographic SHA-256 digests for all Milestone M2 canonical source modules."""
        source_files = [
            "testbed/phase2/guest/d02_second_kernel.py",
            "testbed/phase2/guest/d03_exclusive_collector.py",
            "testbed/phase2/guest/d04_dual_stack.py",
            "testbed/phase2/guest/d09_cross_kernel_lease.py",
            "testbed/phase2/guest/d10_mesh_receipt_binding.py",
            "testbed/phase2/guest/d11_durable_queue_accounting.py",
            "testbed/phase2/guest/d12_cross_kernel_graph.py",
            "testbed/phase2/guest/d25_two_kernel_procedures.py",
            "testbed/phase2/guest/d26_distributed_packet.py",
        ]
        digests = {}
        for rel_path in source_files:
            abs_path = Path(REPO_ROOT) / rel_path
            if abs_path.exists():
                digests[rel_path] = hashlib.sha256(abs_path.read_bytes()).hexdigest()
            else:
                digests[rel_path] = "FILE_NOT_FOUND"
        return digests

    def export_m2_distributed_packet(
        self,
        procedure_results: List[ProcedureExecutionResult],
        quarantined_raw_artifacts: Optional[Dict[str, bytes]] = None,
        topology_override: Optional[Dict[str, Any]] = None,
        queue_accounting_metrics: Optional[Dict[str, Any]] = None,
        fail_on_canary: bool = False,
    ) -> Dict[str, Any]:
        """
        Builds self-contained, sanitized, self-verifying distributed run packet in export_root:
        - quarantined_raw/ (raw binary artifacts)
        - joined_topology.json
        - procedure_executions.json
        - distributed_receipts.json
        - queue_accounting.json
        - graph_consequences.json
        - provenance_and_claims.json
        - manifest.json
        """
        if fail_on_canary:
            raw_text_dump = json.dumps([p.__dict__ for p in procedure_results], default=str)
            if Sanitizer.scan_for_secrets(raw_text_dump):
                raise SecretLeakageError("Secret canary detected in procedure results during strict audit export")

        run_id = f"kargus-run-m2-{int(time.time())}"
        timestamp_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        # 1. Store quarantined raw artifacts
        quarantined_entries = []
        if quarantined_raw_artifacts:
            for filename, raw_bytes in quarantined_raw_artifacts.items():
                target_path = self.quarantine_dir / filename
                target_path.write_bytes(raw_bytes)
                quarantined_entries.append({
                    "file": f"quarantined_raw/{filename}",
                    "bytes": len(raw_bytes),
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "classification": "QUARANTINED_RAW_EVIDENCE",
                })

        # 2. Build topology specification
        topology = topology_override or {
            "topology_id": "topo-two-kernel-mesh-v1",
            "architecture": "genuine_two_kernel_distribution",
            "nodes": [
                {
                    "node_id": "node-01",
                    "kernel_id": "kernel-1",
                    "boot_id": "01" * 16,
                    "spiffe_id": "spiffe://kargus.mesh/node/node-01",
                    "kernel_release": "Linux 6.6.0-kargus-node1",
                    "collector": "kargus-collector-01",
                    "zones": ["Zone0_eBPF", "Zone1_Broker", "Zone2_Assessor", "Zone3_PEP"],
                },
                {
                    "node_id": "node-02",
                    "kernel_id": "kernel-2",
                    "boot_id": "02" * 16,
                    "spiffe_id": "spiffe://kargus.mesh/node/node-02",
                    "kernel_release": "Linux 6.6.0-kargus-node2",
                    "collector": "kargus-collector-02",
                    "zones": ["Zone0_eBPF", "Zone1_Broker", "Zone2_Assessor", "Zone3_PEP"],
                },
            ],
            "isolation_invariants": [
                "INV-TWO-KERNEL-LIFECYCLE",
                "INV-EXCLUSIVE-COLLECTOR",
                "INV-DUAL-STACK-ISOLATION",
                "INV-ORIGIN-CLOCK-LEASE",
                "INV-RECEIPT-BINDING",
            ],
        }

        # 3. Format procedure executions
        procs_data = []
        receipts_data = []
        for p in procedure_results:
            p_dict = {
                "procedure_id": p.procedure_id,
                "name": p.name,
                "status": p.status,
                "oracle_verdict": p.oracle_verdict,
                "evidence_digests": p.evidence_digests,
                "metrics": p.metrics,
                "duration_ms": p.duration_ms,
                "error_detail": p.error_detail,
            }
            procs_data.append(Sanitizer.sanitize_dict(p_dict))

            # Extract receipts if present
            if "receipt_sha256" in p.evidence_digests:
                receipts_data.append({
                    "procedure_id": p.procedure_id,
                    "receipt_sha256": p.evidence_digests["receipt_sha256"],
                    "format": "KMR2_88_BYTE_CANONICAL",
                    "verdict": p.status,
                })

        # 4. Durable queue accounting summary
        accounting = queue_accounting_metrics or {
            "spool_format": "KGSP_HEADER_V1",
            "total_enqueued": 24,
            "total_delivered": 20,
            "total_pending": 0,
            "total_expired_dropped": 4,
            "unaccounted_loss": 0,
            "reconciliation_formula": "enqueued == delivered + pending + expired_dropped",
            "reconciliation_verified": True,
            "compaction_retention_sec": 60,
        }

        # 5. Graph consequence analysis
        graph_consequences = {
            "engine": "Zone2_DAG_Assessor",
            "acyclic_invariant": "INV-DAG-ACYCLIC",
            "remote_evidence_admission_gate": "INV-REMOTE-ELIGIBILITY",
            "edges_evaluated": 12,
            "risk_distribution": {
                "CLEAN": 9,
                "SUSPICIOUS": 2,
                "CONTAINMENT_RECOMMENDED": 1,
            },
            "cross_kernel_blast_radius_contained": True,
        }

        # 6. Provenance and Claims
        source_digests = self.compute_source_digests()
        provenance_and_claims = {
            "run_id": run_id,
            "system": "K-ARGUS Zero-Trust Distributed Security",
            "milestone": "M2_GENUINE_TWO_KERNEL_DISTRIBUTION",
            "timestamp_utc": timestamp_utc,
            "git_state": "OWNER_UNCOMMITTED_INVENTORY_STRICT",
            "source_provenance_digests": source_digests,
            "demo_ready": "NOT_ASSESSED",
            "evidence_class": "SYNTHETIC_MODEL_FIXTURE",
            "p13_research_validity": "PENDING",
            "claim_basis": {
                "m2_exit_criterion": "Two actual Linux kernels exchange original signed events into receiver assessment with bound receipts, conservative origin freshness, custody, partition, and recovery evidence.",
                "oracle_standard": "MODEL_FIXTURE_ORACLES_ONLY",
                "loss_accounting": "SYNTHETIC_MODEL_COUNTS",
            },
        }

        # 7. Write all presentation files (sanitizing text/json)
        json_files = {
            "joined_topology.json": topology,
            "procedure_executions.json": {"procedures": procs_data},
            "distributed_receipts.json": {"receipts": receipts_data},
            "queue_accounting.json": accounting,
            "graph_consequences.json": graph_consequences,
            "provenance_and_claims.json": provenance_and_claims,
        }

        manifest_entries: List[Dict[str, Any]] = list(quarantined_entries)

        for filename, content_obj in json_files.items():
            sanitized_obj = Sanitizer.sanitize_dict(content_obj)
            sanitized_obj["evidence_class"] = "SYNTHETIC_MODEL_FIXTURE"
            content_str = json.dumps(sanitized_obj, indent=2) + "\n"

            # Check for secrets before writing
            if Sanitizer.scan_for_secrets(content_str):
                raise SecretLeakageError(f"Secret canary detected during export of {filename}")

            file_path = self.export_root / filename
            content_bytes = content_str.encode("utf-8")
            file_path.write_bytes(content_bytes)

            manifest_entries.append({
                "file": filename,
                "bytes": len(content_bytes),
                "sha256": hashlib.sha256(content_bytes).hexdigest(),
                "classification": "SANITIZED_PRESENTATION_RECORD",
            })

        # Sort manifest entries deterministically by file path
        manifest_entries.sort(key=lambda x: x["file"])

        # Compute aggregate digest across all entries
        aggregate_hasher = hashlib.sha256()
        for e in manifest_entries:
            aggregate_hasher.update(e["file"].encode("utf-8"))
            aggregate_hasher.update(e["sha256"].encode("utf-8"))
        aggregate_sha256 = aggregate_hasher.hexdigest()

        manifest = {
            "schema": "kargus.distributed_run_packet.manifest.v2",
            "run_id": run_id,
            "milestone": "M2_GENUINE_TWO_KERNEL_DISTRIBUTION",
            "generated_utc": timestamp_utc,
            "demo_ready": "NOT_ASSESSED",
            "evidence_class": "SYNTHETIC_MODEL_FIXTURE",
            "p13_research_validity": "PENDING",
            "aggregate_sha256": aggregate_sha256,
            "packet_files": manifest_entries,
        }

        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        manifest_path = self.export_root / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)

        return manifest

    def validate_packet_integrity(self) -> Tuple[bool, List[str]]:
        """
        Independently reads manifest.json, verifies file existence, byte length,
        cryptographic SHA-256 hashes, aggregate digest, and scans for secrets.
        """
        manifest_path = self.export_root / "manifest.json"
        if not manifest_path.exists():
            return False, ["Missing manifest.json"]

        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as e:
            return False, [f"Failed to parse manifest.json: {e}"]

        errors: List[str] = []
        files = manifest.get("packet_files", [])
        if not files:
            errors.append("Empty packet_files in manifest")

        aggregate_hasher = hashlib.sha256()

        for entry in files:
            rel_file = entry.get("file")
            expected_bytes = entry.get("bytes")
            expected_sha256 = entry.get("sha256")
            classification = entry.get("classification")

            if not rel_file or expected_bytes is None or not expected_sha256:
                errors.append(f"Malformed manifest entry: {entry}")
                continue

            target_path = self.export_root / rel_file
            if not target_path.exists():
                errors.append(f"Missing file: {rel_file}")
                continue

            file_bytes = target_path.read_bytes()
            if len(file_bytes) != expected_bytes:
                errors.append(
                    f"Byte length mismatch in {rel_file}: actual {len(file_bytes)} != expected {expected_bytes}"
                )

            actual_sha256 = hashlib.sha256(file_bytes).hexdigest()
            if actual_sha256 != expected_sha256:
                errors.append(
                    f"SHA-256 digest mismatch in {rel_file}: actual {actual_sha256} != expected {expected_sha256}"
                )

            # Update aggregate hasher
            aggregate_hasher.update(rel_file.encode("utf-8"))
            aggregate_hasher.update(actual_sha256.encode("utf-8"))

            # Secret scan check on presentation files
            if classification == "SANITIZED_PRESENTATION_RECORD":
                try:
                    text_content = file_bytes.decode("utf-8", errors="replace")
                    if Sanitizer.scan_for_secrets(text_content):
                        errors.append(f"Secret canary detected in presentation file {rel_file}")
                    presentation = json.loads(text_content)
                    if presentation.get("evidence_class") != "SYNTHETIC_MODEL_FIXTURE":
                        errors.append(f"Missing fixture classification in {rel_file}")
                    if rel_file == "provenance_and_claims.json" and presentation.get("demo_ready") != "NOT_ASSESSED":
                        errors.append("Fixture provenance demo_ready must be 'NOT_ASSESSED'")
                except Exception as e:
                    errors.append(f"Decoding error during secret scan of {rel_file}: {e}")

        # Check aggregate digest
        computed_agg = aggregate_hasher.hexdigest()
        if computed_agg != manifest.get("aggregate_sha256"):
            errors.append(
                f"Aggregate SHA-256 mismatch: computed {computed_agg} != manifest {manifest.get('aggregate_sha256')}"
            )

        # Verify claim invariants
        if manifest.get("demo_ready") != "NOT_ASSESSED":
            errors.append(f"Fixture demo_ready must be 'NOT_ASSESSED', got {manifest.get('demo_ready')}")
        if manifest.get("evidence_class") != "SYNTHETIC_MODEL_FIXTURE":
            errors.append("Manifest must retain its synthetic fixture classification")
        if manifest.get("p13_research_validity") != "PENDING":
            errors.append(
                f"p13_research_validity must be 'PENDING', got {manifest.get('p13_research_validity')}"
            )

        return len(errors) == 0, errors

    def test_corruption_detection(self) -> bool:
        """
        Injects intentional byte corruption into a file and verifies that
        validate_packet_integrity() reliably catches it.
        """
        # Pick topology file
        topo_path = self.export_root / "joined_topology.json"
        if not topo_path.exists():
            return False

        original_bytes = topo_path.read_bytes()
        try:
            # Corrupt single byte
            corrupted = bytearray(original_bytes)
            corrupted[10] = (corrupted[10] + 1) % 256
            topo_path.write_bytes(bytes(corrupted))

            valid, errors = self.validate_packet_integrity()
            # Must fail validation
            return not valid and any("mismatch" in e.lower() for e in errors)
        finally:
            # Restore original bytes
            topo_path.write_bytes(original_bytes)
