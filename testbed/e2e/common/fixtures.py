# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Test fixtures, certificates, and multi-schema scenario generators.
"""

import datetime
from typing import Dict, Any, Tuple
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def generate_spiffe_cert_chain(
    spiffe_id: str = "spiffe://kargus.cluster.local/ns/prod/sa/kargus-node-1",
    include_intermediate: bool = True,
    intermediate_is_ca: bool = True,
) -> Tuple[bytes, bytes, bytes, ed25519.Ed25519PrivateKey]:
    """
    Generates a 3-tier or 2-tier certificate hierarchy:
    Root CA -> [Intermediate CA] -> Leaf Certificate with SPIFFE URI SAN.
    Returns (root_pem, intermediate_pem, leaf_pem, leaf_private_key).
    """
    one_day = datetime.timedelta(days=1)
    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Root CA
    root_key = ed25519.Ed25519PrivateKey.generate()
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "K-ARGUS Root CA")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(1000)
        .not_valid_before(now - one_day)
        .not_valid_after(now + 365 * one_day)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(root_key, None)
    )

    if not include_intermediate:
        # Direct leaf from root
        leaf_key = ed25519.Ed25519PrivateKey.generate()
        leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kargus-node-leaf")])
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(leaf_name)
            .issuer_name(root_name)
            .public_key(leaf_key.public_key())
            .serial_number(1001)
            .not_valid_before(now - one_day)
            .not_valid_after(now + 30 * one_day)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]),
                critical=False,
            )
            .sign(root_key, None)
        )
        return (
            root_cert.public_bytes(serialization.Encoding.PEM),
            b"",
            leaf_cert.public_bytes(serialization.Encoding.PEM),
            leaf_key,
        )

    # 2. Intermediate CA
    inter_key = ed25519.Ed25519PrivateKey.generate()
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "K-ARGUS Intermediate CA")])
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(root_name)
        .public_key(inter_key.public_key())
        .serial_number(1001)
        .not_valid_before(now - one_day)
        .not_valid_after(now + 180 * one_day)
        .add_extension(x509.BasicConstraints(ca=intermediate_is_ca, path_length=0 if intermediate_is_ca else None), critical=True)
        .sign(root_key, None)
    )

    # 3. Leaf Certificate
    leaf_key = ed25519.Ed25519PrivateKey.generate()
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kargus-node-leaf")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(inter_name)
        .public_key(leaf_key.public_key())
        .serial_number(1002)
        .not_valid_before(now - one_day)
        .not_valid_after(now + 30 * one_day)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]),
            critical=False,
        )
        .sign(inter_key, None)
    )

    return (
        root_cert.public_bytes(serialization.Encoding.PEM),
        inter_cert.public_bytes(serialization.Encoding.PEM),
        leaf_cert.public_bytes(serialization.Encoding.PEM),
        leaf_key,
    )


def create_performance_run_record(
    run_id: str = "RUN-P12-C01-SEED10001",
    latency_p99_us: float = 18.5,
    cpu_overhead_pct: float = 0.42,
    events_per_sec: int = 1000,
) -> Dict[str, Any]:
    """Generates a valid `kargus.performance.run.v1` schema record."""
    return {
        "schema": "kargus.performance.run.v1",
        "metadata": {
            "run_id": run_id,
            "timestamp": "2026-10-28T14:00:00Z",
            "environment": "linux_x86_64_production",
            "cluster_nodes": 10,
        },
        "workload": {
            "type": "synthetic_event_stream",
            "target_rate_eps": events_per_sec,
            "duration_sec": 60,
            "total_events": events_per_sec * 60,
        },
        "metrics": {
            "latency_p50_us": latency_p99_us * 0.6,
            "latency_p95_us": latency_p99_us * 0.85,
            "latency_p99_us": latency_p99_us,
            "cpu_overhead_pct": cpu_overhead_pct,
            "memory_resident_mb": 28.4,
            "ring_buffer_drops": 0,
        },
        "verdict": {
            "status": "PASS",
            "claim_ids": ["RC-01", "RC-12"],
        },
    }


def create_adversarial_trial_record(
    trial_id: str = "RUN-TRIAL-P10-ATTACK01",
    attack_type: str = "process_tree_masquerade",
    containment_tier: str = "E1",
    containment_latency_ms: float = 4.2,
    success: bool = True,
) -> Dict[str, Any]:
    """Generates a valid `kargus.adversarial.trial.v1` schema record."""
    return {
        "schema": "kargus.adversarial.trial.v1",
        "metadata": {
            "trial_id": trial_id,
            "timestamp": "2026-10-28T14:10:00Z",
            "attacker_profile": "byzantine_compromised_worker",
        },
        "adversarial_scenario": {
            "attack_type": attack_type,
            "injected_events": 250,
            "deceptive_proposals": 12,
        },
        "containment_outcome": {
            "contained": success,
            "enforced_tier": containment_tier,
            "containment_latency_ms": containment_latency_ms,
            "false_positive_count": 0,
            "collusion_blocked": True,
        },
        "verdict": {
            "status": "PASS" if success else "FAIL",
            "claim_ids": ["RC-04", "RC-10"],
        },
    }


def create_partition_trial_record(
    trial_id: str = "RUN-TRIAL-P11-PART01",
    split_ratio: str = "7:3",
    fail_closed: bool = True,
) -> Dict[str, Any]:
    """Generates a valid `kargus.partition.trial.v1` schema record."""
    return {
        "schema": "kargus.partition.trial.v1",
        "metadata": {
            "trial_id": trial_id,
            "timestamp": "2026-10-28T14:20:00Z",
            "topology": "asymmetric_split_brain_simulation",
        },
        "partition_conditions": {
            "split_ratio": split_ratio,
            "duration_sec": 30,
            "dropped_heartbeats": 15,
        },
        "recovery_status": {
            "minority_partition_action": "SAFE_HOLD" if fail_closed else "UNPROTECTED",
            "reconciliation_time_ms": 120.5,
            "split_brain_detected": True,
            "unauthorized_actuations": 0,
        },
        "verdict": {
            "status": "PASS" if fail_closed else "FAIL",
            "claim_ids": ["RC-08", "RC-11"],
        },
    }
