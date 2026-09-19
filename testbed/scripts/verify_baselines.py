#!/usr/bin/env python3
"""
testbed/scripts/verify_baselines.py — Baseline Disjointness & Cryptographic Digest Validator
Governed by INV-P13-03, INV-P13-10, NEG-P13-06, NEG-P13-07.

This script enforces:
1. Strict structural subsumption across baseline ladder B0 -> B1 -> B2 -> B3 -> B4.
2. Prevention of baseline conflation (e.g. B1 enabling PEP enforcement).
3. Cryptographic integrity checking via SHA-256 digests in manifest.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

class BaselineError(Exception):
    """Base exception for baseline errors."""
    pass

class BaselineConflationError(BaselineError):
    """Raised when an ablated baseline enables downstream features (INV-P13-10, NEG-P13-06)."""
    pass

class BaselineIntegrityError(BaselineError):
    """Raised when a baseline JSON file has been mutated after manifest freezing (INV-P13-03, NEG-P13-07)."""
    pass


BASELINE_ORDER = ["B0", "B1", "B2", "B3", "B4"]
EXPECTED_FILES = {
    "B0": "b0_unprotected.json",
    "B1": "b1_detection_only.json",
    "B2": "b2_evidence_pipeline.json",
    "B3": "b3_causal_dag.json",
    "B4": "b4_pep_containment.json",
}

def load_baseline(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Baseline file missing: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        raise BaselineError(f"Malformed JSON in {path}: {e}")

def compute_file_hash(path: Path) -> str:
    content = path.read_bytes()
    return hashlib.sha256(content).hexdigest()

def validate_baseline_disjointness(configs: Dict[str, Dict[str, Any]]) -> List[str]:
    """
    Verifies that the internal baseline ladder respects strict progressive ablations:
    - B0: Zero zones, no BPF, no signing, no DAG, no PEP
    - B1: Zone 0 only, BPF attached, no signing, no DAG, no PEP
    - B2: Zone 0+1, BPF attached, DSSE signing, no DAG, no PEP
    - B3: Zone 0+1+2, BPF, DSSE, DAG active, no PEP
    - B4: All zones, BPF, DSSE, DAG, PEP active
    """
    warnings: List[str] = []

    # Check B0: must have all features disabled
    b0 = configs.get("B0", {})
    if b0.get("ebpf_probes_attached") or b0.get("pep_enforcement") or b0.get("cryptographic_signing") or b0.get("dag_analytical_engine"):
        raise BaselineConflationError("Baseline B0 must not enable eBPF, signing, DAG engine, or PEP enforcement.")

    # Check B1 (NEG-P13-06: B1 includes PEP containment hook or other downstream features)
    b1 = configs.get("B1", {})
    if not b1.get("ebpf_probes_attached"):
        raise BaselineConflationError("Baseline B1 must attach eBPF probes.")
    if b1.get("cryptographic_signing"):
        raise BaselineConflationError("Baseline B1 must not enable cryptographic signing.")
    if b1.get("dag_analytical_engine"):
        raise BaselineConflationError("Baseline B1 must not enable Zone 2 DAG analytical engine.")
    if b1.get("pep_enforcement"):
        raise BaselineConflationError(
            "Baseline B1 (Detection Only) conflates PEP containment hook. Ablation violated."
        )

    # Check B2: Zone 0 + Zone 1 (eBPF + signing, no DAG, no PEP)
    b2 = configs.get("B2", {})
    if not b2.get("ebpf_probes_attached"):
        raise BaselineConflationError("Baseline B2 must attach eBPF probes.")
    if not b2.get("cryptographic_signing"):
        raise BaselineConflationError("Baseline B2 must enable cryptographic signing.")
    if b2.get("dag_analytical_engine"):
        raise BaselineConflationError("Baseline B2 must not enable Zone 2 DAG analytical engine.")
    if b2.get("pep_enforcement"):
        raise BaselineConflationError("Baseline B2 must not enable PEP enforcement.")

    # Check B3: Zone 0 + Zone 1 + Zone 2 (eBPF + signing + DAG, no PEP)
    b3 = configs.get("B3", {})
    if not b3.get("ebpf_probes_attached"):
        raise BaselineConflationError("Baseline B3 must attach eBPF probes.")
    if not b3.get("cryptographic_signing"):
        raise BaselineConflationError("Baseline B3 must enable cryptographic signing.")
    if not b3.get("dag_analytical_engine"):
        raise BaselineConflationError("Baseline B3 must enable Zone 2 DAG analytical engine.")
    if b3.get("pep_enforcement"):
        raise BaselineConflationError("Baseline B3 must not enable PEP enforcement.")

    # Check B4: All zones active (eBPF + signing + DAG + PEP)
    b4 = configs.get("B4", {})
    if not b4.get("ebpf_probes_attached"):
        raise BaselineConflationError("Baseline B4 must attach eBPF probes.")
    if not b4.get("cryptographic_signing"):
        raise BaselineConflationError("Baseline B4 must enable cryptographic signing.")
    if not b4.get("dag_analytical_engine"):
        raise BaselineConflationError("Baseline B4 must enable Zone 2 DAG analytical engine.")
    if not b4.get("pep_enforcement"):
        raise BaselineConflationError("Baseline B4 must enable PEP enforcement.")

    return warnings

def generate_manifest(baselines_dir: Path) -> Dict[str, Any]:
    manifest = {
        "version": "1.0.0-BASELINE-MANIFEST",
        "description": "Cryptographic SHA-256 digest registry for K-ARGUS internal baseline ladder (B0-B4)",
        "baselines": {}
    }
    for bid, fname in EXPECTED_FILES.items():
        fpath = baselines_dir / fname
        if not fpath.exists():
            raise FileNotFoundError(f"Missing baseline file: {fpath}")
        f_hash = compute_file_hash(fpath)
        cfg = load_baseline(fpath)
        manifest["baselines"][bid] = {
            "file": fname,
            "sha256": f_hash,
            "name": cfg.get("name", ""),
            "zones_enabled": cfg.get("zones_enabled", []),
            "pep_enforcement": cfg.get("pep_enforcement", False),
        }
    return manifest

def verify_manifest_integrity(baselines_dir: Path, manifest_path: Path) -> None:
    if not manifest_path.exists():
        raise FileNotFoundError(f"Baseline manifest missing: {manifest_path}")
    
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    recorded_baselines = manifest_data.get("baselines", {})

    for bid, fname in EXPECTED_FILES.items():
        fpath = baselines_dir / fname
        if not fpath.exists():
            raise BaselineIntegrityError(f"Baseline file missing: {fname}")
        
        current_hash = compute_file_hash(fpath)
        recorded_entry = recorded_baselines.get(bid)
        if not recorded_entry:
            raise BaselineIntegrityError(f"Baseline {bid} not recorded in manifest.")
        
        expected_hash = recorded_entry.get("sha256")
        if current_hash != expected_hash:
            raise BaselineIntegrityError(
                f"Baseline mutation detected in {fname}! Current SHA-256 {current_hash} != {expected_hash}."
            )

def main() -> None:
    parser = argparse.ArgumentParser(description="K-ARGUS Baseline Ladder Disjointness & Integrity Validator")
    parser.add_argument("--dir", type=str, default="testbed/configs/baselines", help="Path to baselines directory")
    parser.add_argument("--generate-manifest", action="store_true", help="Generate or update manifest.json")
    parser.add_argument("--verify", action="store_true", help="Verify baseline disjointness and manifest integrity")

    args = parser.parse_args()
    bdir = Path(args.dir).resolve()
    manifest_path = bdir / "manifest.json"

    if not bdir.exists():
        print(f"✖ Directory {bdir} does not exist.", file=sys.stderr)
        sys.exit(1)

    # 1. Load all configs
    configs: Dict[str, Dict[str, Any]] = {}
    for bid, fname in EXPECTED_FILES.items():
        configs[bid] = load_baseline(bdir / fname)

    # 2. Check disjointness
    try:
        validate_baseline_disjointness(configs)
        print("✔ Baseline ladder disjointness validated across B0, B1, B2, B3, B4.")
    except BaselineError as e:
        print(f"✖ [DISJOINTNESS FAILED] {e.__class__.__name__}: {e}", file=sys.stderr)
        sys.exit(1)

    # 3. Generate manifest if requested
    if args.generate_manifest:
        manifest = generate_manifest(bdir)
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(f"✔ Cryptographic manifest generated and saved to {manifest_path}")

    # 4. Verify integrity if requested or default
    if args.verify or not args.generate_manifest:
        if not manifest_path.exists():
            manifest = generate_manifest(bdir)
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            print(f"✔ Initialized {manifest_path}")
        try:
            verify_manifest_integrity(bdir, manifest_path)
            print("✔ Baseline cryptographic integrity verified against manifest.json.")
        except BaselineError as e:
            print(f"✖ [INTEGRITY BREACH] {e.__class__.__name__}: {e}", file=sys.stderr)
            sys.exit(1)

if __name__ == "__main__":
    main()
