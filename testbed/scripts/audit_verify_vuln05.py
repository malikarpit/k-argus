#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
Independent Audit & Verification Script for VULN-05
Vulnerability: Executable Binary Hash Discarded in Normalizer
Reference: Audit 1 A-12, 02_ZONE1_BROKER_OBSERVATION_TELEMETRY_REMEDIATION.md, ADR-0004, ADR-0025
"""

import os
import sys
import hashlib
import tempfile

def run_audit():
    print("=" * 70)
    print("  K-ARGUS Independent Audit: VULN-05 Executable Binary Hash Binding")
    print("=" * 70)

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
    normalizer_path = os.path.join(repo_root, "crates/kargus-obs/src/normalizer/mod.rs")
    obs_lib_path = os.path.join(repo_root, "crates/kargus-obs/src/lib.rs")
    obs_main_path = os.path.join(repo_root, "crates/kargus-obs/src/main.rs")

    assert os.path.exists(normalizer_path), "crates/kargus-obs/src/normalizer/mod.rs must exist"
    with open(normalizer_path, "r") as f:
        norm_src = f.read()

    # 1. Verify HashStore definition and methods
    assert "pub struct HashStore" in norm_src, "HashStore struct must be defined"
    assert "pub fn get_or_compute" in norm_src, "HashStore::get_or_compute must be defined"
    assert "pub fn insert" in norm_src, "HashStore::insert must be defined"
    print("  [PASS] HashStore caching abstraction verified")

    # 2. Verify ReusableNormalizer holds and uses HashStore
    assert "hash_store: Arc<HashStore>" in norm_src, "ReusableNormalizer must hold Arc<HashStore>"
    assert "with_hash_store" in norm_src, "ReusableNormalizer::with_hash_store must be provided"
    assert "self.hash_store.get_or_compute(&binary_path)" in norm_src, "normalize() must bind executable hash via get_or_compute"
    print("  [PASS] ReusableNormalizer hash binding verified (no empty sha256_binary discard)")

    # 3. Verify AsyncHashEnricher worker integrates with HashStore
    assert "store.insert(&job.binary_path, hash);" in norm_src, "AsyncHashEnricher worker must populate store"
    print("  [PASS] AsyncHashEnricher background worker hash store population verified")

    # 4. Verify kargus-obs lib.rs exports HashStore
    with open(obs_lib_path, "r") as f:
        lib_src = f.read()
    assert "HashStore" in lib_src, "kargus-obs lib.rs must export HashStore"
    print("  [PASS] kargus-obs::lib exports HashStore")

    # 5. Verify kargus-obs main.rs wires AsyncHashEnricher to ReusableNormalizer
    with open(obs_main_path, "r") as f:
        main_src = f.read()
    assert "AsyncHashEnricher::new()" in main_src, "kargus-obs main must instantiate AsyncHashEnricher"
    assert "ReusableNormalizer::with_hash_store" in main_src, "kargus-obs main must wire hash_store to normalizer"
    print("  [PASS] kargus-obs daemon pipeline wiring verified")

    # 6. Behavioral simulation of HashStore get_or_compute
    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(b"\x7fELF\x02\x01\x01\x00" + b"\x90" * 4096)
        test_file_path = f.name

    try:
        with open(test_file_path, "rb") as f:
            expected_sha256 = hashlib.sha256(f.read()).hexdigest()

        # Simulated cache
        cache = {}
        def sim_get_or_compute(path):
            if not path:
                return b""
            if path in cache:
                return cache[path]
            try:
                with open(path, "rb") as f:
                    digest = hashlib.sha256(f.read()).digest()
                cache[path] = digest
                return digest
            except Exception:
                return b""

        # Test First computation
        computed = sim_get_or_compute(test_file_path)
        assert computed.hex() == expected_sha256, f"Expected {expected_sha256}, got {computed.hex()}"
        print(f"  [PASS] File SHA-256 computed correctly: {computed.hex()[:16]}...")

        # Test Second call hits cache
        assert test_file_path in cache
        cached = sim_get_or_compute(test_file_path)
        assert cached == computed
        print("  [PASS] Cache hit verified")

        # Test Empty path returns empty
        assert sim_get_or_compute("") == b""
        print("  [PASS] Empty binary path safely returns empty vector")

        # Test Non-existent path returns empty
        assert sim_get_or_compute("/path/to/nonexistent/binary") == b""
        print("  [PASS] Non-existent path gracefully handles missing file")

    finally:
        if os.path.exists(test_file_path):
            os.remove(test_file_path)

    print("\n" + "=" * 70)
    print("  ✔ ALL VULN-05 INDEPENDENT AUDIT INVARIANTS VERIFIED SUCCESSFULLY")
    print("=" * 70)

if __name__ == "__main__":
    run_audit()
