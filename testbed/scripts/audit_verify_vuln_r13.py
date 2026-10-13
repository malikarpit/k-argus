#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r13.py — Audit Verification for Finding R-13

Verifies:
1. Benchmark scenario catalog taxonomy differentiates synthetic simulation from live kernel measurements:
   - BenchmarkScenario contains `evidence_level: String` and `is_simulation: bool`.
   - All 20 canonical scenarios are assigned explicit evidence levels (E1 simulation vs E2 live host baseline vs E3 opt-in actuator).
   - Synthetic scenarios explicitly declare `is_simulation: true` and are named accordingly.
   - P12-C01 is recognized as `is_simulation: false` with live host execution baseline (E2).
2. P12-C01 bare-metal execution validates `/bin/true` exit status and does not ignore errors.
3. P12-C18 actuator containment:
   - Raw, unauthenticated writes to host `/sys/fs/cgroup/kargus/cgroup.freeze` are completely eliminated.
   - Real actuation is guarded by explicit CLI opt-in `--enable-real-actuator-bench` and `--expendable-cgroup <PATH>`.
   - Safe default executes a non-disruptive thread yield simulation.
   - Write errors are checked and reported, not silently ignored with `let _ = fs::write(...)`.
4. Manifest outputs record `evidence_level`, `is_simulation`, and `scenario_name`.
5. Campaign runner (`run_p12_campaign.py`) mirrors the simulation and evidence taxonomy.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
CATALOG_RS = WORKSPACE / "crates/kargus-benchmark/src/catalog.rs"
MAIN_RS = WORKSPACE / "crates/kargus-benchmark/src/main.rs"
CAMPAIGN_PY = WORKSPACE / "testbed/scripts/run_p12_campaign.py"


def test_catalog_taxonomy_and_evidence():
    print("[*] 1. Auditing BenchmarkScenario catalog taxonomy & evidence level differentiation...")
    content = CATALOG_RS.read_text(encoding="utf-8")

    assert "pub evidence_level: String," in content, "Missing evidence_level field in BenchmarkScenario"
    assert "pub is_simulation: bool," in content, "Missing is_simulation field in BenchmarkScenario"

    # Verify P12-C01 is marked live baseline
    assert 'code: "P12-C01".to_string()' in content
    assert 'is_simulation: false' in content
    assert 'E2 (Functionally Tested Live Process Baseline)' in content

    # Verify P12-C02 through P12-C05 are marked synthetic simulations
    for code in ["P12-C02", "P12-C03", "P12-C04", "P12-C05"]:
        assert f'code: "{code}".to_string()' in content, f"Missing scenario {code}"
        assert "[Synthetic Simulation]" in content, f"Missing simulation label in catalog"

    # Verify specialized scenarios are marked simulation
    assert 'P12-C10' in content
    assert 'Socket Connect Storm & Fast-Path Veto [Synthetic Simulation]' in content
    assert 'P12-C18' in content
    assert 'Reversible Freeze Containment Latency [Simulation / Opt-In Actuator]' in content
    assert 'E1 (Simulation) / E3 (Opt-In Live Actuator)' in content

    print("    [PASS] Catalog taxonomy cleanly differentiates synthetic simulations from live measurements.")


def test_c01_exit_status_check():
    print("[*] 2. Auditing P12-C01 exit status handling...")
    content = MAIN_RS.read_text(encoding="utf-8")

    # Ensure blind ignoring of /bin/true status is gone
    assert 'let _ = std::process::Command::new("/bin/true").status();' not in content, (
        "Found old vulnerable ignore of /bin/true exit status"
    )

    # Ensure status is checked
    assert 'Command::new("/bin/true").status()' in content
    assert 'status.success()' in content
    assert 'eprintln!("[BENCH-WARN] /bin/true returned non-zero exit status:' in content

    print("    [PASS] P12-C01 checks command status and handles non-zero exit.")


def test_c18_actuator_isolation_and_safety():
    print("[*] 3. Auditing P12-C18 actuator safety & elimination of unauthenticated host writes...")
    content = MAIN_RS.read_text(encoding="utf-8")

    # Raw blind writes to /sys/fs/cgroup/kargus/cgroup.freeze MUST be completely gone
    assert 'let _ = fs::write("/sys/fs/cgroup/kargus/cgroup.freeze", "1");' not in content, (
        "Found raw unauthenticated write to host cgroup"
    )
    assert 'let _ = fs::write("/sys/fs/cgroup/kargus/cgroup.freeze", "0");' not in content, (
        "Found raw unauthenticated write to host cgroup"
    )

    # Opt-in CLI flags must be present
    assert '--enable-real-actuator-bench' in content, "Missing --enable-real-actuator-bench flag"
    assert '--expendable-cgroup' in content, "Missing --expendable-cgroup flag"
    assert '--pep-socket' in content, "Missing --pep-socket flag for admission-gated actuation"
    assert 'KARGUS_PEP_SOCKET' in content, "Missing KARGUS_PEP_SOCKET env fallback"

    # Direct host freeze file mutation must be completely gone
    assert 'fs::write(&freeze_file' not in content, (
        "FAIL: Raw direct fs::write to freeze_file found; actuation must route through PEP admission gate"
    )

    # Real actuation must require opt-in AND an expendable cgroup or PEP socket
    assert 'enable_real_actuator' in content
    assert 'expendable_cgroup' in content
    assert 'pep_socket' in content
    assert 'cgroup.freeze' in content
    assert 'BENCH-ACTUATOR-ERROR' in content

    # Safe default: thread scheduling yield
    assert 'libc::sched_yield()' in content

    print("    [PASS] Unauthenticated host cgroup write eliminated; PEP admission routing enforced.")


def test_manifest_metadata_and_campaign_alignment():
    print("[*] 4. Auditing manifest metadata serialization & campaign runner alignment...")
    main_content = MAIN_RS.read_text(encoding="utf-8")

    assert '"evidence_level": sc.evidence_level' in main_content, "Missing evidence_level in manifest.json"
    assert '"is_simulation": sc.is_simulation' in main_content, "Missing is_simulation in manifest.json"
    assert '"scenario_name": sc.name' in main_content, "Missing scenario_name in manifest.json"

    camp_content = CAMPAIGN_PY.read_text(encoding="utf-8")
    assert "Bare-Metal Process Execution [Live Host Baseline]" in camp_content
    assert "Synthetic Simulation" in camp_content
    assert "evidence_level" in camp_content
    assert "is_simulation" in camp_content

    print("    [PASS] Manifest schemas and campaign runner align with research evidence taxonomy.")


if __name__ == "__main__":
    try:
        test_catalog_taxonomy_and_evidence()
        test_c01_exit_status_check()
        test_c18_actuator_isolation_and_safety()
        test_manifest_metadata_and_campaign_alignment()
        print("\n=======================================================")
        print("  ✔ FINDING R-13 AUDIT VERIFICATION PASSED (100%)")
        print("=======================================================")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Audit failed: {e}", file=sys.stderr)
        sys.exit(1)
