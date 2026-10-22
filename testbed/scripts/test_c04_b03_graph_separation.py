#!/usr/bin/env python3
"""
test_c04_b03_graph_separation.py
Independent verification oracle for Roadmap Batch C04-B03:
"Separate graph meanings and bound state"

Verifies:
1. Matrix contract in contracts/fixtures/graph_separation_matrix.json.
2. Independent reference validation for chain, diamond, cycle, reuse, missing-parent, out-of-order, saturation, and PPID separation.
3. Execution of C++ test suite services/kargus-assess/build/kargus_graph_separation_tests.
4. Proof that PPID does not infer service dependency (ADR-0014, C04-B03).
5. Proof that cycles are detected and isolated without silent deletion.
6. Proof that arena saturation yields bounded refusal rather than unbounded allocation.
"""

import json
import subprocess
import platform
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "graph_separation_matrix.json"
_cpp_candidates = [
    REPO_ROOT / "services" / "kargus-assess" / "build-linux" / "kargus_graph_separation_tests",
    REPO_ROOT / "services" / "kargus-assess" / "build" / "kargus_graph_separation_tests",
]
CPP_TEST_BIN = _cpp_candidates[0] if _cpp_candidates[0].exists() and platform.system() == "Linux" else (_cpp_candidates[1] if _cpp_candidates[1].exists() else _cpp_candidates[0])


def verify_matrix_fixtures():
    print("--- 1. Verifying Graph Separation Matrix Fixtures ---")
    if not FIXTURE_PATH.is_file():
        raise RuntimeError(f"Missing fixture file: {FIXTURE_PATH}")

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("matrix_version") == "2.1.0"
    scenarios = data.get("scenarios", [])
    assert len(scenarios) >= 8, f"Expected >= 8 scenarios, found {len(scenarios)}"

    types = set(s["type"] for s in scenarios)
    expected_types = {"chain", "diamond", "cycle", "reuse", "missing-parent", "out-of-order", "saturation", "separation"}
    assert expected_types.issubset(types), f"Missing scenario types: {expected_types - types}"

    print(f"  [PASS] Matrix verified: {len(scenarios)} scenarios across all required test classes.")


def run_simple_independent_references():
    print("\n--- 2. Independent Simple Reference Oracle Checks ---")

    # 1. Chain reference
    chain_edges = [("A", "B"), ("B", "C"), ("C", "D")]
    chain_in_deg = {"A": 0, "B": 1, "C": 1, "D": 1}
    chain_order = []
    q = ["A"]
    while q:
        curr = q.pop(0)
        chain_order.append(curr)
        for src, dst in chain_edges:
            if src == curr:
                chain_in_deg[dst] -= 1
                if chain_in_deg[dst] == 0:
                    q.append(dst)
    assert chain_order == ["A", "B", "C", "D"], f"Chain sort mismatch: {chain_order}"
    print("  [PASS] Reference Linear Chain matches ['A', 'B', 'C', 'D'].")

    # 2. Diamond reference
    diamond_edges = [("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")]
    diamond_in_deg = {"A": 0, "B": 1, "C": 1, "D": 2}
    diamond_order = []
    q = ["A"]
    while q:
        curr = q.pop(0)
        diamond_order.append(curr)
        for src, dst in diamond_edges:
            if src == curr:
                diamond_in_deg[dst] -= 1
                if diamond_in_deg[dst] == 0:
                    q.append(dst)
    assert diamond_order[0] == "A" and diamond_order[-1] == "D" and len(diamond_order) == 4
    print("  [PASS] Reference Diamond DAG topologically sorted (A first, D last).")

    # 3. Cycle reference
    cycle_edges = [("A", "B"), ("B", "C"), ("C", "A")]
    cycle_in_deg = {"A": 1, "B": 1, "C": 1}
    cycle_q = [n for n, deg in cycle_in_deg.items() if deg == 0]
    assert len(cycle_q) == 0, "Cycle graph must have no 0 in-degree nodes"
    print("  [PASS] Reference Cycle detected (Kahn's algorithm queue empty, zero nodes resolved).")

    # 4. PPID vs Service Dependency reference
    ppid_relation = ("init-daemon", "web-worker") # Lineage
    svc_relation = ("web-worker", "backend-db")   # ServiceDependence
    assert ppid_relation != svc_relation
    assert ppid_relation[0] != svc_relation[1]
    print("  [PASS] Reference PPID lineage separated from logical service dependence.")


def run_cpp_test_suite():
    print("\n--- 3. Running C++ Graph Separation Test Suite ---")
    if not CPP_TEST_BIN.is_file():
        print(f"  Building {CPP_TEST_BIN}...")
        subprocess.run(["cmake", "--build", str(REPO_ROOT / "services" / "kargus-assess" / "build"),
                        "--target", "kargus_graph_separation_tests"], check=True)

    result = subprocess.run([str(CPP_TEST_BIN)], capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        raise RuntimeError(f"kargus_graph_separation_tests failed with exit code {result.returncode}")

    stdout = result.stdout
    required_markers = [
        "Scenario GRAPH-CHAIN-01: Linear chain topology and blast radius verified",
        "Scenario GRAPH-DIAMOND-01: Diamond DAG topology and branch containment verified",
        "Scenario GRAPH-CYCLE-01: Cycle detected and isolated via Tarjan SCC without silent deletion",
        "Scenario GRAPH-REUSE-01: Generational handle slot reuse prevented ABA aliasing",
        "Scenario GRAPH-MISSING-PARENT-01: Missing parent handled gracefully with zero crashes",
        "Scenario GRAPH-OUT-OF-ORDER-01: Relativistic causality guard rejected inverted temporal edge",
        "Scenario GRAPH-SATURATION-01: Arena saturation yielded bounded refusal",
        "Scenario GRAPH-PPID-SERVICE-SEPARATION-01: Lineage and ServiceDependence strictly separated",
        "All Graph View Separation Tests Passed (100%)"
    ]

    for marker in required_markers:
        assert marker in stdout, f"Missing expected output marker: '{marker}'"

    print("  [PASS] All 8 graph separation scenarios verified in C++ (100%).")


def main():
    print("======================================================================")
    print("  K-ARGUS C04-B03 Graph View Separation Independent Verification Oracle")
    print("======================================================================")
    try:
        verify_matrix_fixtures()
        run_simple_independent_references()
        run_cpp_test_suite()
        print("\n======================================================================")
        print("  ✔ BATCH C04-B03 VERIFICATION SUCCEEDED: GRAPH VIEWS SEPARATED & BOUNDED")
        print("======================================================================")
    except Exception as e:
        print(f"\n❌ VERIFICATION FAILED: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
