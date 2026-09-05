# Day 07: Step-by-Step Implementation Plan — Incremental Evidence Graph, Declarative DAG Engine & Multi-Baseline Comparative Evaluation (B0–B3)

**Document Version:** `2.0.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Implementation Plan  
**Status:** Canonical Step-by-Step Execution Plan for Phase `ENG-07` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Execution Environment:** macOS Developer Host + Isolated Linux VM (`kargus-vm` via Lima)  

---

## 1. Executive Implementation Roadmap

This plan details the step-by-step engineering execution of Phase `ENG-07`, structured into 5 sequential, test-driven batches:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 PHASE ENG-07 EXECUTION PIPELINE                                 │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 1: Evidence Graph Semantics & Arena (`ENG-07-B01`)                                        │
│          • Implement `evidence_graph.hpp` and `evidence_graph.cpp`                              │
│          • Flat arena allocation, generational handles, explicit edge taxonomy                  │
│          • Verification: Unit test suite `test_evidence_graph.cpp`                              │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 2: Bounded Query Windows & Flood Protection (`ENG-07-B02`)                                │
│          • Implement `query_window.hpp` and `query_window.cpp`                                  │
│          • Dual-tier sliding window, epoch eviction, tombstone ring, incomplete context tagging │
│          • Verification: Resource test suite `test_query_window.cpp`                            │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 3: Multi-Baseline Evaluators B0–B3 (`ENG-07-B03`)                                         │
│          • Implement `baselines.hpp` and `baselines.cpp`                                        │
│          • B0 (Local-Only), B1 (Centralized), B2 (Quorum / Voting), B3 (Trust-Weighted)         │
│          • Unified comparative evaluation runner & Markdown matrix generator                   │
│          • Verification: Comparative baseline test `test_baselines.cpp`                         │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 4: Declarative DAG Execution Engine (`ENG-07-B04`)                                        │
│          • Enhance `dag_engine.hpp` and `dag_engine.cpp`                                        │
│          • Kahn's parallel topological sort, Tarjan's SCC cycle isolation, SCM surgery do(A)   │
│          • Verification: Topological & cycle elimination tests `test_dag_execution.cpp`         │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 5: Golden Adversarial Fixtures & Integration Gate (`ENG-07-B05`)                          │
│          • Create 8 golden test fixtures in `contracts/fixtures/day-07/*.json`                  │
│          • End-to-end integration benchmark validating L_assess <= 5ms and RSS <= 32MB          │
│          • Repository invariant verification via `tools/verify_project.py`                      │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Batch 1: Evidence Graph Semantics & Flat Arena (`ENG-07-B01`)

### 2.1 Target Files
- `services/kargus-assess/include/kargus/assess/evidence_graph.hpp`
- `services/kargus-assess/src/evidence_graph.cpp`
- `services/kargus-assess/tests/test_evidence_graph.cpp`

### 2.2 Concrete Implementation Steps
1. Create header `evidence_graph.hpp` declaring `NodeHandle`, `EdgeRelation`, `ProcessAnchor`, `TemporalCoordinate`, and `IncrementalEvidenceGraph`.
2. Implement `evidence_graph.cpp` with pre-allocated vector arenas and $O(1)$ generational slot lookups.
3. Add unit test `test_evidence_graph.cpp` validating:
   - Node insertion and handle generation.
   - All 5 edge relation types (`SUPPORTS`, `CONTRADICTS`, `DUPLICATES`, `DERIVES_FROM`, `CAUSAL_TEMPORAL`).
   - Duplicate message rejection.
   - Span-based zero-copy outgoing edge retrieval.

---

## 3. Batch 2: Bounded Query Windows & Memory Protection (`ENG-07-B02`)

### 3.1 Target Files
- `services/kargus-assess/include/kargus/assess/query_window.hpp`
- `services/kargus-assess/src/query_window.cpp`
- `services/kargus-assess/tests/test_query_window.cpp`

### 3.2 Concrete Implementation Steps
1. Create `query_window.hpp` declaring `BoundedQueryWindow`, `AuditTombstone`, and `ContextIntegrity`.
2. Implement sliding window epoch eviction:
   - When node count exceeds $W_{\max} = 10{,}000$ or age exceeds $T_{\max} = 60.0\text{ s}$, prune oldest non-critical nodes.
   - Record pruned items into the circular tombstone ring buffer (`tombstones_`).
   - Mark incomplete context queries with `ContextIntegrity::INCOMPLETE_PRUNED_CONTEXT`.
3. Add unit test `test_query_window.cpp` validating:
   - Automated eviction under synthetic flood (15,000 nodes).
   - Tombstone registry lookup for evicted nodes.
   - Total resident memory usage remains $\le 32\text{ MB}$.

---

## 4. Batch 3: Baseline Evaluators B0–B3 (`ENG-07-B03`)

### 4.1 Target Files
- `services/kargus-assess/include/kargus/assess/baselines.hpp`
- `services/kargus-assess/src/baselines.cpp`
- `services/kargus-assess/tests/test_baselines.cpp`

### 4.2 Concrete Implementation Steps
1. Create `baselines.hpp` declaring the `IBaselineEvaluator` interface and implementations:
   - `BaselineB0Evaluator`: Local-only heuristic filtering out non-local nodes.
   - `BaselineB1Evaluator`: Centralized authority evaluator.
   - `BaselineB2Evaluator`: Simple majority quorum ("voting on truth", $\tau = 1.0, N_{\text{eff}} = N$).
   - `BaselineB3Evaluator`: Trust-weighted quorum without structural clustering.
   - `MultiBaselineRunner`: Runs all evaluators over identical input slices and outputs structured comparison vectors.
2. Implement `baselines.cpp` with mathematically exact scoring equations conforming to `DOC-05 §13`.
3. Add unit test `test_baselines.cpp` validating:
   - All 4 baselines evaluate the exact same golden fixtures.
   - B2 and B3 exhibit vulnerability to simulated Sybil / duplicate injection.
   - Comparison matrix generates without floating point divergence.

---

## 5. Batch 4: Declarative DAG Execution Engine (`ENG-07-B04`)

### 5.1 Target Files
- `services/kargus-assess/include/kargus/assess/dag_engine.hpp`
- `services/kargus-assess/src/dag_engine.cpp`
- `services/kargus-assess/tests/test_dag_execution.cpp`

### 5.2 Concrete Implementation Steps
1. Upgrade `dag_engine.hpp` and `dag_engine.cpp`:
   - Implement Kahn's iterative topological sorting algorithm with parallel worker thread pool.
   - Implement Tarjan's Strongly Connected Components (SCC) algorithm to isolate cycles when in-degree resolution stalls.
   - Implement interventional graph surgery simulation ($do(A)$) via causal edge severance.
2. Add unit test `test_dag_execution.cpp` validating:
   - Clean DAGs execute in valid topological order.
   - Independent branches execute concurrently across worker threads.
   - Intentional circular dependency ($A \to B \to C \to A$) is detected and rejected with `CYCLE_DETECTED`.
   - Stack remains bounded without recursion.

---

## 6. Batch 5: Golden Adversarial Fixtures & Integration Gate (`ENG-07-B05`)

### 6.1 Target Files
- `contracts/fixtures/day-07/fixture_01_clean_corroboration.json`
- `contracts/fixtures/day-07/fixture_02_same_host_collusion_atk06.json`
- `contracts/fixtures/day-07/fixture_03_duplicate_flooding_atk05.json`
- `contracts/fixtures/day-07/fixture_04_direct_contradiction.json`
- `contracts/fixtures/day-07/fixture_05_circular_derivation.json`
- `contracts/fixtures/day-07/fixture_06_unauthenticated_peer.json`
- `contracts/fixtures/day-07/fixture_07_stale_telemetry_window.json`
- `contracts/fixtures/day-07/fixture_08_sibling_saturation.json`
- `services/kargus-assess/tests/test_integration_fixtures.cpp`
- `CMakeLists.txt` update in `services/kargus-assess`

### 6.2 Concrete Implementation Steps
1. Author the 8 golden JSON test fixtures in `contracts/fixtures/day-07/`.
2. Implement `test_integration_fixtures.cpp` to load each fixture and assert expected baseline behavior and graph invariants.
3. Update `services/kargus-assess/CMakeLists.txt` to register all new source files and test targets.
4. Execute test builds and run the full test suite in both macOS host and Lima VM.
5. Benchmark execution latency; confirm $L_{\text{assess}} \le 5\text{ ms}$.
6. Run `python3 tools/verify_project.py` to ensure complete repository integrity.

---

## 7. Exit Gate Verification Commands

```bash
# 1. Build and test C++ Zone 2 analytical engine on host/VM
cd services/kargus-assess
mkdir -p build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
ctest --output-on-failure

# 2. Execute Linux Lima VM full verification
LIMA_HOME=/Users/arpit/projects/k-mesh/.lima limactl shell kargus-vm bash -c "
  cd /workspace/k-mesh/services/kargus-assess &&
  mkdir -p build-linux && cd build-linux &&
  cmake .. -DCMAKE_BUILD_TYPE=Release &&
  make -j\$(nproc) &&
  ctest --output-on-failure
"

# 3. Verify entire repository invariant mapping
python3 tools/verify_project.py
```
