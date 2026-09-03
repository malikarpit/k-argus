# K-ARGUS Day 5 Step-by-Step Implementation Plan: Zone 2 C++20 Analytical Engine, Causal DAG & Baseline B0 Evaluator

**Document Version:** `1.0.0-CANONICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — Operational Implementation Guide  
**Phase:** `ENG-05` (Local Assessment Baseline with DAG Foundations)  
**Maturity Increment:** `MVP-1` (Local Security Loop)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):** ADR-0002, ADR-0004, ADR-0006, ADR-0007, ADR-0014, ADR-0022, ADR-0023, ADR-0024.

---

## 1. Executive Summary & Sprint Goal

The goal of Day 5 is to implement and verify the **Zone 2 Analytical Assessment Engine** in modern C++20 (`services/kargus-assess`). In accordance with Prime Directive 0.2 and ADR-0007, Zone 2 executes strictly unprivileged (UID 65534 `nobody`, dropped capabilities, seccomp sandboxing), maintaining an in-memory Causal Dependency DAG ($G_T$), evaluating the deterministic baseline $B_0$ detection rules, simulating containment consequence ($do(A)$), and emitting unprivileged `ActionProposal` envelopes ($A$) with Consequence Certificates ($CC_A$).

The implementation is partitioned into **6 discrete, sequential batches**:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 DAY 5 SPRINT BATCH PROGRESSION (ENG-05)                                │
├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                        │
│   Batch 1: C++20 IPC Socket Listener (services/kargus-assess/src/ipc_server.cpp)                       │
│            • Uniform 4-byte length-delimited UDS stream socket receiver (ADR-0006)                     │
│                                                                                                        │
│   Batch 2: Causal DAG Engine & Kahn's Topological Sort (dag_engine.hpp / .cpp)                         │
│            • Entity nodes, causal edges, Kahn cycle detection, counterfactual do(A) simulation         │
│                                                                                                        │
│   Batch 3: Baseline B0 Heuristic Evaluator (baseline_b0.hpp / .cpp)                                    │
│            • Rules B0-01 (shell spawn), B0-02 (temp dir), B0-03 (privilege mutation)                  │
│            • Emits ActionProposal with ConsequenceCertificate (ZERO execution authority)              │
│                                                                                                        │
│   Batch 4: Comprehensive C++20 Unit Test Suite (tests/test_dag.cpp, tests/test_b0.cpp)                 │
│            • 20+ test scenarios across diamond graphs, cycles, LOLBin detection, and false positives   │
│                                                                                                        │
│   Batch 5: Zone 1 to Zone 2 Live IPC Handshake & OS Privilege Verification                             │
│            • Stream signed DSSE evidence from kargus-obs to kargus-assess over UDS socket              │
│            • OS privilege test validating UID 65534 and dropped Linux capabilities                     │
│                                                                                                        │
│   Batch 6: Human Verification & Gated Commit Protocol                                                  │
│            • Run full test matrix (CMake tests, Cargo tests, verify_project.py)                        │
│            • Present diffs and test results to Arpit for explicit review                               │
│                                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Detailed Batch Work Breakdown

### Batch 1: C++20 IPC Socket Listener (`ENG-05-B01`)

#### 1.1 Goal
Implement a high-performance, non-blocking Unix Domain Socket (`SOCK_STREAM`) listener in C++20 that receives uniform 4-byte big-endian length-prefixed frames streamed by `kargus-obs` (ADR-0006).

#### 1.2 Target Files
- Modify/Create: `services/kargus-assess/include/kargus/assess/ipc_server.hpp`
- Modify/Create: `services/kargus-assess/src/ipc_server.cpp`

#### 1.3 Concrete Implementation Details
- Handle partial socket reads cleanly by accumulating bytes in an internal `rx_buffer_`.
- Extract 4-byte big-endian length prefix: `uint32_t frame_len = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]`.
- Reject frames exceeding the 64 KB ceiling (`INV-E07`).
- Dispatch complete frames to a zero-copy callback.

---

### Batch 2: Causal DAG Engine Foundations & Kahn's Topological Sort (`ENG-05-B02`)

#### 2.1 Goal
Refine `CausalDagEngine` to store process entity metadata (5-tuple anchors, binary path, UID) and enforce Invariant `P4.2`: acyclicity verification, Kahn's topological sorting, and counterfactual intervention simulation ($do(A)$).

#### 2.2 Target Files
- Modify: `services/kargus-assess/include/kargus/assess/dag_engine.hpp`
- Modify: `services/kargus-assess/src/dag_engine.cpp`

#### 2.3 Concrete Implementation Details
- `add_node(const DagNode& node)`: Inserts process entity into `nodes_` and initializes adjacency lists.
- `add_edge(const NodeId& from, const NodeId& to, double weight)`: Records causal spawn dependency.
- `has_cycle()`: Computes in-degrees and executes Kahn's algorithm; returns `true` if cycle exists.
- `topological_sort()`: Returns topologically ordered node vector; returns empty vector if cycle detected.
- `simulate_consequence_containment(const NodeId& target)`: Performs forward BFS traversal across `adj_list_` to calculate all downstream affected processes ($\text{Reach}^+(target)$).

---

### Batch 3: Deterministic Baseline $B_0$ Heuristic Evaluator (`ENG-05-B03`)

#### 3.1 Goal
Implement the canonical heuristic baseline $B_0$ to evaluate execution events and produce unprivileged `ActionProposal` structures.

#### 3.2 Target Files
- Create: `services/kargus-assess/include/kargus/assess/baseline_b0.hpp`
- Create: `services/kargus-assess/src/baseline_b0.cpp`

#### 3.3 Rule Specifications
- **Rule B0-01 (Interactive Shell Spawned from Daemon/Webserver):**
  Trigger when child binary is a shell (`/bin/sh`, `/bin/bash`, `/bin/dash`, `/bin/zsh`) and parent binary is a network daemon (`nginx`, `httpd`, `node`, `python3`, `redis-server`).
- **Rule B0-02 (Temporary Directory Execution):**
  Trigger when executable binary is located in `/tmp/*`, `/dev/shm/*`, or `/var/tmp/*`.
- **Rule B0-03 (Privilege Escalation Mutation):**
  Trigger when child runs as UID 0 while parent runs as non-root UID, unless binary is explicitly `/usr/bin/sudo` or `/usr/bin/su`.
- **Output:** Construct `ActionProposal` with `ConsequenceCertificate` ($CC_A$) detailing downstream impacted process count and predicted security/SLA impact.

---

### Batch 4: Ground-Truth Fixture Suite & C++20 Unit Tests (`ENG-05-B04`)

#### 4.1 Goal
Create a comprehensive C++20 unit test suite verifying DAG operations, Kahn topological sorting, cycle elimination, counterfactual consequence simulation, and baseline $B_0$ detection rules.

#### 4.2 Target Files
- Modify: `services/kargus-assess/tests/test_dag.cpp`
- Create: `services/kargus-assess/tests/test_b0.cpp`
- Modify: `services/kargus-assess/CMakeLists.txt`

#### 4.3 Test Scenarios
1. `test_empty_dag`: Empty graph topological sort succeeds.
2. `test_single_node_dag`: Single entity node sorting.
3. `test_linear_chain`: $A \to B \to C$ yields exact linear order.
4. `test_diamond_dependency`: $A \to B, A \to C, B \to D, C \to D$ evaluates without cycles.
5. `test_cycle_rejection`: $A \to B \to C \to A$ triggers `has_cycle() == true` and sort returns empty.
6. `test_counterfactual_simulation`: $do(A = contain(B))$ correctly calculates downstream set $\{B, D\}$.
7. `test_b0_detects_web_shell`: `nginx` spawning `/bin/sh` emits `ActionProposal` with `CGROUP_FREEZE`.
8. `test_b0_detects_tmp_execution`: Execution from `/tmp/dropper` emits proposal.
9. `test_b0_ignores_benign_cron`: `cron` spawning `/bin/date` emits 0 proposals (clean).

---

### Batch 5: Daemon Integration & OS Privilege Verification (`ENG-05-B05`)

#### 5.1 Goal
Wire the IPC listener, DAG engine, and baseline evaluator into `services/kargus-assess/src/main.cpp`, and verify that the daemon operates strictly unprivileged under UID `65534` (`nobody`).

#### 5.2 Target Files
- Modify: `services/kargus-assess/src/main.cpp`
- Modify: `Makefile` (ensure `make test-cpp` and `make build-cpp` execute cleanly)

#### 5.3 Verification Steps
- Validate that `getuid()` reports UID 65534 in production deployment.
- Verify that the binary cannot open raw sockets, mount filesystems, or send signals (`kill`) to other processes.

---

### Batch 6: Human Verification & Gated Commit Protocol (`ENG-05-B06`)

#### 6.1 Goal
Execute the complete verification matrix and present results to Arpit for explicit review and confirmation before committing.

#### 6.2 Verification Commands
```bash
# 1. Build and run C++20 DAG and Baseline B0 test suites
make test-cpp

# 2. Build C++20 Zone 2 daemon
make build-cpp

# 3. Verify BPF kernel memory layout
make test-bpf-layout

# 4. Verify Rust broker and fixtures in Lima VM
make test-obs

# 5. Run verification oracle with DSSE validation
python3 tools/oracle/bpf_oracle.py --mock --dsse

# 6. Verify full repository invariants and zero-telemetry quarantine
python3 tools/verify_project.py
```
