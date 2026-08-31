# K-ARGUS: Process Linking, Prediction Pipeline, Mathematical Formalism & Operational Fault Master Specification

**Document ID:** SPEC-OP-01  
**Classification:** Foundational Engineering, Mathematical Formalism & Operational Reliability Architecture  
**Target Repository:** `/Users/arpit/projects/k-mesh`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md), [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md), [04_Problem_4_Counterfactual_Action_Evaluation.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md)

---

## 1. Executive Implementation Phasing Matrix: When to Implement What

To eliminate implementation sprawl, the architecture is partitioned into six sequential phases with strict verification gates:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                     PHASED IMPLEMENTATION ROADMAP                                       │
├─────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ PHASE 0: Kernel Telemetry & Invariant Anchoring (Weeks 1–4)                                             │
│ • Implement LSM hooks (bprm_check_security, socket_connect) and scheduler hooks (sched_process_exec).   │
│ • Anchor processes to 5-tuples: <HostBootUUID, cgroup_uuid, pidfd_birth_nsec, host_pid, mnt_ns_id>.     │
│ • Gate 0: Zero dropped events on 5,000 forks/sec benchmark; zero PID-rollover race conditions.          │
├─────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ PHASE 1: Local Ingress Boundary & Provenance DAGs (Weeks 5–8)                                           │
│ • Write Rust ring buffer consumer with bounded FIFO queues and backpressure shed mechanisms.            │
│ • Reconstruct in-memory process provenance trees (depth k ≤ 8) and wrap in Ed25519 DSSE envelopes.       │
│ • Gate 1: Reconstructed process tree matches Linux /proc/[pid]/status with 100% fidelity.               │
├─────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ PHASE 2: Enhanced Independence Engine & Metric Fusion (Weeks 9–12)                                      │
│ • Implement pairwise Noisy-OR, command-token compression distance (NCD), and on/off-CPU profile match. │
│ • Compute continuous N_eff support strictly over hypothesis-scoped candidate sets E(H, T, P, Δt).      │
│ • Gate 2: 10-pod Sybil attacks collapse to N_eff < 1.3; multi-modal detections yield N_eff ≥ 2.8.       │
├─────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ PHASE 3: Target-Side PEP & Reversible Actuation (Weeks 13–16)                                           │
│ • Implement target admission function Φ_admit and cgroup v2 freezer (/sys/fs/cgroup/.../cgroup.freeze).│
│ • Enforce monotonic nonces and time-bounded capability leases (TTL ≤ 10s).                              │
│ • Gate 3: Test pod paused in kernel space, zero TCP connection drops, clean unfreeze in < 2ms.          │
├─────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ PHASE 4: Distributed State Convergence & Byzantine Resilience (Weeks 17–20)                             │
│ • Deploy peer mTLS mesh, delta-CRDT state replication, and cryptographic anti-equivocation proofs.     │
│ • Gate 4: Network partitions clamp local nodes to Tier E0–E2; zero cluster-wide destructive DoS.        │
├─────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ PHASE 5: Counterfactual SCM Graph Surgery & Automated Control (Weeks 21–24)                             │
│ • Implement Pearl's do(A) graph surgery on in-memory dependency graphs with 4-tier hybrid bounding.    │
│ • Generate Consequence Certificates (CC_A) balancing security reduction against SLA availability drop. │
│ • Gate 5: Autonomous containment preserves 100% upstream checkout flow via dynamic rerouting.           │
└─────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. In-Depth Process Linking Mechanism & Low-Level Kernel Anchoring

### 2.1 The Failure of Raw PIDs
Linux PIDs are 16-bit to 32-bit integers that rollover frequently under heavy container churn. In Kubernetes, container namespaces reset PID counters (every container has its own `PID 1`). Relying on integer PIDs induces catastrophic identity aliasing and TOCTOU exploits.

### 2.2 Canonical Kernel Process Anchor
Every process entity $P$ is bound immutably at the moment of its creation:
$$\text{Anchor}(P) = \langle \text{HostBootUUID}, \ \text{cgroup\_uuid}, \ \text{pidfd\_birth\_nsec}, \ \text{host\_pid}, \ \text{mnt\_ns\_id} \rangle$$

```c
// Low-Level C Definition (vmlinux.h compatible)
struct proc_anchor {
    __u8  boot_id[16];          // /proc/sys/kernel/random/boot_id
    __u8  cgroup_uuid[16];      // Immutable Pod cgroup v2 UUID
    __u64 pidfd_birth_nsec;     // ktime_get_boottime_ns() at task fork
    __u32 host_pid;             // Root namespace PID
    __u32 mnt_ns_id;            // Mount namespace inode
} __attribute__((packed));
```

### 2.3 Kernel Lifecycle Hooks for Process Linking
Process linking is maintained via four coordinated eBPF probe points:

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                              KERNEL HOOK EXECUTION LIFECYCLE                           │
 └────────────────────────────────────────────────────────────────────────────────────────┘
          │
          ├── 1. sched_process_fork:
          │      • Captures parent task_struct -> child task_struct relationship.
          │      • Allocates child Anchor; records pidfd_birth_nsec = bpf_ktime_get_boot_ns().
          │      • Stores parent Anchor in BPF map `proc_lineage_map` keyed by child pidfd.
          │
          ├── 2. sched_process_exec (or bprm_check_security):
          │      • Intercepts execve() BEFORE binary runs.
          │      • Extracts: binary inode, file SHA256 (via bpf_ima_inode_hash), tokenized args,
          │        calling user/cgroup, and env hash.
          │      • Confirms transition edge: Parent Anchor ──(execve)──► Child Anchor.
          │
          ├── 3. sched_switch:
          │      • Fires on context switch into/out of CPU.
          │      • Records: on-CPU start time, user vs kernel time quantum, memory delta,
          │        voluntary vs involuntary preemption flags.
          │
          └── 4. sched_process_exit:
                 • Task terminates or receives fatal signal.
                 • Emits exit code, total runtime, and marks node as tombstoned with a 60-second
                   retention window in `proc_lineage_map`.
```

### 2.4 Low-Level Kernel BPF Map & Event Structures
```c
struct proc_lifecycle_event {
    struct proc_anchor anchor;
    struct proc_anchor parent_anchor;
    __u64 timestamp_ns;
    __u32 event_type;         // 1=FORK, 2=EXEC, 3=SWITCH, 4=EXIT
    __u32 uid;
    __u32 gid;
    __u8  binary_hash[32];     // Cryptographic page hash / IMA hash
    char  comm[16];
    char  args_truncated[256];
    __u64 utime_ns;            // Accumulated user CPU time
    __u64 stime_ns;            // Accumulated kernel CPU time
    __u32 voluntary_switches;  // Voluntary context yields
    __u32 involuntary_switches;// Involuntary preemptions
    __u32 exit_code;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024 * 1024); // 64MB lockless ring buffer
} event_ringbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64); // pidfd_birth_nsec ^ host_pid
    __type(value, struct proc_anchor);
} proc_lineage_map SEC(".maps");
```

---

## 3. Mathematical Foundations & Complete Formula Registry

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   MATHEMATICAL FORMULA REGISTRY                                        │
├───────┬───────────────────────────────────────────┬────────────────────────────────────────────────────┤
│ ID    │ Formula / Algorithm Name                  │ Primary Operational Role                           │
├───────┼───────────────────────────────────────────┼────────────────────────────────────────────────────┤
│ M-01  │ Pairwise Redundancy Metric (R_ij)         │ Multi-factor coupling of two evidence items        │
│ M-02  │ Weisfeiler-Lehman (WL) DAG Kernel         │ Linear-time topological graph similarity           │
│ M-03  │ Normalized Compression Distance (NCD)     │ Kolmogorov complexity of process token chains      │
│ M-04  │ Conditional Process Sequence Entropy      │ Uncovering scripted repetitive attack streams      │
│ M-05  │ On/Off-CPU Scheduling Cosine Metric       │ Behavioral kernel quantum execution profiling      │
│ M-06  │ Von Neumann Spectral Matrix Entropy       │ Global evidence diversity certification            │
│ M-07  │ Continuous Effective Support (N_eff)      │ Non-negative quadratic Kish sample size            │
│ M-08  │ Common-Cause Asymptotic Limit             │ Analytical bounding of correlated alert saturation │
│ M-09  │ Subjective Logic Binomial Opinion Mapping │ Preserving epistemic uncertainty in claims         │
│ M-10  │ Averaging Belief Fusion (ABF)             │ Intra-cluster consensus without belief inflation   │
│ M-11  │ Cumulative Belief Fusion (CBF)            │ Inter-cluster accumulation of independent proof    │
│ M-12  │ SCM Graph Surgery do(A) & CC_A            │ Counterfactual reachability & consequence bounding │
│ M-13  │ Constrained Multi-Objective Optimizer     │ SLA-aware minimal sufficient containment selection │
└───────┴───────────────────────────────────────────┴────────────────────────────────────────────────────┘
```

---

### Formula M-01: Multi-Factor Pairwise Redundancy Metric ($R_{ij}$)
For any pair of evidence assertions $E_i, E_j$:
$$\boxed{R_{ij} = w_{\text{dag}} \cdot \text{Sim}_{\text{DAG}}(P_i, P_j) + w_{\text{ncd}} \cdot (1 - \text{NCD}(S_i, S_j)) + w_{\text{cpu}} \cdot \text{Sim}_{\text{CPU}}(P_i, P_j) + w_{\text{env}} \cdot \text{SharedEnv}(E_i, E_j)}$$
* $R_{ii} = 1.0$ (Unit diagonal self-redundancy).
* $0 \le R_{ij} \le 1.0$, $R_{ij} = R_{ji}$ (Symmetric bounded metric).
* Normalization weights: $w_{\text{dag}} + w_{\text{ncd}} + w_{\text{cpu}} + w_{\text{env}} = 1.0$.
  * Recommended production baseline: $w_{\text{dag}} = 0.40, \ w_{\text{ncd}} = 0.30, \ w_{\text{cpu}} = 0.20, \ w_{\text{env}} = 0.10$.

---

### Formula M-02: Weisfeiler-Lehman (WL) Subtree DAG Kernel ($\text{Sim}_{\text{DAG}}$)
Instead of NP-hard Bayesian network inference, process parent-child lineages are extracted as directed rooted subtrees $\mathcal{T}_i, \mathcal{T}_j$ of depth $k \le 8$. The WL subtree kernel compares topological structure in $O(|V|)$ linear time:

1. **Node Multiset Relabeling (Iteration $h$):**
   $$l^{(h)}(v) = \text{Hash}\left( l^{(h-1)}(v), \ \text{sort}\left( \left\{ l^{(h-1)}(u) \mid u \in \mathcal{N}_{\text{children}}(v) \right\} \right) \right)$$
2. **Subtree Feature Vector Construction:**
   $$\phi_{\text{WL}}(\mathcal{T}) = \left[ c\left(\mathcal{T}, \sigma_1\right), \ c\left(\mathcal{T}, \sigma_2\right), \dots, c\left(\mathcal{T}, \sigma_M\right) \right]^T$$
   *(where $c(\mathcal{T}, \sigma_m)$ counts occurrences of subtree pattern $\sigma_m$ across all iterations $h \in \{0, \dots, H\}$)*.
3. **Normalized Similarity Kernel:**
   $$\boxed{\text{Sim}_{\text{DAG}}(P_i, P_j) = \frac{\langle \phi_{\text{WL}}(\mathcal{T}_i), \ \phi_{\text{WL}}(\mathcal{T}_j) \rangle}{\|\phi_{\text{WL}}(\mathcal{T}_i)\| \cdot \|\phi_{\text{WL}}(\mathcal{T}_j)\|}}$$

---

### Formula M-03: Normalized Compression Distance ($\text{NCD}$)
Measures the Kolmogorov complexity distance between command-line argument streams $S_i, S_j$:
$$\boxed{\text{NCD}(S_i, S_j) = \frac{C(S_i \cdot S_j) - \min(C(S_i), C(S_j))}{\max(C(S_i), C(S_j))}}$$
* $C(S)$: Compressed byte size of string $S$ using Zstandard (zstd) or Snappy.
* $S_i \cdot S_j$: Concatenation of the tokenized strings.
* **Property:** If $S_i \equiv S_j$ (identical exploit scripts across pods), $C(S_i \cdot S_j) \approx C(S_i) \implies \text{NCD} \to 0 \implies (1 - \text{NCD}) \to 1.0$ (Max redundancy).

---

### Formula M-04: Conditional Process Sequence Shannon Entropy
Measures whether an observed process transition introduces novel information or follows a scripted deterministic distribution:
$$\boxed{H(\mathcal{P}_{\text{next}} \mid \mathcal{P}_{\text{history}}) = -\sum_{w \in \Sigma} P(w \mid \text{context}) \log_2 P(w \mid \text{context})}$$
* When an automated exploit runs: $H \to 0$ (scripted predictability).
* When an interactive user/developer runs unexpected ad-hoc tasks: $H \gg 0$.

---

### Formula M-05: On/Off-CPU Scheduling Execution Metric ($\text{Sim}_{\text{CPU}}$)
Extracts a 5-dimensional scheduling behavioral vector $\vec{v}(P)$ from `sched_switch` and `task_struct`:
$$\vec{v}(P) = \left[ \log_{10}(\Delta t_{\text{life\_ms}} + 1), \ \frac{u_{\text{time}}}{s_{\text{time}} + 1}, \ \frac{\text{vol\_switches}}{\text{invol\_switches} + 1}, \ \log_{10}(\text{page\_faults} + 1), \ \text{syscall\_rate} \right]$$
The behavioral execution similarity is the cosine angle:
$$\boxed{\text{Sim}_{\text{CPU}}(P_i, P_j) = \frac{\vec{v}(P_i) \cdot \vec{v}(P_j)}{\|\vec{v}(P_i)\| \cdot \|\vec{v}(P_j)\|}}$$

---

### Formula M-06: Von Neumann Spectral Entropy of Redundancy Matrix ($S(\hat{R})$)
Certifies global evidence diversity. The $N \times N$ matrix $R$ is normalized into an evidentiary density matrix:
$$\hat{R} = \frac{R}{\text{Tr}(R)} = \frac{R}{N} \quad \left(\text{since } R_{ii} = 1.0, \ \text{Tr}(R) = N\right)$$
Let $\lambda_1, \dots, \lambda_N$ be the real eigenvalues of $\hat{R}$ ($\sum \lambda_k = 1, \lambda_k \ge 0$). The Von Neumann spectral entropy is:
$$\boxed{S(\hat{R}) = -\text{Tr}(\hat{R} \log_2 \hat{R}) = -\sum_{k=1}^N \lambda_k \log_2 \lambda_k}$$
* **Degenerate Collusion Bound ($R_{ij} = 1.0$):** $\lambda_1 = 1, \lambda_{k>1} = 0 \implies S(\hat{R}) = 0.0\text{ bits}$ (Zero diversity).
* **Orthogonal Independence Bound ($R = I$):** $\lambda_k = \frac{1}{N} \implies S(\hat{R}) = \log_2 N\text{ bits}$ (Maximum diversity).
* **Effective Evidentiary Dimensionality:**
  $$\boxed{D_{\text{eff}} = 2^{S(\hat{R})}}$$

---

### Formula M-07: Continuous Effective Support ($N_{\text{eff}}$) & Non-Negative Safety

$$\boxed{N_{\text{eff}} = \frac{\left(\sum_{i=1}^N a_i\right)^2}{\sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R \mathbf{a}}}$$
For unit weights ($a_i = 1.0$):
$$\boxed{N_{\text{eff}} = \frac{N^2}{N + 2 \sum_{i < j} R_{ij}}}$$

#### Theorem 1 (Non-Negative Quadratic Safety Proof)
*Let $R \in \mathbb{R}^{N \times N}$ be any symmetric matrix satisfying $R_{ii} = 1.0$ and $R_{ij} \ge 0$ for all $i, j$. Let weights $a_i \ge 0$ with $\sum a_i > 0$. Then:*
$$\mathbf{a}^T R \mathbf{a} \ge \sum_{i=1}^N a_i^2 > 0 \implies \mathbf{1.0 \le N_{\text{eff}} \le N}$$

*Proof:*
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N \sum_{j=1}^N a_i R_{ij} a_j = \sum_{i=1}^N a_i^2 R_{ii} + 2 \sum_{i < j} a_i a_j R_{ij}$$
Since $R_{ii} = 1.0$:
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij}$$
Because $a_i \ge 0, a_j \ge 0$ and $R_{ij} \ge 0$, the sum $2 \sum_{i < j} a_i a_j R_{ij} \ge 0$.  
Therefore:
$$\mathbf{a}^T R \mathbf{a} \ge \sum_{i=1}^N a_i^2 > 0$$
The denominator cannot be zero or negative.  
For equal weights ($a_i = 1$):
* Max redundancy ($R_{ij} = 1.0$): $\sum_{i < j} R_{ij} = \frac{N(N-1)}{2} \implies N_{\text{eff}} = \frac{N^2}{N + N(N-1)} = \frac{N^2}{N^2} = \mathbf{1.0}$.
* Min redundancy ($R_{ij} = 0.0$): $\sum_{i < j} R_{ij} = 0 \implies N_{\text{eff}} = \frac{N^2}{N} = \mathbf{N}$.  
**Conclusion:** Higham spectral projection to enforce Positive Semi-Definiteness (PSD) is strictly unnecessary. $\blacksquare$

---

### Formula M-08: Asymptotic Saturation Limit
If all nodes in a cluster share a constant background common-cause correlation $\rho \in (0, 1]$:
$$N_{\text{eff}} = \frac{N^2}{N + N(N-1)\rho} = \frac{N}{1 + (N-1)\rho}$$
$$\boxed{\lim_{N \to \infty} N_{\text{eff}} = \frac{1}{\rho}}$$
* Example: If nodes share a 5% background kernel/cni correlation ($\rho = 0.05$), independent support asymptotically saturates at $20.0$, regardless of whether 100 or 10,000 nodes report.

---

### Formula M-09: Subjective Logic Binomial Opinion
A detection claim is mapped to an epistemic opinion tuple:
$$\omega = (b, d, u, a) \quad \text{where} \quad b + d + u = 1.0, \quad a \in [0, 1]$$
* $b$: Belief that the hypothesis $H$ (workload compromised) is true.
* $d$: Disbelief ($H$ is false / benign).
* $u$: Epistemic uncertainty (lack of observation evidence).
* $a$: Base-rate prior probability.

---

### Formula M-10: Averaging Belief Fusion (ABF) — Intra-Cluster
Fuses dependent opinions $\omega_A, \omega_B$ within the same redundancy cluster:
$$\boxed{b_{A \diamond B} = \frac{b_A u_B + b_B u_A}{u_A + u_B + 2 u_A u_B}, \quad d_{A \diamond B} = \frac{d_A u_B + d_B u_A}{u_A + u_B + 2 u_A u_B}, \quad u_{A \diamond B} = \frac{2 u_A u_B}{u_A + u_B + 2 u_A u_B}}$$
* **Core Property:** If two identical dependent alerts are fused, uncertainty $u$ is preserved rather than artificially driven to zero.

---

### Formula M-11: Cumulative Belief Fusion (CBF) — Inter-Cluster
Fuses independent opinions $\omega_A, \omega_B$ across distinct clusters ($N_{\text{eff}}$):
$$\boxed{b_{A \oplus B} = \frac{b_A u_B + b_B u_A}{u_A + u_B - u_A u_B}, \quad d_{A \oplus B} = \frac{d_A u_B + d_B u_A}{u_A + u_B - u_A u_B}, \quad u_{A \oplus B} = \frac{u_A u_B}{u_A + u_B - u_A u_B}}$$
* **Core Property:** As genuinely independent evidence accumulates, uncertainty $u_{A \oplus B} \to 0$ exponentially.

---

### Formula M-12: SCM Graph Surgery $do(A)$ & Consequence Certificate ($CC_A$)
Let $\mathcal{G}_{\text{dep}} = (V, E)$ be the active microservice dependency graph. The counterfactual state under action $A$ severs incoming edges to target $T$:
$$\mathcal{G}' = \mathcal{G}_{\text{dep}} \setminus \{ (u, T) \in E \}$$
The downstream queue dynamic of service $v$ is modeled as a fluid flow:
$$\frac{dQ_v(t)}{dt} = \lambda_v(t) - \mu_v(t)$$
The **Consequence Certificate ($CC_A$)** computes:
$$\boxed{\text{Cost}_{\text{avail}}(A) = \int_0^{\Delta t_{\text{horizon}}} \sum_{v \in \text{Downstream}(T)} \max\left(0, \ \lambda_v(t) - \mu_v(t)\right) \cdot \text{Weight}_{\text{SLA}}(v) \, dt}$$

---

### Formula M-13: Constrained Multi-Objective Optimizer & Pareto Filter
The containment decision is evaluated across three incommensurable dimensions:
$$\mathcal{S}(A) = \alpha \cdot \Delta\text{Security}(A) - \beta \cdot \text{Cost}_{\text{avail}}(A) - \gamma \cdot \text{Irreversibility}(A)$$
* $\text{Irreversibility}(A) \in \{0.05 \text{ (Log)}, 0.10 \text{ (cgroup.freeze)}, 0.40 \text{ (rate-limit)}, 0.80 \text{ (net-drop)}, 1.00 \text{ (SIGKILL)}\}$.
* **Lexicographic Optimization (LMORL):**
  1. Constraint 1 (Safety Hard Shield): $\text{Cost}_{\text{avail}}(A) \le \text{Threshold}_{\text{SLA}}$.
  2. Constraint 2 (Proof Floor): $N_{\text{eff}} \ge N_{\text{min\_containment}}$.
  3. Objective: $\arg\min_A \text{Irreversibility}(A)$ subject to $\Delta\text{Security}(A) \ge \text{Risk}(T)$.

---

## 4. Low-Level Userspace Rust Data Models & Ingestion Pipeline

```rust
// Rust Zone 1 / Zone 2 Memory Models
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct CanonicalProcessAnchor {
    pub boot_id: [u8; 16],
    pub cgroup_uuid: [u8; 16],
    pub pidfd_birth_nsec: u64,
    pub host_pid: u32,
    pub mnt_ns_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessProvenanceNode {
    pub anchor: CanonicalProcessAnchor,
    pub binary_hash: [u8; 32],
    pub comm: String,
    pub tokenized_cmdline: Vec<String>,
    pub utime_ns: u64,
    pub stime_ns: u64,
    pub voluntary_switches: u32,
    pub involuntary_switches: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessProvenanceTree {
    pub root_anchor: CanonicalProcessAnchor,
    pub nodes: Vec<ProcessProvenanceNode>,
    pub edges: Vec<(CanonicalProcessAnchor, CanonicalProcessAnchor)>, // (parent, child)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceObject {
    pub schema_version: String,
    pub evidence_id: [u8; 32], // SHA-256 of canonical bytes
    pub target_anchor: CanonicalProcessAnchor,
    pub provenance_tree: ProcessProvenanceTree,
    pub observation_timestamp_ns: u64,
    pub monotonic_sequence: u64,
    pub confidence_score: f64,
}

pub struct RedundancyMatrix {
    pub n: usize,
    pub data: Vec<f64>, // Flattened N x N
}

impl RedundancyMatrix {
    pub fn new(n: usize) -> Self {
        let mut data = vec![0.0; n * n];
        for i in 0..n {
            data[i * n + i] = 1.0; // Unit diagonal
        }
        Self { n, data }
    }

    #[inline(always)]
    pub fn get(&self, i: usize, j: usize) -> f64 {
        self.data[i * self.n + j]
    }

    #[inline(always)]
    pub fn set(&mut self, i: usize, j: usize, val: f64) {
        self.data[i * self.n + j] = val;
        self.data[j * self.n + i] = val; // Enforce symmetry
    }

    /// Computes N_eff in O(N^2) using SIMD/contiguous memory
    pub fn compute_n_eff(&self) -> f64 {
        let n_flt = self.n as f64;
        let mut off_diag_sum = 0.0;
        for i in 0..self.n {
            for j in (i + 1)..self.n {
                off_diag_sum += self.get(i, j);
            }
        }
        let denominator = n_flt + 2.0 * off_diag_sum;
        (n_flt * n_flt) / denominator
    }
}
```

---

## 5. False-Positive Elimination (Zero-Disruption Architecture)

A runtime security engine that crashes production during routine CI/CD, batch jobs, or developer operations will immediately be uninstalled. K-ARGUS enforces five structural mechanisms to ensure legitimate workloads are **never falsely contained**:

### 5.1 Declarative Image Profile Baselining & Digest Anchoring
* Container images are cryptographically pinned by their immutable OCI Manifest Digest (`sha256:...`).
* During container startup, the engine enters an **Initialization Grace Window** ($\Delta t_{\text{init}} = 30\text{s}$), where entrypoint scripts, variable interpolation (`envsubst`), and package setup are checked against the image manifest layer history.
* Commands declared in the container's OCI configuration (`ENTRYPOINT`, `CMD`) and build layers are classified as `BASELINE_AUTHORIZED` and bypass attack classification.

### 5.2 Distinguishing Administrative & Batch Tasks (CronJobs, CI/CD, Log Rotators)
Administrative jobs routinely spawn shell processes (`/bin/sh`, `tar`, `gzip`, `curl`, `rsync`) that look identical to attacker reconnaissance. K-ARGUS distinguishes them via:
1. **Kubernetes OwnerReference Hierarchy:** A process spawned by a pod owned by a `Kind: CronJob` or `Kind: Job` inherits an administrative execution tag.
2. **Temporal Periodicity Invariant:** Recurring cron operations exhibit deterministic periodicity ($\Delta t \approx 3600\text{s} \pm 5\text{s}$). The Lineage Engine checks historical task recurrence. If the identical process chain executes periodically, its anomaly score is zeroed.
3. **User Authentication Lineage:** Interactive terminal sessions (`kubectl exec`) attach an authenticated Kubernetes API audit token to the pod's cgroup, routing the event through SOC audit review rather than triggering autonomous kill actions.

### 5.3 Reversible Containment (The Tier E1 Shield)
If an uncharacteristic, novel behavior occurs in a critical service:
* **The system never issues a destructive `SIGKILL` or pod deletion autonomously.**
* It executes **Tier E1: `cgroup.freeze`**. This pauses process thread execution in kernel space without releasing file descriptors, tearing down TCP connections, or terminating memory state.
* The system evaluates downstream impact. If the freeze triggers an availability drop on an upstream payment flow, or if administrative review verifies legitimate execution, the node issues `cgroup.freeze = 0` (unfreeze). The application resumes within $<2\text{ms}$ with zero dropped transactions.

---

## 6. False-Negative Elimination (Anti-Evasion Architecture)

Attackers actively design exploits to blend in with legitimate workloads. K-ARGUS neutralizes common evasions:

### 6.1 Living-off-the-Land Binaries (LOLBins) Defense
* **The Evasion:** An attacker uses native binaries (`curl`, `bash`, `awk`, `find`) rather than dropping custom malware.
* **The Countermeasure:** Detection is **transition-centric, not binary-centric**. 
  * A Python web service executing `read()` and `write()` on a database socket is normal.
  * That same Python process calling `execve("/bin/sh")` is an illegal **Cross-Modality State Transition**. The transition `Python -> /bin/sh` is flagged at the LSM hook `bprm_check_security` regardless of the fact that `/bin/sh` is a legitimate Linux binary.

### 6.2 Fileless Execution & In-Memory Droppers (`memfd_create`)
* **The Evasion:** Attackers allocate anonymous in-memory files via `memfd_create()`, write executable ELF bytes, and run `fexecve()`, avoiding disk writes.
* **The Countermeasure:** The eBPF hook at `bprm_check_security` inspects the backing `struct file`. If `file->f_path.dentry->d_name` belongs to `shm` or `memfd`, and the binary has no persistent backing inode on a read-only container rootfs, it is flagged as an unauthorized in-memory payload.

### 6.3 Process Hollowing & Masquerading
* **The Evasion:** An attacker renames `/proc/self/comm` to `nginx` or overwrites process arguments (`argv[0]`) to disguise a backdoor.
* **The Countermeasure:** `Anchor(P)` ignores userspace strings. It binds directly to the in-kernel `struct file` of the executable binary and its immutable inode number. Renaming `comm` or editing `argv` does not alter the underlying kernel inode or binary page hash.

---

## 7. Fault Handling, Bugs & Distributed Edge Cases

| Failure Mode / Edge Case | Concrete Root Cause | Architectural Defense & Mitigation Invariant |
| :--- | :--- | :--- |
| **BPF Ring Buffer Overflow** | Burst of 50,000 syscalls/sec overwhelms buffer capacity. | BPF program increments kernel-side drop counter `dropped_events`. Userspace detects counter delta, enters **Degraded Assurance State ($I_0$)**, notifies peer nodes of local blindness, and falls back to strict target-side conservative gating. |
| **PID Rollover / TOCTOU** | Target process exits; another process reuses the exact same PID before containment acts. | Containment actuator uses Linux `pidfd_open(pid, 0)` and verifies `pidfd_birth_nsec` against the token's target anchor. If birth timestamps differ by even 1 nanosecond, the kernel rejects actuation. |
| **Network Partition / Split-Brain** | Worker node is severed from cluster mesh during an attack. | **Partition Safety Invariant:** Partitioned nodes retain autonomy strictly for low-impact, reversible actions (**Tier E0–E2**). Autonomous high-impact actions (**Tier E3–E5**) are completely frozen. |
| **NTP Clock Skew / Drift** | Hardware clock drifts by $\pm 20\text{s}$ or attacker tampers with local NTP daemon. | System relies on **Vector Clocks and Lamport Timestamps** stamped in DSSE envelopes for causal ordering. Absolute wall-clock time is used only for coarse TTL expiration ($TTL \le 10\text{s}$). |
| **Ephemeral Container Churn** | Container completes its job and exits before containment token arrives. | Actuator checks `cgroup.events` (`populated == 0`). If workload is gone, actuation returns `NO_OP_OBSERVED` with zero error cascades. |
| **Multi-Threaded Fork Bombs** | Exploit creates thousands of threads to exhaust memory. | eBPF rate-limiting in kernel space limits ring buffer emission to 100 events/sec per cgroup; triggers cgroup v2 `pids.max` containment. |

---

## 8. Concrete Threat Scenarios: How the System Reacts

### Scenario A: The 10-Pod Coordinated Sybil Framing Attack ($T_6$)
* **Attacker Action:** An adversary gains shell access in 10 low-privilege pods and executes identical scripted commands accusing an innocent CoreDNS or Database pod of lateral scanning.
* **System Reaction:**
  1. Zone 1 ingests the 10 incoming evidence objects.
  2. Zone 2 extracts the process lineage and command tokens from all 10 alerts.
  3. Formula M-02 (WL DAG Kernel) and Formula M-03 (NCD) between all pairs evaluate to $>0.95$.
  4. Redundancy matrix entries set to $R_{ij} \approx 0.95$.
  5. The Independence Engine evaluates continuous support (Formula M-07):
     $$N_{\text{eff}} = \frac{10^2}{10 + 2 \cdot (45 \cdot 0.95)} = \frac{100}{10 + 85.5} = \frac{100}{95.5} \approx \mathbf{1.04}$$
  6. Formula M-06 calculates Von Neumann spectral entropy: $S(\hat{R}) \approx 0.05\text{ bits} \ll \log_2(10) = 3.32\text{ bits}$.
  7. **Verdict:** $N_{\text{eff}} = 1.04 < \text{Threshold}(3.0)$. The system treats the 10 reports as **1 single claim**, logs the anomaly, halts autonomous containment, and flags the 10 reporting pods for coordinated collusion investigation.

### Scenario B: Exploitation of Payment Pod During Peak Traffic ($T_{11}$)
* **Attacker Action:** Exploit triggered on a high-throughput payment pod during Black Friday peak traffic.
* **System Reaction:**
  1. eBPF hook catches unauthorized memory execution (`memfd_create` + socket connect to external C2 IP).
  2. Proof basis verified; threat confidence high. Action Proposal generated for `TERMINATE Pod`.
  3. **Prediction Engine Gate:** Forks local dependency graph, runs SCM surgery $do(\text{TERMINATE})$ (Formula M-12).
  4. Simulation detects that terminating the pod severs the active checkout flow, causing an estimated $80,000/minute revenue drop (SLA violation).
  5. **Pareto Optimization (Formula M-13):** Reject `TERMINATE`. Select minimal sufficient reversible action:
     * **Tier E1 Actuation:** Freeze the single offending child worker thread via `cgroup.freeze` or drop only the specific C2 outbound socket connection via Netlink/nftables.
  6. Main payment pod continues serving legitimate checkout transactions without dropping customer sessions.

---

## 9. Verification & Review Protocol

Every future code contribution must be verified against the test matrix below before merging into `/Users/arpit/projects/k-mesh`:

```text
VERIFICATION TEST SUITE (Automated Integration Matrix)
├── TEST-01: Lineage Falsification (Attacker alters /proc/self/comm) -> Verified Anchor unchanged.
├── TEST-02: PID Reuse Race (Rapid fork/exit loop under containment) -> Zero false targets killed.
├── TEST-03: Sybil Collapse (N=50 colluding synthetic alerts) -> Verified N_eff <= 1.25.
├── TEST-04: Disjoint Multi-Modal Fusion (eBPF + Netflow + Auditd) -> Verified N_eff >= 2.75.
├── TEST-05: Reversible Freeze Timing -> Verified latency < 2ms; zero connection resets.
├── TEST-06: SCM Reachability Under Partition -> Verified zero destructive actions during split-brain.
├── TEST-07: Weisfeiler-Lehman Tree Kernel Benchmark -> Verified sub-1ms computation for k=8 trees.
├── TEST-08: NCD Compression Distance Accuracy -> Verified identical payloads yield NCD < 0.05.
├── TEST-09: Von Neumann Entropy Validation -> Verified rank-1 matrices yield S(R) -> 0.
└── TEST-10: Cgroup v2 Freeze/Thaw State Preservation -> Verified zero socket resets on active TLS sessions.
```
