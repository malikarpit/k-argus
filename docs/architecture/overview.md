# K-ARGUS System Architecture Overview

K-ARGUS enforces a strict **4-Zone Trust and Privilege Boundary** to guarantee non-transitive failure domains:

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                         ZONE 0: KERNEL SUBSTRATE                            │
│  Linux Kernel (>= 5.15 LTS) | BPF LSM Hooks | BPF Ring Buffers | Cgroups v2 │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ raw ring buffer events (O1)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│             ZONE 1: OBSERVATION BROKER & SENSOR BOUNDARY                    │
│  kargus-obs (UID 10001): Normalization, Sequence Stamping, DSSE Ed25519     │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ signed evidence (O2)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    ZONE 2: COMPLEX ANALYTICAL DOMAIN                        │
│  kargus-assess (UID 65534 nobody): Tri-Graph (Asset/Trust/Dep)               │
│  Pairwise Independence (N_eff) | Counterfactual SCM Simulation (do(A))       │
│  EMITS UNPRIVILEGED ACTION PROPOSALS ONLY (O4)                              │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ action proposal (O4)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│             ZONE 3: AUTHORITY & TARGET-SIDE BOUNDED ENFORCEMENT             │
│  kargus-auth (UID 10002): Minting time-bounded capability tokens (O5)       │
│  kargus-pep  (UID 10003): Target admission gate (Φ_admit) & Reversible Freez│
└─────────────────────────────────────────────────────────────────────────────┘
```

## Fundamental Axiom
$$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
