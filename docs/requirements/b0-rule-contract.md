# K-ARGUS Baseline B0 Rule-Version Contract and Bounded Baseline Specification

**Document Version:** `2.1.0`  
**Analytical Model Version:** `b0-strict-v2.1.0`  
**Classification:** Canonical Baseline Contract (Roadmap Batch `C04-B02`)  
**Status:** COMPLETE & FROZEN  
**Governing Invariants:** `INV-E01`, `INV-ACT-09`, `INV-ACT-10`, `INV-IND-01`, `ADR-0014`, `ADR-0018`, `ADR-0019`, `ADR-0020`, `ADR-0023`, `ADR-0024`

---

## 1. Executive Purpose & Scope

Baseline B0 represents the **local-only heuristic rule baseline** of the K-ARGUS Zone 2 Analytical Daemon (`kargus-assess`). It evaluates local process lifecycle execution events solely within the immediate causal process tree without requiring peer consensus or multi-node mesh exchange.

### 1.1 Non-Compensatory Baseline Principles
1. **Bounded Reference, Not General Malware Detection:** Static path matching and heuristic lineage checks are **never advertised as general malware detection**. B0 is preserved as a mathematically bounded, deterministic baseline for empirical comparison against advanced causal graph reasoning (T1 / SCM / CRDT).
2. **Strict Proposal-Only Output (Zero Actuation Privilege):** B0 emits unprivileged `ActionProposalObject` records (conforming byte-for-byte to `proto/kargus/v1/proposal.proto`). B0 holds **zero kernel execution authority** (`ADR-0014`, `INV-ACT-09`).
3. **Every Proposal Traces to Admitted Evidence:** No proposal may be minted without referencing an immutable, cryptographically admitted evidence record (`INV-E01`). Proposals with empty or unverified evidence IDs are rejected immediately.
4. **Unsupported/Missing Ancestry Reduces Authority:** Autonomous containment authority requires verified causal context. When ancestry is missing, disconnected, or uncertain, B0 strictly reduces authority: `require_human_override = true`, and high-impact destructive actions are downgraded to reversible safe holds.

---

## 2. Rule Catalog and Transition Contracts

| Rule ID | Monitored Transition | Detection Predicate | Default Action | Confidence | Authority Classification |
|---|---|---|---|---|---|
| `RULE-B0-01-SHELL-FROM-WEBSERVER` | Parent daemon $\to$ child interactive shell | `is_webserver_or_daemon(parent)` $\land$ `is_interactive_shell(exec)` | `CGROUP_FREEZE` (Wire 1) | 0.95 | Autonomous (if lineage verified) |
| `RULE-B0-02-TEMP-DIR-EXEC` | Execution from world-writable or memfd | `is_temporary_directory(exec.binary_path)` | `CGROUP_FREEZE` (Wire 1) | 0.90 | Autonomous (if lineage verified) |
| `RULE-B0-03-PRIVILEGE-MUTATION` | Non-root parent $\to$ root child without su/sudo | `parent.uid > 0` $\land$ `exec.uid == 0` $\land$ $\neg\text{is\_sudo\_su}(exec)$ | `CGROUP_FREEZE` (Wire 1) | 0.98 | Autonomous (if lineage verified) |
| `RULE-B0-04-ANCESTOR-TRAVERSAL-UNCERTAIN` | Kernel LSM flags traversal fault | `exec.traversal_uncertainty == true` | `CGROUP_FREEZE` (Wire 1) | 0.85 | **Reduced:** `require_human_override = true` |

### 2.1 Rule B0-01: Shell from Webserver / Network Daemon
- **Target Threats:** Log4Shell (CVE-2021-44228), Spring4Shell (CVE-2022-22965), Apache Struts RCE, web webshells, PHP-FPM / CGI command injection.
- **Monitored Daemons:** `nginx`, `httpd`, `apache2`, `node`, `nodejs`, `python`, `python3`, `redis-server`, `gunicorn`, `uvicorn`, `envoy`, `caddy`, `lighttpd`, `mysqld`, `postgres`, `java`, `ruby`, `php`.
- **Monitored Shells:** `/bin/sh`, `/bin/bash`, `/bin/dash`, `/bin/zsh`, `/bin/ash`, `/bin/csh`, `/bin/tcsh`, `/bin/ksh`, `/bin/busybox`, and `/usr/bin/` counterparts.
- **Precision Exceptions:** Monitoring agents (e.g. `node_exporter`) are explicitly excluded to prevent false positives.
- **Missing Ancestry Handling:** If parent process is not present in DAG, B0-01 **does not fire**, preventing false positive alerts on legitimate interactive user shells.

### 2.2 Rule B0-02: Temporary Directory & Fileless Execution
- **Target Threats:** Second-stage dropper execution from world-writable directories, fileless in-memory ELF execution via `memfd_create`.
- **Monitored Paths / Prefixes:** `/tmp/`, `/var/tmp/`, `/dev/shm/`, `/run/user/`, `/run/lock/`, `/var/run/`, `memfd:`, `/memfd:`.
- **Missing Ancestry Handling:** Fires on path match, but if parent process is unobserved / missing from DAG, authority is reduced: `require_human_override = true` and security benefit is capped at 0.70.

### 2.3 Rule B0-03: Unauthorized Privilege Mutation
- **Target Threats:** SUID binary exploitation (e.g., Dirty COW, Dirty Pipe, PwnKit/pkexec if unapproved), kernel privilege escalation exploits creating root shells.
- **Allowed Privilege Escalation Binaries:** `/usr/bin/sudo`, `/usr/bin/su`, `/bin/su`.
- **Missing Ancestry Handling:** If parent is unobserved / missing from DAG, parent UID is unknown; B0-03 does not fire without parent evidence.

### 2.4 Rule B0-04: Ancestor Traversal Uncertainty
- **Target Threats:** Race conditions during rapid process fork/exit, PID wraparound, unreadable cgroup hierarchies, or corrupted procfs metadata (`KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN`).
- **Safety Invariant:** Governed by Prime Directive 0.2 (Fail-Closed Under Uncertainty). Emits a scoped safe-hold proposal; strictly enforces `require_human_override = true`.

---

## 3. False Positives & Documented Blind Spots (Evasion Vectors)

As a static heuristic baseline, B0 has known and deliberate blind spots that necessitate higher-tier causal analysis (T1/SCM):

### 3.1 Documented False Positives
1. **Legitimate Maintenance Scripts:** An authorized administrator invoking `/bin/bash` via an admin web interface or CI/CD agent triggers Rule B0-01.
2. **Build and Package Compilers:** Legitimate package builds (e.g., Cargo, pip, npm) executing temporary build scripts in `/tmp` trigger Rule B0-02.
3. **Enterprise SUID Wrappers:** Enterprise identity wrappers (e.g., `pbrun`, `dzdo`, `sesu`) not included in the standard su/sudo allowlist trigger Rule B0-03.
4. **Transient Procfs Latency:** High-throughput fork storms causing transient cgroup lookup latency trigger Rule B0-04.

### 3.2 Documented Blind Spots & Evasion Vectors (What B0 Misses)
1. **Binary Renaming:** If an attacker copies `/bin/sh` to an innocuous path (e.g., `/var/www/html/worker.elf`), B0-01 fails to detect the shell execution.
2. **Anonymous Memory Injection:** If an attacker injects shellcode directly into an existing daemon thread via `ptrace` or anonymous `mmap` without using `memfd_create`, B0-02 fails to detect the execution.
3. **Interpreter Inline Code Execution:** An attacker executing `python3 -c "import socket,os,pty; ..."` directly from the webserver without spawning a shell binary bypasses B0-01 because `python3` is categorized as a daemon, not a shell.
4. **Lineage Severing (Double-Forking / Re-parenting):** An attacker double-forking so that the process is re-parented to `init` (PID 1) before executing a payload breaks simple parent-child lineage matching unless resolved by full DAG reconstruction.

---

## 4. Authority Reduction & Safety Gate Rules

Before any proposal is finalized, B0 enforces four non-compensatory safety gates:

1. **Admitted Evidence Pre-Condition:** `evidence_id.empty() == true` results in **zero proposals**. No proposal can exist without traceability to an admitted evidence object (`INV-E01`).
2. **Missing Ancestry Authority Reduction:** When `parent_node_opt.has_value() == false`:
   - `require_human_override` is forced to `true`.
   - Destructive actions (`PROCESS_TERMINATE`, `NETWORK_ISOLATE`) are downgraded to reversible `CGROUP_FREEZE`.
   - Security benefit is capped at `0.70`.
3. **Deterministic Shield Veto (`INV-ACT-10`):** If the SCM consequence simulation detects a critical system service in the blast radius of containment, or if SLA availability loss exceeds 0.80:
   - Action is downgraded to `SAFE_HOLD` (Wire 6).
   - `require_human_override` is forced to `true`.
4. **Paraconsistent Conflict Gating (`ADR-0019`):** If multi-witness evidence exhibits conflict mass $\mu_C > 0.50$:
   - Action is downgraded to `SAFE_HOLD` (Wire 6).
   - `require_human_override` is forced to `true`.
5. **Sybil Collusion Gating (`INV-IND-01`):** If effective support $N_{\text{eff}} < 3.0$ for high-tier containment actions (Tier E3+):
   - `require_human_override` is forced to `true`.

---

## 5. Wire Representation & Dwell Windows

- **Action Type Wire Mapping:**
  - `ACTION_TYPE_UNSPECIFIED`: 0
  - `ACTION_TYPE_CGROUP_FREEZE`: 1
  - `ACTION_TYPE_BPF_LSM_BLOCK`: 2 (Kernel fast-path only, never emitted by B0)
  - `ACTION_TYPE_NETWORK_ISOLATE`: 3
  - `ACTION_TYPE_PROCESS_TERMINATE`: 4
  - `ACTION_TYPE_NODE_DRAIN`: 5
  - `ACTION_TYPE_SAFE_HOLD`: 6
- **Default Reversible Dwell Window:** 500 ms (`ADR-0024`), enabling zero-downtime rollback if subsequent evidence invalidates the hypothesis.
