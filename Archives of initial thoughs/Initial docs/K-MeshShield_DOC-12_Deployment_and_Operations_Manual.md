# K-MeshShield — DOC-12
## Deployment & Operations Manual

**Document ID:** KM-DOC-12  
**Project:** K-MeshShield  
**Status:** Deployment & Operations Baseline  
**Format:** Markdown  
**Audience:** Project Coordinator, Development Team, Lab Operator, Test Engineer, Evaluation Panel Support  
**Depends On:** DOC-01 through DOC-11  
**Primary Purpose:** Define how K-MeshShield is provisioned, installed, configured, started, operated, tested, recovered, upgraded, and demonstrated on the project testbed.

---

# 1. Purpose

DOC-12 converts the architecture and test specifications into an operational procedure.

The goal is that a team member who did not write the individual components can follow this document and answer:

- What machine should run what?
- What operating system is required?
- How is Linux provisioned?
- How is K-MeshShield installed?
- How are node identities created?
- How are peers enrolled?
- How is the security policy loaded?
- How is the eBPF subsystem started?
- How is the distributed mesh started?
- How is the dashboard started?
- How are test workloads deployed?
- How is the Level-3 demonstration prepared?
- How is a test executed?
- How is the environment reset?
- How is a failed node recovered?
- How are logs and evidence collected?
- How is the system upgraded?
- How do we avoid accidentally operating against the wrong machine or policy?

The operational principle is:

```text
Provision
   ↓
Verify
   ↓
Install
   ↓
Identity
   ↓
Enroll
   ↓
Configure
   ↓
Start
   ↓
Health Check
   ↓
Test
   ↓
Observe
   ↓
Collect Evidence
   ↓
Recover / Reset
```

---

# 2. Operational Scope

This document covers:

```text
Development
Local laboratory
Three-node Level-2 system
Level-3 evaluation environment
Level-4 experimental environment
```

It does not claim to be a production enterprise deployment guide.

A future production deployment would require additional work around:

- enterprise PKI;
- secure boot;
- hardware-backed key protection;
- secrets management;
- upgrade orchestration;
- compliance;
- operational monitoring;
- incident response;
- high availability;
- formal release management.

---

# 3. Supported Operating Model

The recommended project architecture is:

```text
                    Developer / Control Machine
                         MacBook
                            │
          ┌─────────────────┼─────────────────┐
          │                 │                 │
          ▼                 ▼                 ▼
      Linux VM A        Linux VM B        Linux VM C
          │                 │                 │
          └─────────────────┼─────────────────┘
                            │
                       Optional LAN
                            │
                            ▼
                     Raspberry Pi 5
                       Linux ARM64
```

Optional Level-4 node:

```text
Cloud / Physical x86_64 Linux
```

---

# 4. Role of the MacBook

The MacBook is primarily:

```text
Development machine
Control machine
Dashboard host
Build host
Documentation host
Test orchestrator
```

It may also host Linux virtual machines.

The MacBook should **not** be treated as the target Linux kernel for the eBPF security layer.

The real eBPF component executes inside Linux.

---

# 5. Role of the Raspberry Pi 5

The Raspberry Pi 5 is an optional but highly valuable real security node.

Recommended role:

```text
Linux ARM64 K-MeshShield node
```

It provides:

- physical Linux machine;
- ARM64 architecture;
- real network boundary;
- independent node failure scenario;
- heterogeneous deployment experiment.

---

# 6. Role of Linux VMs

Linux VMs provide:

- rapid node creation;
- repeatability;
- disposable test environments;
- multi-node experiments;
- controlled snapshots;
- fault experiments.

They are especially useful for Level 1–3 development.

---

# 7. Recommended Linux Baseline

Use a recent, supported Linux distribution with:

- modern Linux kernel;
- eBPF support;
- BTF availability;
- required BPF/LSM features;
- container support;
- Rust toolchain support.

The exact distribution and kernel versions must be recorded in the environment manifest.

Do not claim universal Linux compatibility.

---

# 8. Hardware / Environment Classes

Define environments using IDs.

Example:

```text
ENV-MAC-DEV
ENV-LINUX-VM-A
ENV-LINUX-VM-B
ENV-PI5-A
ENV-X86-LAB
ENV-L3-PANEL
ENV-L4-RESEARCH
```

Every experiment result must reference an environment ID.

---

# 9. Minimum Level-1 Environment

```text
1 Linux machine or VM

Recommended:
2 CPU cores+
4 GB RAM+
20 GB disk
modern Linux kernel
```

Actual requirements depend on the eBPF programs and workload.

---

# 10. Minimum Level-2 Environment

```text
3 Linux nodes

Node A
Node B
Node C
```

Each node should have:

- Linux;
- K-MeshShield agent;
- node identity;
- network connectivity;
- test workload capability.

---

# 11. Recommended Level-3 Environment

Preferred:

```text
Node A → Linux VM on Mac
Node B → Linux VM on Mac
Node C → Raspberry Pi 5
```

This demonstrates:

- real Linux kernels;
- real node-to-node communication;
- physical/virtual heterogeneity;
- ARM64 participation.

Alternative:

```text
3 Linux VMs
```

is acceptable if the hardware topology is constrained.

---

# 12. Level-4 Environment

Preferred:

```text
Node A → Mac-hosted Linux
Node B → Mac-hosted Linux
Node C → Raspberry Pi 5
Node D → x86_64 Linux
Node E+ → additional VMs
```

The exact number is based on available resources.

---

# 13. Network Requirements

All security nodes need reliable connectivity for normal operation.

Required:

- unique IP or resolvable hostnames;
- node-to-node connectivity;
- required transport port;
- DNS or static host mapping;
- time synchronization where practical.

The mesh should not assume that network connectivity is always available; disconnected operation is part of the test plan.

---

# 14. Recommended Lab Network

Use a private laboratory network.

Example:

```text
192.168.50.0/24
```

Conceptually:

```text
192.168.50.10  Node A
192.168.50.11  Node B
192.168.50.12  Node C / Pi
```

These addresses are examples only and must be adapted to the actual local network.

---

# 15. Port Allocation

Use an explicit port registry.

Example:

```text
K-MeshShield Mesh      7443/TCP or configured transport
Control API             8080/TCP
Dashboard               3000/TCP
Metrics                 9090/TCP
```

The actual values must be recorded in the deployment configuration rather than hard-coded into documentation.

---

# 16. Firewall Rule Philosophy

Permit only required traffic.

Conceptually:

```text
Node A
  ├── mesh → Node B
  ├── mesh → Node C
  └── API → authorized operator network
```

Do not expose the control API to the public internet during development.

---

# 17. Time Synchronization

Distributed timestamps are useful for diagnostics.

Use available operating-system time synchronization.

However:

```text
timestamp
```

is not the sole basis for:

- replay protection;
- authoritative event ordering;
- high-impact authorization.

Sequence/message IDs remain part of the protocol.

---

# 18. Initial Software Toolchain

Recommended:

```text
Rust
Cargo
LLVM/Clang where needed
Linux kernel headers/BTF tooling as required
Git
Docker
container runtime
Kubernetes tooling if enabled
```

Supporting tools may include:

```text
iproute2
bpftool
tcpdump
ss
curl
jq
systemd tools
```

The exact package names vary by Linux distribution.

---

# 19. Developer Workstation Setup

The developer workstation should contain:

```text
Git repository
Rust toolchain
Docker
Linux VM tooling
SSH
test scripts
documentation
dashboard development tools
```

Keep host-specific dependencies separate from reproducible project dependencies.

---

# 20. Repository Checkout

Standard workflow:

```text
git clone <repository>
cd kmeshshield
```

Then:

```text
git status
git branch
git log -1
```

The exact repository URL is intentionally omitted from this design document until the project repository is finalized.

---

# 21. Branching Strategy

Recommended:

```text
main
develop
feature/<name>
fix/<name>
research/<name>
```

The exact branching workflow can be adapted to the team.

The Level-3 presentation build must be tied to a known git commit or release tag.

---

# 22. Versioning

Each node should expose:

```text
project_version
agent_version
protocol_version
schema_version
```

Example:

```text
K-MeshShield: 0.3.0
Protocol: 1.0
Schema: 1.0
```

---

# 23. Build Modes

Use at least:

```text
development
test
release
```

Development:

- verbose logging;
- debug symbols;
- rapid iteration.

Test:

- deterministic configuration;
- structured output;
- experiment instrumentation.

Release:

- optimized;
- reduced debug logging;
- fixed configuration version;
- reproducible artifact metadata.

---

# 24. Linux Preflight

Before installing K-MeshShield on a node, verify:

```text
[ ] Linux
[ ] supported kernel
[ ] required BPF features
[ ] sufficient CPU/RAM
[ ] network access
[ ] required ports available
[ ] clock functioning
[ ] container runtime if required
[ ] Rust/runtime dependency requirements satisfied
```

---

# 25. Kernel Preflight

Collect:

```bash
uname -a
uname -r
uname -m
```

Record:

```text
kernel version
architecture
distribution
```

Then inspect relevant BPF support using the project's supported tooling.

The exact commands may vary by kernel/distribution.

---

# 26. BPF Capability Preflight

The implementation should provide a helper:

```text
kmesh doctor
```

or equivalent.

It should report:

```text
Linux kernel
BTF availability
BPF support
required map support
required hook support
LSM availability where needed
container context support
```

This avoids asking developers to manually inspect many low-level conditions.

---

# 27. K-MeshShield Installation

Preferred long-term method:

```text
install script
or
package
or
container/image
```

During early development:

```text
cargo build
```

is acceptable.

The installer should eventually separate:

```text
agent binary
eBPF components
configuration
service definition
dashboard/API
```

---

# 28. Installation Directory

Suggested:

```text
/etc/kmeshshield/
```

for configuration.

```text
/var/lib/kmeshshield/
```

for persistent state.

```text
/var/log/kmeshshield/
```

for logs where file-based logging is used.

```text
/usr/local/bin/
```

or a package-managed location for binaries during development.

The final installation layout may vary by deployment mechanism.

---

# 29. Configuration Layout

Suggested:

```text
/etc/kmeshshield/
├── config.toml
├── node.toml
├── peers.toml
├── policy/
│   ├── local.toml
│   └── distributed.toml
└── schemas/
```

The actual serialization can change.

---

# 30. Configuration Principles

Configuration must separate:

```text
identity
transport
security policy
runtime behavior
test configuration
logging
storage
```

Do not put private keys into normal source-controlled configuration.

---

# 31. Node Configuration

Logical configuration:

```toml
[node]
node_id = "node-01"
environment = "ENV-L3-PANEL"

[agent]
log_level = "info"

[mesh]
listen_address = "0.0.0.0"
listen_port = 7443

[storage]
path = "/var/lib/kmeshshield"
```

This is illustrative.

Actual configuration keys follow implementation.

---

# 32. Peer Configuration

Initial static topology:

```toml
[[peer]]
node_id = "node-02"
address = "192.168.50.11"
port = 7443

[[peer]]
node_id = "node-03"
address = "192.168.50.12"
port = 7443
```

Dynamic membership is an optional later capability.

---

# 33. Node Identity Provisioning

Each node must have its own identity.

Conceptually:

```text
generate keypair
      ↓
derive node ID
      ↓
store private key securely
      ↓
publish/register public identity
      ↓
enroll peer
```

Never copy the same private key between nodes.

---

# 34. Development Key Storage

For the laboratory:

```text
restricted local filesystem
```

with:

- no repository storage;
- strict filesystem permissions;
- explicit backup handling;
- test keys clearly marked as lab keys.

---

# 35. Level-4 Key Handling

Level 4 should improve key handling with:

- dedicated secret-management procedure;
- key rotation plan;
- revocation procedure;
- audit records;
- recovery process.

Hardware-backed key storage is optional research/production enhancement.

---

# 36. Enrollment Workflow

Recommended manual workflow for initial levels:

```text
1. Create Node A
2. Create Node B
3. Create Node C
4. Exchange public identities
5. Define allowed membership
6. Start agents
7. Perform mutual authentication
8. Verify peer table
```

---

# 37. Enrollment Verification

After enrollment:

```text
kmesh peer list
```

or equivalent API should show:

```text
node-02 ACTIVE
node-03 ACTIVE
```

Verify that:

- IDs are correct;
- keys match expected records;
- no unknown peer exists.

---

# 38. Policy Provisioning

Before enabling enforcement:

```text
load policy
validate policy
display policy version
run policy tests
activate policy
```

Policy version must be visible.

---

# 39. Safe Policy Rollout

Use:

```text
observe-only
```

mode first.

Then:

```text
alert-only
```

Then:

```text
enforcement
```

for a new rule.

This prevents a rule mistake from unexpectedly isolating the entire lab.

---

# 40. Policy Modes

Recommended:

```text
OBSERVE
ALERT
ENFORCE
```

Optional:

```text
DRY_RUN
```

---

# 41. eBPF Deployment

The agent should load required eBPF components during startup or via an explicit initialization command.

Conceptually:

```text
agent start
   ↓
environment check
   ↓
load eBPF program(s)
   ↓
verify attachment
   ↓
initialize maps/ring buffers
   ↓
start event consumer
```

---

# 42. eBPF Verification

The operator should be able to verify:

```text
program loaded
hook attached
event channel active
```

using:

```text
K-MeshShield diagnostic output
```

and, where needed, Linux BPF inspection tooling.

---

# 43. Agent Startup Sequence

Recommended startup order:

```text
1. Read configuration
2. Validate configuration
3. Load identity
4. Verify kernel capabilities
5. Initialize storage
6. Load eBPF subsystem
7. Initialize event pipeline
8. Start local policy engine
9. Initialize mesh transport
10. Start peer sessions
11. Start API
12. Start metrics
13. Report READY
```

The node must not report `READY` before critical components are initialized.

---

# 44. Agent Shutdown Sequence

```text
1. Stop accepting new high-impact requests
2. Stop new actions
3. Flush critical audit state
4. Close peer sessions
5. stop event intake
6. unload/close eBPF resources as appropriate
7. close storage
8. exit
```

---

# 45. Health Model

Expose at least:

```text
STARTING
READY
DEGRADED
FAILED
STOPPING
```

Sub-checks:

```text
kernel
ebpf
storage
identity
mesh
policy
api
```

---

# 46. Readiness Check

The node is ready only if:

```text
kernel = OK
ebpf = OK
identity = OK
storage = OK
policy = VALID
```

Mesh peer availability should be represented separately because the node can be locally ready while the distributed plane is degraded.

---

# 47. Liveness Check

Liveness should confirm:

```text
agent process responsive
main event loop alive
```

A live but unhealthy agent should report:

```text
DEGRADED
```

rather than pretending all systems are healthy.

---

# 48. Dashboard Startup

Recommended architecture:

```text
React/Vite frontend
        ↓
Control/API
        ↓
K-MeshShield agent/coordinator
```

The dashboard should connect only to authorized API endpoints.

---

# 49. Dashboard Preflight

Verify:

```text
API reachable
node health visible
peer list visible
security events visible
assertions visible
actions visible
audit timeline visible
```

---

# 50. Metrics Startup

If metrics are enabled:

```text
agent
  ↓
metrics endpoint
  ↓
local collector / dashboard
```

Core metrics:

```text
events
assertions
messages
rejections
actions
latency
CPU
memory
peer health
```

---

# 51. Test Workload Deployment

Use purpose-built applications.

Recommended:

```text
kmesh-demo-frontend
kmesh-demo-api
kmesh-demo-worker
```

They should be intentionally simple.

---

# 52. Demonstration Workload Structure

```text
frontend
   ↓
api
   ↓
worker
```

Normal policy:

```text
frontend → api
api → worker
```

Restricted behavior:

```text
frontend → worker
```

unless explicitly allowed.

---

# 53. Synthetic Secret Setup

Example:

```text
/var/run/kmesh/test-secret
```

Contents:

```text
KMS-DEMO-ONLY-SECRET
```

Never use actual secrets.

---

# 54. Test Endpoint

Create a lab-only endpoint:

```text
kmesh-test-endpoint
```

The endpoint can provide:

```text
HTTP 200
test connection received
```

Its purpose is to make network behavior clearly observable.

---

# 55. Demo Policy

The Level-3 demo policy should include rules such as:

```text
unexpected shell in protected workload
    → local alert/containment

synthetic secret access
    → evidence

restricted network connection
    → evidence

combined runtime chain
    → high-confidence assertion
```

Exact policy thresholds must match the implementation and test plan.

---

# 56. Level-3 Startup Checklist

```text
[ ] Mac available
[ ] Linux VM A running
[ ] Linux VM B running
[ ] Raspberry Pi running
[ ] all nodes time/identity checked
[ ] peer list correct
[ ] policies loaded
[ ] eBPF active
[ ] dashboard running
[ ] test workload healthy
[ ] test endpoint healthy
[ ] test secret present
[ ] attack scripts ready
[ ] audit collection ready
[ ] reset script tested
```

---

# 57. Level-3 Start Procedure

Conceptually:

```text
Start Node A
    ↓
Start Node B
    ↓
Start Node C
    ↓
Verify peer health
    ↓
Verify eBPF
    ↓
Verify workload
    ↓
Verify baseline
    ↓
Begin demonstration
```

---

# 58. Baseline Before Demo

Record:

```text
node status
policy version
peer connections
active assertions
active actions
CPU
memory
workload state
```

Save this as:

```text
pre-demo-state
```

---

# 59. Execute Demo

Sequence:

```text
1. Start normal workload
2. Demonstrate normal communication
3. Trigger controlled suspicious behavior
4. Show kernel observation
5. Show local detection
6. Show containment
7. Show signed evidence
8. Show peer propagation
9. Generate supporting evidence
10. Show distributed decision
11. Show scoped action
12. Show audit timeline
13. Restore state
```

---

# 60. Demo Reset

After demonstration:

```text
1. Stop attack workload
2. remove temporary restrictions
3. restore policy
4. clear test state
5. reset test credentials
6. verify node health
7. verify peer health
8. verify workload health
```

---

# 61. Full Lab Reset

For development, provide:

```text
scripts/reset-lab
```

It should:

```text
stop test workloads
clear temporary state
reset demo policies
remove temporary network rules
restart agents if required
reinitialize test database
```

Do not delete long-term audit results unless explicitly requested.

---

# 62. Experiment Lifecycle

Each experiment should follow:

```text
PREPARE
   ↓
HEALTH CHECK
   ↓
BASELINE
   ↓
STIMULUS
   ↓
OBSERVE
   ↓
COLLECT
   ↓
CLEANUP
   ↓
VERIFY
   ↓
SAVE RESULTS
```

---

# 63. Experiment Runner

Recommended command:

```text
./scripts/run-experiment <EXPERIMENT-ID>
```

The runner should:

- validate environment;
- record commit;
- record configuration;
- execute setup;
- run test;
- collect logs;
- collect metrics;
- run cleanup;
- generate summary.

---

# 64. Environment Manifest

Each environment should produce:

```yaml
environment_id:
host:
architecture:
os:
kernel:
cpu:
memory:
container_runtime:
kmeshshield_version:
protocol_version:
schema_version:
git_commit:
```

The exact format can be JSON/YAML/TOML.

---

# 65. Log Collection

Collect:

```text
agent logs
eBPF event logs
protocol logs
audit logs
test harness logs
system metrics
```

Never rely only on dashboard screenshots.

---

# 66. Log Levels

Recommended:

```text
ERROR
WARN
INFO
DEBUG
TRACE
```

Use:

```text
INFO
```

for panel presentation.

Use:

```text
DEBUG/TRACE
```

during development.

---

# 67. Structured Logging

Logs should preferably be machine-readable:

```json
{
  "timestamp": "...",
  "level": "INFO",
  "node_id": "node-01",
  "event": "ASSERTION_CREATED",
  "assertion_id": "asr-01"
}
```

This facilitates experiment parsing.

---

# 68. Avoiding Sensitive Logs

Never log:

- private keys;
- raw secret values;
- access tokens;
- unnecessary credentials;
- confidential payloads.

Use:

```text
redacted
hash
identifier
classification
```

instead.

---

# 69. Common Failure: eBPF Does Not Load

Diagnostic sequence:

```text
1. Check Linux kernel
2. Check BPF support
3. Check BTF
4. Check required hook
5. Check permissions/capabilities
6. check program verifier error
7. inspect agent logs
```

The diagnostic tool should eventually automate these checks.

---

# 70. Common Failure: No Events

Check:

```text
agent healthy?
eBPF loaded?
hook attached?
event workload actually executing?
ring buffer consumer active?
policy filtering too aggressively?
container context configured?
```

---

# 71. Common Failure: Peer Cannot Connect

Check:

```text
IP/hostname
port
firewall
transport configuration
node identity
certificate/key
protocol version
peer membership
```

Do not immediately change security settings broadly.

---

# 72. Common Failure: Signature Invalid

Check:

```text
sender public key
message encoding
canonical serialization
payload hash
clock/expiry
sequence
key rotation state
```

A signature failure should not simply be bypassed to "make the demo work."

---

# 73. Common Failure: Duplicate Action

Investigate:

```text
action_id
idempotency key
retry behavior
state persistence
```

The correct fix should preserve idempotency rather than disabling retries entirely.

---

# 74. Common Failure: State Divergence

Check:

```text
state versions
policy versions
missing deltas
peer connectivity
message loss
reconciliation logs
```

Do not manually edit databases on a demo build unless recovery procedure explicitly requires it.

---

# 75. Common Failure: Dashboard Says Blocked, Process Still Runs

This is a critical issue.

Verify independently:

```text
actual process state
actual network state
kernel enforcement log
action result
```

The dashboard must not be trusted as proof of enforcement.

---

# 76. Common Failure: Workload Disappears

Determine whether it was:

```text
expected quarantine
unexpected process crash
container restart
scheduler behavior
actual bug
```

Use audit + system logs + container state.

---

# 77. Recovery Procedure — Node Failure

If Node B fails:

```text
1. confirm node failure
2. keep A/C operational
3. verify local security
4. document event
5. restart B
6. authenticate
7. reconcile state
8. verify peer status
```

---

# 78. Recovery Procedure — Network Partition

```text
1. verify partition
2. confirm local security continues
3. avoid unauthorized global actions
4. restore connectivity
5. peer handshake
6. state reconciliation
7. policy validation
8. confirm healthy status
```

---

# 79. Recovery Procedure — Corrupted Local State

Preferred:

```text
stop affected service
      ↓
preserve corrupted artifact for analysis
      ↓
restore known-good state
      ↓
restart
      ↓
reconcile with peers
      ↓
audit recovery
```

Do not delete evidence before preserving it for the relevant experiment.

---

# 80. Recovery Procedure — Identity Compromise Simulation

For a controlled lab node:

```text
1. mark test identity compromised
2. stop node
3. revoke/quarantine identity
4. generate replacement identity
5. enroll replacement
6. reconcile state
7. verify old identity rejected
```

This can become a Level-4 enhancement if dynamic revocation is not in the Level-3 build.

---

# 81. Upgrade Procedure

For each upgrade:

```text
1. record current version
2. capture state
3. stop traffic/actions if needed
4. upgrade
5. restart
6. verify schema/protocol compatibility
7. check peer connectivity
8. run smoke tests
9. run regression suite
```

---

# 82. Upgrade Rule

Never perform the first upgrade during the final evaluation demonstration.

The panel environment should use a frozen, previously tested release.

---

# 83. Rollback Procedure

A rollback should identify:

```text
software version
schema version
protocol version
state compatibility
```

If state is incompatible, use an explicit migration/recovery process.

---

# 84. Configuration Backup

Keep separate backups of:

```text
configuration
policies
public identity records
experiment definitions
```

Private keys require controlled handling and should not be copied casually.

---

# 85. Disaster Recovery Scope

Level 3:

```text
rebuild a node
restore identity/state
re-enroll
verify
```

Level 4:

```text
automated or scripted recovery
```

A fully enterprise-grade disaster recovery program is outside current project scope.

---

# 86. Lab Safety

Before every high-impact test:

```text
verify target nodes
verify network
verify synthetic credentials
verify no production endpoints
verify cleanup path
```

The operator should explicitly confirm:

```text
LAB = TRUE
```

before running attack simulations.

---

# 87. Production Safety Guardrail

The project should ideally include a safety check in test commands:

```text
environment.type == LAB
```

before executing attack harnesses.

If not:

```text
ABORT
```

This is especially important if test scripts perform actions such as process termination or network restriction.

---

# 88. Test Environment Labels

Recommended environment values:

```text
DEV
LAB
PANEL
RESEARCH
PRODUCTION_UNSUPPORTED
```

The test harness should refuse dangerous scenarios on unsupported environment values.

---

# 89. Dashboard Operator Roles

At minimum:

```text
VIEWER
OPERATOR
ADMIN
```

Only authorized roles may request test/administrative actions.

---

# 90. Dangerous Action Confirmation

For administrative UI:

```text
Quarantine
Revoke
Global action
Reset
```

should require explicit confirmation and display:

```text
target
scope
reason
policy version
```

---

# 91. Observability During Demonstration

Keep separate windows/views for:

```text
1. Dashboard
2. Node A terminal
3. Node B terminal
4. Node C terminal / Pi
5. workload terminal
```

This gives the panel visibility into the actual mechanics.

---

# 92. Recommended Panel Screen Layout

```text
┌──────────────┬──────────────┐
│ Dashboard    │ Node A logs  │
├──────────────┼──────────────┤
│ Node B logs  │ Node C logs  │
├──────────────┴──────────────┤
│ Demo workload / attack shell │
└──────────────────────────────┘
```

The exact physical screen arrangement is flexible.

---

# 93. Panel Presentation Freeze

At least 24–48 hours before evaluation:

```text
freeze source branch
freeze configuration
freeze environment
freeze policies
freeze dashboard build
freeze test scripts
```

Then perform a full rehearsal.

---

# 94. Rehearsal Schedule

Perform:

```text
Rehearsal 1:
technical verification

Rehearsal 2:
full demo

Rehearsal 3:
failure/recovery

Rehearsal 4:
final frozen environment
```

Do not change the production/demo code after the final rehearsal unless absolutely necessary.

---

# 95. Final Demonstration Backup

Prepare:

```text
recorded successful run
saved logs
exported event timeline
benchmark summary
source commit
```

The recording is backup evidence, not a substitute for a live demo.

---

# 96. Release Bundle

The Level-3 release should contain:

```text
bin/
configs/
schemas/
policies/
scripts/
tests/
dashboard/
docs/
experiment-definitions/
README.md
VERSION
```

---

# 97. One-Command Health Check

Create:

```text
./scripts/health-check
```

Expected output:

```text
[OK] Linux kernel
[OK] eBPF
[OK] identity
[OK] storage
[OK] policy
[OK] API
[OK] peer node-02
[OK] peer node-03
```

---

# 98. One-Command Demo Preparation

Create:

```text
./scripts/prepare-panel-demo
```

It should:

```text
verify environment
verify nodes
verify policies
verify eBPF
deploy workloads
prepare test secret
prepare test endpoint
clear stale incidents
run baseline checks
```

It must stop on critical errors.

---

# 99. One-Command Demo Run

Preferred:

```text
./scripts/run-panel-demo
```

It should:

```text
validate environment
run test scenario
collect evidence
record timing
produce summary
```

The actual attack step should remain deliberately bounded and lab-only.

---

# 100. One-Command Demo Reset

```text
./scripts/reset-panel-demo
```

It should:

```text
stop workload attack
restore policies
clear temporary rules
restore workload
verify node health
```

---

# 101. Operator Runbook

The final operator should have a one-page flow:

```text
CHECK
  ↓
PREPARE
  ↓
START
  ↓
VERIFY
  ↓
DEMO
  ↓
COLLECT
  ↓
RESET
```

Detailed procedures remain in DOC-12.

---

# 102. Deployment Decision Gate — VM vs Physical

Use VMs when:

```text
rapid development
resetability
fault experiments
```

Use physical nodes when:

```text
hardware diversity
real network behavior
panel demonstration
```

Recommended Level 3:

```text
2 VMs + 1 physical Pi
```

when available.

---

# 103. Kubernetes Deployment

When Kubernetes integration is enabled:

```text
K-MeshShield Agent
        ↓
DaemonSet
        ↓
one agent per Linux node
```

The deployment must clearly define:

- required privileges;
- host mounts;
- network permissions;
- eBPF requirements;
- security context;
- resource limits.

These details must be validated on the chosen Kubernetes environment before being treated as supported.

---

# 104. Non-Kubernetes Baseline

Kubernetes is not mandatory for the core Level-1 system.

A simpler deployment:

```text
Linux node
   ↓
K-MeshShield agent
   ↓
containers/processes
```

is preferred during initial eBPF development.

---

# 105. Container Deployment Model

Potential:

```text
K-MeshShield agent as host service
```

or:

```text
privileged security container
```

The final choice should depend on eBPF/host access requirements.

For Level 1 development, a host process is generally simpler to diagnose.

---

# 106. Security Capability Model

The agent may require elevated privileges for kernel/eBPF operations.

The deployment must follow least privilege where practical.

Do not blindly use full host privileges if a smaller capability set works.

The exact capability list must be validated experimentally.

---

# 107. System Service

For long-running nodes, use the host's service manager where appropriate.

Conceptually:

```text
kmeshshield.service
```

It should support:

```text
start
stop
restart
status
logs
```

---

# 108. Service Restart Policy

Development:

```text
manual
```

Panel/experimental:

```text
automatic restart after transient failure
```

But recovery behavior must be tested rather than assumed.

---

# 109. Data Directory Initialization

At first startup:

```text
create state directory
create database
create audit store
create cache
```

Verify ownership and permissions.

---

# 110. Storage Capacity Monitoring

Monitor:

```text
database size
audit size
event buffer
log size
state snapshot size
```

Set lab thresholds before the filesystem fills.

---

# 111. Log Rotation

Implement bounded log storage.

The project should avoid infinite debug logging.

---

# 112. Security Audit Storage

Audit records should be separated logically from debug logs.

Example:

```text
audit/
debug/
metrics/
```

This makes retention and integrity management easier.

---

# 113. Node Identity Backup Rule

For lab environments:

```text
document how to regenerate or restore
```

For Level 4:

```text
define identity recovery
define identity revocation
define replacement enrollment
```

Do not copy private keys indiscriminately.

---

# 114. Deployment Verification Matrix

| Component | Development | Level 2 | Level 3 | Level 4 |
|---|---:|---:|---:|---:|
| Linux node | Yes | Yes | Yes | Yes |
| eBPF | Yes | Yes | Yes | Yes |
| Rust agent | Yes | Yes | Yes | Yes |
| 3-node mesh | No | Yes | Yes | Yes |
| Raspberry Pi | Optional | Optional | Recommended | Recommended |
| Kubernetes | Optional | Optional | Optional | Recommended |
| Dashboard | Optional | Yes | Yes | Yes |
| Fault injection | Limited | Limited | Selected | Full |
| Benchmark harness | Basic | Basic | Required | Full |
| Recovery tooling | Basic | Basic | Required | Full |

---

# 115. Operational Metrics

The operator should watch:

```text
node status
peer count
message errors
event rate
assertion rate
action rate
CPU
memory
disk
queue depth
eBPF health
policy version
state version
```

---

# 116. Alert Conditions

Potential local alerts:

```text
eBPF subsystem failed
storage unavailable
peer authentication failure spike
message flood
signature failure spike
state divergence
policy validation failure
action execution failure
```

---

# 117. Operational State Machine

```text
BOOT
  ↓
SELF_CHECK
  ↓
IDENTITY_READY
  ↓
EBPF_READY
  ↓
POLICY_READY
  ↓
MESH_READY
  ↓
READY
```

Degraded branches:

```text
READY
  ↓
DEGRADED
  ↓
RECOVERY
  ↓
READY
```

Fatal:

```text
SELF_CHECK
  ↓
FAILED
```

---

# 118. Maintenance Tasks

Regularly:

```text
update dependencies
review kernel compatibility
check disk usage
review audit storage
rotate lab keys where appropriate
run regression suite
verify demo reproducibility
```

---

# 119. Dependency Update Rule

Do not update:

```text
kernel
Rust toolchain
eBPF libraries
container runtime
```

immediately before final evaluation.

Freeze a known-good environment.

---

# 120. Documentation During Operations

Every environment-specific deviation must be recorded.

Examples:

```text
Pi required manual network configuration
VM required kernel parameter
specific kernel needed for hook
```

The goal is to distinguish:

```text
general project requirement
```

from:

```text
temporary lab workaround.
```

---

# 121. Level-3 Environment Manifest Example

```yaml
environment_id: ENV-L3-PANEL

nodes:
  - node_id: node-01
    host_type: linux-vm
    architecture: aarch64
  - node_id: node-02
    host_type: linux-vm
    architecture: aarch64
  - node_id: node-03
    host_type: raspberry-pi-5
    architecture: aarch64

protocol_version: "1.0"
schema_version: "1.0"
policy_version: 17
project_version: "0.3.0"
```

Values are illustrative.

---

# 122. Final Level-3 Operational Sequence

The official evaluation environment should be reproducible as:

```text
1. Boot Mac
2. Boot Linux VM A
3. Boot Linux VM B
4. Boot Raspberry Pi
5. Verify network
6. Verify identities
7. Start Node A
8. Start Node B
9. Start Node C
10. Verify eBPF
11. Verify peers
12. Verify policies
13. Start workloads
14. Confirm healthy baseline
15. Start controlled scenario
16. Observe kernel event
17. Show local response
18. Show evidence propagation
19. Show distributed decision
20. Show enforcement
21. Show audit
22. Restore normal state
23. Save result
```

---

# 123. Final Level-3 Stop Sequence

```text
1. stop demo workload
2. restore policy
3. verify no active quarantine
4. save logs
5. save audit
6. stop dashboard if required
7. stop agents
8. confirm clean state
```

---

# 124. Level-4 Experimental Operations

Level 4 should use an experiment scheduler/runner to avoid manually changing:

- node count;
- network delay;
- packet loss;
- event rate;
- attack scenario;
- policy;
- message rate.

Each run must create a unique:

```text
experiment_id
run_id
configuration_hash
```

---

# 125. Operational Reproducibility

A deployment is reproducible only if:

```text
same repository commit
+
same configuration
+
same environment definition
+
same experiment
```

produces a materially comparable result.

Exact timing values may differ across machines.

---

# 126. Troubleshooting Priority

When a failure appears, debug from the bottom upward:

```text
Hardware/network
      ↓
Linux
      ↓
eBPF
      ↓
Agent
      ↓
Protocol
      ↓
Policy
      ↓
Enforcement
      ↓
Dashboard
```

Do not start by debugging the dashboard when the kernel event never arrived.

---

# 127. Operational Security Rules

Never:

```text
disable signature validation
disable replay protection
run lab attack scripts against unknown targets
copy node private keys casually
expose control API publicly
use production credentials
treat dashboard state as kernel truth
```

For debugging, modify only the minimum configuration required and restore the security controls before evaluation.

---

# 128. Final Operator Acceptance Checklist

Before the environment is considered operationally ready:

```text
[ ] Linux supported
[ ] kernel verified
[ ] eBPF verified
[ ] identity verified
[ ] keys protected
[ ] peers enrolled
[ ] ports verified
[ ] policies validated
[ ] storage available
[ ] logs enabled
[ ] metrics available
[ ] workload healthy
[ ] attack scripts lab-scoped
[ ] cleanup script tested
[ ] recovery tested
[ ] environment manifest saved
[ ] source commit frozen
```

---

# 129. Operational Documentation Outputs

The project repository should eventually contain:

```text
operations/
├── install.md
├── configure.md
├── start.md
├── stop.md
├── health-check.md
├── troubleshoot.md
├── recovery.md
├── panel-demo.md
└── upgrade.md
```

DOC-12 is the master operational document; these may later become concise operator runbooks.

---

# 130. Final Deployment Principle

K-MeshShield must be:

```text
installable
repeatable
observable
recoverable
reversible
```

A working system is not enough if the team cannot reliably reproduce it.

---

# 131. Final Level-3 Definition of Done

Deployment is complete when the team can:

1. create a Linux node;
2. install the agent;
3. provision identity;
4. load policy;
5. load eBPF;
6. join peers;
7. verify health;
8. deploy the demo workload;
9. execute the controlled security scenario;
10. observe the kernel event;
11. observe distributed evidence;
12. observe the decision;
13. observe real enforcement;
14. collect the audit trail;
15. reset the environment;
16. repeat the full sequence.

---

# 132. Final Operating Principle

The final operational chain is:

```text
MACHINE
  ↓
LINUX
  ↓
eBPF
  ↓
KMESH AGENT
  ↓
IDENTITY
  ↓
PEER MESH
  ↓
POLICY
  ↓
DETECTION
  ↓
EVIDENCE
  ↓
DECISION
  ↓
ENFORCEMENT
  ↓
AUDIT
  ↓
RECOVERY
```

The deployment process exists to make every link in this chain reproducible.

---

# 133. Status

DOC-12 is considered implementation-ready when:

- the actual Linux distribution/kernel baseline is selected;
- installation procedures are validated on at least one Linux VM;
- the Raspberry Pi deployment is validated if used;
- node provisioning is scripted;
- identity provisioning is scripted;
- the Level-3 startup/reset flow has been rehearsed;
- environment manifests are generated automatically;
- recovery procedures have been tested.

The remaining machine-specific commands should be populated from the final implementation after the exact repository, Linux distribution, kernel baseline, and transport/storage choices are frozen.