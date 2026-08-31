# K-ARGUS Requirements Traceability and Definition of Done

**Purpose:** Make architecture and security promises executable and auditable. This document defines how requirements, code, tests, run records, and research claims link together.

## 1. Traceability chain

For every security-critical claim, preserve the following chain:

`source document → requirement/invariant → component owner → interface/schema → implementation → test(s) → run record/artifact → claim (if any)`

A requirement without a test or an explicitly justified non-automatable verification method is unfinished. A test without a requirement or stated discovery purpose should be reviewed for value. A research claim without valid run records and analysis is not established.

## 2. Requirement ID scheme

Use stable IDs that survive file moves:

- `REQ-ARCH-NNN` — architecture/trust boundary
- `REQ-BPF-NNN` — kernel observation/program/load lifecycle
- `REQ-EVID-NNN` — observation/evidence/provenance
- `REQ-PROTO-NNN` — schema, protocol, versioning, bounds
- `REQ-ID-NNN` — peer identity/keys/authentication
- `REQ-ASSESS-NNN` — graph/correlation/independence assessment
- `REQ-AUTH-NNN` — policy/capability creation and checks
- `REQ-ENF-NNN` — target-side validation/effect
- `REQ-FAIL-NNN` — failure/recovery/partition
- `REQ-PERF-NNN` — measurement and performance
- `REQ-REPRO-NNN` — reproducibility and artifacts
- `REQ-OPS-NNN` — deployment, upgrade, logging, operations

Each requirement record includes:

```yaml
id: REQ-EVID-001
title: Evidence preserves source and target identity
statement: Every evidence record carries distinct source and target identity references.
source_documents:
  - DOC-06
owner: observation-broker/evidence-core
priority: MUST
status: PROPOSED
verification:
  - TEST-EVID-001
notes: Identifiers are opaque; do not derive meaning from their string representation.
```

Recommended status values: `PROPOSED`, `ACCEPTED`, `IMPLEMENTED`, `VERIFIED`, `SUPERSEDED`, `WAIVED`. A waiver needs owner, rationale, scope, expiry/review date and compensating control; never delete a security requirement silently.

## 3. Initial architecture invariants to turn into requirements

The IDs below are proposed working IDs; confirm they do not collide with existing repository IDs before adopting them.

| ID | Invariant / requirement | Minimum verification |
|---|---|---|
| REQ-ARCH-001 | Assessment cannot directly execute arbitrary privileged actions | Process/OS privilege tests; denied direct-access tests |
| REQ-ARCH-002 | Assessment output is a proposal, not authorization | Type/interface tests and end-to-end negative path |
| REQ-EVID-001 | Source identity and target identity remain distinct | Schema and round-trip tests |
| REQ-EVID-002 | Evidence preserves freshness/sequence context | Replay/staleness/restart tests |
| REQ-EVID-003 | Protected evidence integrity is checked before use | Tamper and invalid-signature tests |
| REQ-PROTO-001 | External messages are size-bounded before expensive processing | Over-limit/fuzz/resource tests |
| REQ-PROTO-002 | Messages have explicit schema/protocol version | Unsupported-version and compatibility tests |
| REQ-ID-001 | Authentication is not interpreted as evidence truth or authority | Signed false evidence test; authorization remains separate |
| REQ-ASSESS-001 | Dependence model parameters and algorithm version are recorded | Golden vector and result-manifest checks |
| REQ-AUTH-001 | Capabilities specify target, permitted action/scope and expiry | Capability schema/policy negative tests |
| REQ-ENF-001 | Target independently validates capability immediately before action | Target-side denial and target-change tests |
| REQ-ENF-002 | No action runs from an evidence message alone | End-to-end adversarial test |
| REQ-FAIL-001 | Network partition does not expand high-impact authority | Partition state-machine/history tests |
| REQ-FAIL-002 | Expired/revoked authority is not resurrected by recovery | Restart/reconciliation tests |
| REQ-REPRO-001 | Every research result maps to a source revision, config, environment and raw artifact | Manifest validator |
| REQ-OPS-001 | Logs never contain private keys, credentials, or bearer tokens | Secret canary tests and review |

## 4. Test ID scheme

Use `TEST-<DOMAIN>-NNN`. A test record should identify:

- requirements verified;
- test layer (L0–L9 per the quality standard);
- fixture/workload ID;
- test oracle;
- preconditions and privileges;
- expected result and negative conditions;
- timeout and cleanup behavior;
- supported environment/kernel;
- result artifact location.

Test names should describe the invariant or scenario, not simply `test_works`.

## 5. Code review checklist

Every non-trivial change must answer the relevant subset:

### Correctness and architecture

- Is this the right module/owner for the behavior?
- Does it preserve source document precedence and trust boundaries?
- Are assumptions and failure outcomes explicit?
- Did the change create hidden mutable state, unbounded queues, a cycle, or an undocumented dependency?
- Are thresholds/configs versioned and validated?

### Security

- What attacker-controlled bytes/fields cross this boundary?
- Are input sizes, CPU work and resource use bounded?
- Can a compromised component gain new keys, privileges, or execution paths?
- Is the target revalidating actions locally?
- Are freshness/replay/restart cases covered?
- Could logs, errors, traces or crash dumps leak secrets?

### Tests and operations

- Is there a positive test and the applicable negative-path test?
- Does the test use an independent oracle where the system reports an effect?
- Can a developer diagnose this failure from the logs and run manifest?
- Are shutdown, timeout, retry, cleanup and partial-effect semantics correct?
- Do documentation, config schemas, changelog and compatibility tests need updating?

## 6. Definition of Done (DoD)

A batch is done when all applicable items pass:

- [ ] acceptance criteria are met by observable behavior;
- [ ] source/decision documents and requirement IDs are mapped;
- [ ] API/schema/config contracts are updated and versioned if changed;
- [ ] unit tests cover normal cases and boundary cases;
- [ ] negative/security tests cover the risk introduced by the change;
- [ ] integration/E2E tests run where a real boundary is affected;
- [ ] logs, counters, and typed error outcomes are sufficient to diagnose rejection/failure;
- [ ] resource limits and timeout/recovery behavior are defined;
- [ ] format, lint/static analysis, build, and relevant CI jobs pass;
- [ ] no secrets or sensitive test data are committed;
- [ ] docs/runbooks and example config are current;
- [ ] ADR is updated if a material architecture/security/protocol decision changed;
- [ ] raw test/research artifacts and run manifests are preserved when the change claims empirical evidence;
- [ ] limitations, skipped tests, known defects and unsupported environments are recorded.

A check that is not applicable should be marked `N/A` with a reason rather than left ambiguous.

## 7. Research claim ledger

Use one row per claim:

| Field | Meaning |
|---|---|
| `claim_id` | Stable identifier, e.g. `CL-P10-001` |
| `claim_text` | Precisely scoped statement; include environment and threat model |
| `claim_type` | Design proposition, functional result, empirical result, or prior-art/novelty assertion |
| `requirements` | Related REQ IDs |
| `experiments` | IDs of the runs that support or challenge the claim |
| `baseline` | Comparable control configuration |
| `oracle` | Independent method used to decide what occurred |
| `analysis_version` | Exact script/revision used |
| `raw_artifacts` | Immutable artifact IDs and hashes |
| `uncertainty` | Interval, variation, or explicit reason not quantified |
| `status` | SUPPORTED/FALSIFIED/MIXED/INCONCLUSIVE/NOT_TESTED/INVALID |
| `limitations` | What the result does not establish |

Never erase a negative result when later changes improve it; record separate versions/runs.

## 8. Promotion criteria

Promote a feature through these statuses:

`PROPOSED → IMPLEMENTED → FUNCTIONALLY_VERIFIED → INTEGRATION_VERIFIED → RESEARCH_EVALUATED → OPERATIONALLY_HARDENED`.

Not every feature needs research evaluation or production hardening immediately. The status must show the highest level actually reached, not the level planned.
