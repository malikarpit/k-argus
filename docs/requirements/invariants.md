# K-ARGUS Invariant Identities and Verification Obligations

**Document Version:** `2.1.0-REVALIDATING`
**Status:** PARTIAL crosswalk; C00-B03 REOPENED. No complete invariant coverage or runtime proof.
**License & Status:** Apache-2.0 — Public Open-Source Documentation.
**Scope:** C00-B01-R01 / ENG-00-B01 and ENG-00-B03. Canonical definitions govern; accepted ADRs govern only decisions they close.

## 1. Evidence and category rules

An identifier match, filename, graph edge, proposed TEST-* name or passing unrelated suite is not invariant verification. Every claimed result needs the exact implementation revision/content, receiving boundary, tested positive/negative behavior, environment, command, outcome and hashed evidence. An immutable artifact seal establishes artifact integrity, not correctness of its claim.

Category tags describe obligations and evidence types: PROSE_DEF (definition), ALGEBRAIC_PROOF (requires a reviewed proof), EXECUTABLE_PROP (requires a relevant executable oracle), RUNTIME_GUARD (requires actual boundary enforcement), EMPIRICAL_CLAIM (requires controlled observations and uncertainty). They are not mutually exclusive properties of an invariant and never confer VERIFIED status by themselves.

C00's owner-controlled ADR-0018 question remains held for mathematical review. Do not implement a PSD requirement from the historical table, apply PSD clipping, or promote dependent algorithms from this correction. C++20/Rust boundaries and framed STREAM IPC remain as accepted.

## 2. Canonical Problem 1 identities

The exact ID/title pairs below come from canonical Problem 1 §7. Requirement cross-references are partial where noted; these rows are verification obligations, not assertions that current code satisfies them. No numeric invariant is redefined.

| Invariant ID | Canonical name | Canonical source | Requirement cross-reference | Receiving boundary | Observable failure | Required independent oracle | Evidence status |
|---|---|---|---|---|---|---|---|
| `INV-E01` | Epistemic Separation | [specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md §7](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) | REQ-ARCH-002; REQ-ENF-002 | Evidence/proposal to authorization boundary | Evidence or an analytical proposal is treated as execution authority | Independent evidence-only and proposal-only denial at an actual PEP | `UNVERIFIED` |
| `INV-E02` | Historical Immutability | [specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md §7](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) | REQ-EVID-003 (partial) | Signed statement storage and receiving boundary | A signed/published statement changes in place or a correction erases its original identity | Exact signed-byte immutability and distinct correction/retraction lineage, including restart | `UNVERIFIED` |
| `INV-E03` | Provenance Explicitness | [specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md §7](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) | REQ-EVID-001 (partial; full provenance mapping open) | Evidence construction and remote admission | Origin, basis, authentication claim or attestation reference is absent/conflated | Roundtrip and omission/substitution cases for each canonical provenance field | `UNVERIFIED` |
| `INV-E04` | Remote Provenance Non-Escalation | [specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md §7](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) | REQ-ID-001 | Authenticated mesh frame → ReceiverValidator::validate_frame → AdmittedEvidence (remote); DSSE assertion admission is a separate boundary | A valid peer signature reclassifies remote claims as local kernel observation or grants local action authority | test_identity_distrust.rs signed-lie asserts remote/no authority; test_remote_provenance_receiver.rs direct/forwarded signed local-kernel spoof cases compare complete expected AdmittedEvidence; custody signed-false case checks ZeroHostPid only; inspected, NOT_RUN here; downstream effect oracle missing | `UNVERIFIED` |
| `INV-E05` | Lineage $\neq$ Causality | [specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md §7](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) | UNASSIGNED — C00-B03 gap | Lineage to causal assessment boundary | A hash/derived_from link alone is accepted as physical causation | Independent counterexample where lineage exists without causal support | `UNVERIFIED` |
| `INV-E06` | Scoped Identity | [specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md §7](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) | REQ-EVID-001; REQ-EVID-002 (partial) | Local identity across hosts, epochs and restart | PID/cgroup reused in another host or epoch aliases a prior identity | Cross-host/epoch identity collision controls and persistent restart tests | `UNVERIFIED` |
| `INV-E07` | Replay Freshness Independence from Wall Clock | [specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md §7](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) | REQ-EVID-002 | Replay admission and restart history | UTC manipulation permits replay or resurrects an old epoch/sequence | Clock-independent epoch/sequence replay rejection with crash/restart history | `UNVERIFIED` |

**INV-E04 mapping (H01-P1-REMOTE):** [Scoped receiver/test trace](../project-state/p1-remote-provenance-mapping.md#continuation--26-october-2026) records current source hashes and limits. Mesh success explicitly assigns `RemoteObservationOnly` and `grants_local_action_authority=false`. The existing signed-lie test asserts those fields; newer fixed direct/forwarded signed fixtures claim local kernel origin, corroboration and authority, but compare the returned complete object against remote/false constants independently of receiver output. Signed payload bytes retain those untrusted claims; downstream consumers must not reinterpret them as authority. The custody case checks semantic rejection after authentication, not remote context. All Rust targets are NOT_RUN in this continuation; earlier receiver evidence has a different validator hash and is not inherited as a current-source PASS. Canonical context equivalence, actual local-observation comparison, downstream preservation and independent PEP/effect denial remain UNVERIFIED. L0 consistency/recorder checks cannot close INV-E04.

Candidate code navigation, not acceptance: test_dsse_custody.rs contains exact-byte, epoch and signed-false-assertion cases; test_normalization_integrity.rs covers identity/temporal fields; the replay module has window tests. Their presence does not close these obligations. Physical observation, receiver context, OS boundaries and restart history need scoped execution and review. Spool byte-retention controls establish retained bytes only, not complete INV-E02 or INV-E07.

## 3. Supplemental receiving requirements remain mandatory

These safety requirements previously appeared under unrelated INV-E IDs in the operating summary. They remain in force without renumbering canonical invariants.

| Supplemental requirement | Existing cross-reference or gap | Minimum receiving oracle |
|---|---|---|
| Decoupled provenance | REQ-EVID-001 / REQ-ID-001 (partial) | Source, target, origin and authentication claims cannot substitute for one another |
| Immutable identity | REQ-EVID-001 / REQ-EVID-003 (partial) | Changed assertion has a distinct identity; reuse/substitution rejected |
| Canonical byte serialization | ADR-0004, REQ-EVID-003 | Verify actual received signed bytes; canonicalization/version compatibility cases |
| Cryptographic nonce freshness | REQ-EVID-002; capability freshness separately REQ-AUTH-001 | Replay and restart rejection; UTC changes cannot mint freshness |
| Bounded payload size | REQ-PROTO-001 | Reject oversized frames before expensive parse/allocation |
| Fail-closed deserialization | REQ-PROTO-001/002; complete contract mapping open | Reject malformed/unsupported input without effect or authority expansion |
| Audit record preservation | REQ-REPRO-001 (research artifacts only); operational audit mapping open | Retain original history across failures; distinguish missing/unknown effects |

These are partial references, not waivers or new accepted requirement numbers. C00-B03 must allocate/confirm missing operational and provenance requirements and link actual tests and evidence. Other problems' identities and proof obligations remain unreviewed here.

## 4. Historical unverified mappings

The table below preserves the previous crosswalk for review. Its ID/meaning/source/requirement/oracle mappings are unvalidated or contradicted, and all prior VERIFIED labels are withdrawn. It is not an implementation contract, a production-enable list or evidence of a proof. In particular its covariance PSD entry cannot settle the held mathematical decision. Do not ingest these rows as active mappings.

| Invariant ID | Epistemic Category | Core Problem Source | Requirement ID (`REQ-*`) | Receiving Boundary / Component | Observable Failure Condition | Minimum Verification Oracle | Status |
|---|---|---|---|---|---|---|---|
| `INV-E01` | `PROSE_DEF` | Problem 1 §2.1 | `REQ-EVID-001` | Zone 1 Observation Broker | Missing sender/target identity | `TEST-EVID-001` (Protobuf roundtrip) | `UNVERIFIED_MAPPING` |
| `INV-E02` | `PROSE_DEF` | Problem 1 §2.3 | `REQ-PROTO-001` | Zone 1 Decoder | Envelope exceeds 65,536 bytes | `TEST-EVID-002` (Payload ceiling) | `UNVERIFIED_MAPPING` |
| `INV-E03` | `EXECUTABLE_PROP` | Problem 1 §3.2 | `REQ-EVID-003` | Zone 1 / Zone 2 DSSE | Digest mismatch or bad Ed25519 sig | `TEST-EVID-003` (DSSE signature check) | `UNVERIFIED_MAPPING` |
| `INV-E04` | `RUNTIME_GUARD` | Problem 1 §4.1 | `REQ-EVID-002` | Zone 1 Ingress | Non-monotonic or future timestamp | `TEST-EVID-004` (Monotonic clock check) | `UNVERIFIED_MAPPING` |
| `INV-E05` | `PROSE_DEF` | Problem 1 §5.1 | `REQ-ARCH-002` | Zone 1 Event Wire | Evidence parsed as execution command | `TEST-ARCH-001` (Proposal-only wire) | `UNVERIFIED_MAPPING` |
| `INV-E06` | `RUNTIME_GUARD` | Problem 1 §6.2 | `REQ-OPS-001` | Global Logging / Tools | Private key bytes logged in stdout/err | `TEST-SEC-001` (Secret scan suite) | `UNVERIFIED_MAPPING` |
| `INV-E07` | `EXECUTABLE_PROP` | Problem 1 §7.1 | `REQ-REPRO-001` | P13 Recorder | Modified artifact without SHA update | `TEST-REPRO-001` (Seal verification) | `UNVERIFIED_MAPPING` |
| `INV-IND-01` | `ALGEBRAIC_PROOF` | Problem 2 §2.1 | `REQ-ASSESS-001`| Zone 2 Analytics Core | Covariance matrix not positive semi-def | `TEST-IND-001` (Eigenvalue sanity) | `UNVERIFIED_MAPPING` |
| `INV-IND-02` | `EXECUTABLE_PROP` | Problem 2 §3.1 | `REQ-ASSESS-002`| Zone 2 Analytics Core | $N_{\text{eff}} > N$ (effective > physical) | `TEST-IND-002` (Neft upper bound) | `UNVERIFIED_MAPPING` |
| `INV-IND-03` | `RUNTIME_GUARD` | Problem 2 §4.2 | `REQ-ID-001` | Zone 2 Mesh Fusion | Sybil identity inflates $N_{\text{eff}}$ | `TEST-IND-003` (Sybil clustering) | `UNVERIFIED_MAPPING` |
| `INV-IND-04` | `PROSE_DEF` | Problem 2 §5.1 | `REQ-ASSESS-003`| Zone 2 SCM Model | Negative dependency weight | `TEST-IND-004` (Nonnegative weight) | `UNVERIFIED_MAPPING` |
| `INV-PROJ-01` | `ALGEBRAIC_PROOF` | Problem 3 §2.1 | `REQ-ASSESS-004`| Zone 2 Metric Space | Metric space triangle inequality breach | `TEST-PROJ-001` (Metric projection) | `UNVERIFIED_MAPPING` |
| `INV-PROJ-02` | `EXECUTABLE_PROP` | Problem 3 §3.2 | `REQ-ASSESS-005`| Zone 2 Sparse Matrix | Non-sparse matrix overflow | `TEST-PROJ-002` (Sparse Q+ identity) | `UNVERIFIED_MAPPING` |
| `P4-S01` | `RUNTIME_GUARD` | Problem 4 §2.1 | `REQ-ARCH-001` | Zone 2 Consequence Core | Assessment attempts direct kernel actuation| `TEST-ARCH-002` (Zero-cap sandbox) | `UNVERIFIED_MAPPING` |
| `P4-S02` | `PROSE_DEF` | Problem 4 §3.1 | `REQ-AUTH-001` | Zone 2 Consequence Core | Unbounded action search space | `TEST-P4-001` (Typed RCP cut) | `UNVERIFIED_MAPPING` |
| `P4-D01` | `EXECUTABLE_PROP` | Problem 4 §4.2 | `REQ-AUTH-002` | Zone 2 Consequence Core | Consequence certificate lacks bounds | `TEST-P4-002` (Certificate schema) | `UNVERIFIED_MAPPING` |
| `INV-AUTH-01` | `RUNTIME_GUARD` | Problem 5 §2.1 | `REQ-AUTH-003` | Zone 3 Authorizer | Proposal executed without minted token | `TEST-AUTH-001` (Token requirement) | `UNVERIFIED_MAPPING` |
| `INV-AUTH-02` | `PROSE_DEF` | Problem 5 §3.1 | `REQ-AUTH-004` | Zone 3 Authorizer | Capability lacks explicit 10-tuple | `TEST-AUTH-002` (10-tuple schema) | `UNVERIFIED_MAPPING` |
| `INV-AUTH-03` | `RUNTIME_GUARD` | Problem 5 §4.2 | `REQ-ENF-001` | Zone 3 Target PEP | Capability admitted with expired boot clock| `TEST-AUTH-003` (Lease expiry veto) | `UNVERIFIED_MAPPING` |
| `INV-AUTH-04` | `RUNTIME_GUARD` | Problem 5 §5.1 | `REQ-ENF-002` | Zone 3 Target PEP | Replay of previously admitted nonce | `TEST-AUTH-004` (Nonce replay veto) | `UNVERIFIED_MAPPING` |
| `INV-AUTH-05` | `RUNTIME_GUARD` | Problem 5 §6.1 | `REQ-ENF-003` | Zone 3 Target PEP | Attenuation lattice escalation | `TEST-AUTH-005` (Lattice attenuation) | `UNVERIFIED_MAPPING` |
| `INV-AUTH-06` | `RUNTIME_GUARD` | Problem 5 §7.2 | `REQ-ENF-004` | Zone 3 Target PEP | Actuation on unanchored PID | `TEST-AUTH-006` (Anchor validation) | `UNVERIFIED_MAPPING` |
| `P5.1-A` | `RUNTIME_GUARD` | Problem 5 §8.1 | `REQ-ENF-005` | Zone 3 PEP Admission | Target admission admits invalid SVID | `TEST-AUTH-007` (SVID check Phi_1) | `UNVERIFIED_MAPPING` |
| `P6.1-01` | `PROSE_DEF` | Problem 6 §2.1 | `REQ-PROTO-002` | Zone 1 / Zone 2 State | Unversioned state object ingested | `TEST-STATE-001` (State schema) | `UNVERIFIED_MAPPING` |
| `P6.2-01` | `ALGEBRAIC_PROOF` | Problem 6 §3.2 | `REQ-ASSESS-006`| Zone 2 Paraconsistent Join | Join operation is non-commutative | `TEST-STATE-002` (Lattice join comm) | `UNVERIFIED_MAPPING` |
| `P6.3-01` | `RUNTIME_GUARD` | Problem 6 §4.1 | `REQ-FAIL-001` | Zone 2 State Engine | Split-brain resolves via Last-Write-Wins | `TEST-STATE-003` (LWW ban / conflict) | `UNVERIFIED_MAPPING` |
| `P7-I01` | `ALGEBRAIC_PROOF` | Problem 7 §2.1 | `REQ-ENF-001` | Zone 3 Target PEP | Lemma 7.2-A target sovereignty bypass | `TEST-P7-001` (Sovereignty proof) | `UNVERIFIED_MAPPING` |
| `P7-I02` | `RUNTIME_GUARD` | Problem 7 §3.2 | `REQ-ENF-006` | Zone 3 Target PEP | Non-compensatory safety breach admitted | `TEST-P7-002` (Safety floor veto) | `UNVERIFIED_MAPPING` |
| `P8-I00` | `PROSE_DEF` | Problem 8 §2.1 | `REQ-ASSESS-007`| Zone 2 Strategic Policy | Unbounded policy delta contract | `TEST-P8-001` (Policy delta schema) | `UNVERIFIED_MAPPING` |
| `P8-I01` | `RUNTIME_GUARD` | Problem 8 §3.1 | `REQ-ASSESS-008`| Zone 2 Strategic Policy | Adaptation loop gain > 1.0 (instability)| `TEST-P8-002` (Gain attenuation) | `UNVERIFIED_MAPPING` |
| `P9-I01` | `PROSE_DEF` | Problem 9 §2.1 | `REQ-PROTO-003` | Global End-to-End | Global context missing security vector | `TEST-P9-001` (Context schema) | `UNVERIFIED_MAPPING` |
| `P9-I02` | `ALGEBRAIC_PROOF` | Problem 9 §3.2 | `REQ-ENF-007` | Global End-to-End | Forward invariant set breached by action | `TEST-P9-002` (Safe prefix check) | `UNVERIFIED_MAPPING` |
| `INV-P10-01` | `EMPIRICAL_CLAIM` | Problem 10 §2.1 | `REQ-REPRO-002` | P10 Harness | Mock/dry_run counted as empirical trial | `TEST-ADJ-001` (Adjudicator reader) | `UNVERIFIED_MAPPING` |
| `INV-P10-02` | `RUNTIME_GUARD` | Problem 10 §3.2 | `REQ-OPS-002` | P10 Chaos Injector | Destructive probe kill(1, SIGKILL) | `TEST-CHAOS-001` (Disabled probe shim) | `UNVERIFIED_MAPPING` |
| `INV-P11-01` | `RUNTIME_GUARD` | Problem 11 §2.1 | `REQ-FAIL-002` | P11 Fault Watchdog | Unscoped global firewall flush | `TEST-FAULT-001` (Scoped watchdog) | `UNVERIFIED_MAPPING` |
| `INV-P11-02` | `RUNTIME_GUARD` | Problem 11 §3.1 | `REQ-FAIL-003` | P11 Fault Controller | Native fault campaign runs without mock | `TEST-FAULT-002` (Mock gate check) | `UNVERIFIED_MAPPING` |

The previous assertion that every demonstrator requirement had an automated oracle is withdrawn. Placeholder TEST-* labels and directory references have not been resolved to complete registered tests and qualified run evidence. Preserve prior records as historical data; repairs append explicit dispositions rather than laundering their original success labels.
