# K-ARGUS Quality, Testing, and Debugging Standard

**Status:** Proposed engineering standard. Requirements that preserve already-declared project security invariants should be treated as mandatory once adopted.

## 1. Definition of quality

A component is not “done” because it compiles or has one happy-path test. It is ready for the next phase when its contract is explicit, its positive and negative behavior is tested, its failure modes are diagnosable, resource limits are bounded, and its effect can be independently observed.

Separate these evidence levels:

- **E1 — implemented:** code exists and builds.
- **E2 — functionally tested:** local/component behavior has automated test evidence.
- **E3 — end-to-end:** the real integration path works in the declared test environment.
- **E4 — controlled/repeated:** a frozen protocol is run repeatedly with manifests, validity rules and analysis.
- **E5 — comparative research:** results are compared fairly to declared baselines, with uncertainty and limitations.

Do not label an E1 result as an E3/E4/E5 result.

## 2. Test layers

| Layer | What it proves | When it runs | Examples |
|---|---|---|---|
| L0 — format/static | Source follows conventions; obvious errors are caught | Every change | formatters, lint, compiler warnings, static analysis |
| L1 — unit/domain | Pure logic follows local contracts | Every change | type validation, state transitions, dependence coefficient |
| L2 — property/fuzz | Invariants survive broad/bad inputs | Every change for critical parsers; scheduled for expensive fuzzers | size bounds, parser fuzzing, signature envelope fuzzing, numeric edge cases |
| L3 — component | A module works with real local dependencies | Every change touching component | BPF loader/reader, evidence object construction, capability verifier |
| L4 — integration | Real IPC/schema/key/transport boundary works | Every relevant change | broker to assessment, two-node transport, authority to enforcer |
| L5 — system/E2E | The real chain works | Merge/nightly/release as resource permits | known process start→BPF event→evidence→receiver verification |
| L6 — security/adversarial | Negative scenarios do not bypass the boundary | Every security-sensitive change plus campaign runs | replay, spoofing, message tampering, compromised assessment, privilege attempts |
| L7 — fault/recovery | Failure/restart/partition semantics hold | Nightly/research campaigns when feasible | loss, delay, duplication, reorder, partition, restart, resource exhaustion |
| L8 — performance | Cost is measured under a declared workload | Controlled benchmark jobs | throughput, tail latency, loss, CPU, memory, network, storage |
| L9 — release/deployment | Package works outside the author’s checkout | Release candidate | clean VM install, upgrade, rollback, service restrictions, smoke run |

A fast pull request may run a representative subset of L6–L9, but the omitted tests must run in a separate explicit gate. No test may be marked “passed” if it was skipped or unsupported.

## 3. Required negative-path matrix

Each boundary should test the relevant subset of these conditions:

| Class | Test inputs/events |
|---|---|
| Valid path | valid schema, identity, freshness, provenance, authorization |
| Malformed input | truncated, malformed encoding, invalid enum, missing required field |
| Resource abuse | maximum size, over-limit size, too many edges/items, burst/flood, full queue |
| Identity/trust | unknown peer, wrong signer, revoked identity, expired key, compromised source indicator |
| Replay/freshness | duplicate ID, duplicate nonce, old epoch, stale timestamp, replay after restart |
| Causality/dependence | duplicate event, same root, missing ancestry, contradictory ancestry, fabricated self-reported metadata |
| Distributed ordering | delay, duplicate, reorder, partial delivery, reconnect, concurrent claims |
| Lifecycle | start/stop, crash, restart, upgrade, downgrade attempt, state corruption |
| Policy/authority | unknown action, wrong target, broadened scope, expired capability, invalid issuer, revoked action authority |
| Effect | allowed action, denied action, target changed between proposal and action, timeout/partial execution, idempotent retry |

Record expected and actual outcomes separately. For security effects, use an independent test oracle instead of trusting only the component that claims the effect succeeded.

## 4. Observability contract

### 4.1 Structured logs

Use structured key/value logs rather than relying on free-form sentences as the only evidence. Every record should include, where applicable:

- UTC wall-clock timestamp and monotonic elapsed timing where meaningful;
- `component`, `component_version`, `source_revision`, `event_id`, `evidence_id`, `trace_id`/`correlation_id`, `peer_id` and `action_id` if relevant;
- severity, stable `error_code`, stage, and outcome (`accepted`, `rejected`, `dropped`, `retried`, `timed_out`, etc.);
- schema/policy/model/config version;
- bounded safe context, never raw secret material.

Do not put cryptographic keys, credentials, tokens, private evidence payloads, unnecessary user/host identifiers, or unsafe arbitrary command strings into logs. Sanitize untrusted strings to prevent log injection. Distinguish “no event observed” from “observer failed”, “event dropped”, and “event not applicable”.

### 4.2 Metrics

Add stage metrics before performance campaigns need them:

- received/accepted/rejected/dropped events by reason;
- queue depth, queue overflow, backpressure and buffer reserve failures;
- parser/validation duration and error categories;
- messages sent/received/retried/timed out/replayed;
- evidence construction/verification and assessment duration;
- proposed/authorized/denied/expired/revalidated actions;
- action result and independent-oracle result separately;
- process restart count, degraded state, peer connectivity state, and bounded resource usage.

Every counter must define its unit and labels. Avoid high-cardinality labels that include arbitrary payloads or unique unbounded values.

### 4.3 Correlation

Preserve a causal trail:

`raw observation → normalized event → evidence → claim/assessment → proposal → capability → target validation → effect result → independent oracle`.

IDs may be linked; do not overwrite identifiers as records cross boundaries. When one input creates multiple outputs, use parent/reference IDs.

### 4.4 Diagnostic bundle

A failing integration/testbed run should preserve:

- source commit and dirty-tree status;
- toolchain and kernel/environment manifest;
- configuration/model/policy versions and hashes;
- exact test scenario and seed where applicable;
- stdout/stderr and structured logs from every component;
- exit codes, timeouts, restart history, and dropped-event counters;
- expected oracle result and observed oracle result;
- run validity state and reason;
- output manifest and hashes.

Redact secrets and personal data before retaining or sharing diagnostic bundles.

## 5. Error semantics

Errors must be typed and actionable. At minimum distinguish:

- `INVALID_INPUT` — the input violates the contract;
- `UNSUPPORTED_VERSION` — the contract/schema version is not supported;
- `UNAUTHENTICATED` — identity/authentication failed;
- `UNAUTHORIZED` — authenticated party lacks the required authority;
- `EXPIRED` / `STALE` — time/epoch/freshness condition failed;
- `REPLAYED` / `DUPLICATE` — previously processed identifier/nonce;
- `RESOURCE_LIMIT` — size, queue, memory, or computation bound reached;
- `DEPENDENCY_UNAVAILABLE` — required local/remote dependency is unavailable;
- `INTERNAL_ERROR` — unexpected failure with a traceable internal ID;
- `PARTIAL_OR_UNKNOWN_EFFECT` — action might have partially happened; must not be collapsed into generic success/failure;
- `DEGRADED_MODE` — function continues under an explicitly restricted operating policy.

Never turn an authentication/authorization/validation error into an automatic retry that bypasses policy. Never treat an unknown effect outcome as proof of no effect.

## 6. Debugging workflow

When a run fails:

1. **Freeze the failing facts:** save run ID, commit, configuration, environment, exact reproduction command, and raw logs before changing code.
2. **Locate the last known-good stage:** use event/evidence/action IDs and timestamps to determine where the trace stops.
3. **Classify the failure:** source observation, buffer/reader, normalization, schema, identity/integrity, transport, assessment, authorization, enforcer, oracle, or test harness.
4. **Reproduce at the lowest boundary:** first fixture/unit test, then component test, then full pipeline. Avoid debugging the entire mesh if a parser fixture reproduces the issue.
5. **Compare expected and actual:** the oracle, input manifest, policy version, and configuration must not be updated just to make the failing code pass.
6. **Add a regression test:** a bug is not fully closed until an automated test protects against recurrence.
7. **Update the relevant docs/ADR only if semantics changed:** if implementation contradicts the specification, determine which one is wrong and record the rationale.
8. **Retain the failure record:** research and security failures are evidence; do not delete unsuccessful runs from the dataset.

## 7. Linux/eBPF debugging checklist

For failures in the first event path, capture:

- Linux distribution, kernel release/configuration and architecture;
- BPF program object hash, build flags, Clang/LLVM and loader version;
- load/attach result and verifier log where available;
- kernel capabilities/privileges and relevant security policy;
- ring-buffer reservation/output failure counters;
- reader initialization, poll/read errors, record size and decode status;
- known-workload process IDs/timestamps and independent expected event list;
- cleanup/detach status after the test.

Test only on an owned, isolated Linux system. A macOS build/test can exercise portable data logic but cannot substitute for an actual Linux kernel/eBPF integration test.

## 8. Determinism and test hygiene

- Use fixed seeds for synthetic workloads when randomness affects output; record seeds in run manifests.
- Unit tests must not require network, root, wall-clock timing, or a real cluster unless the test is explicitly an integration/system test.
- Prefer injected clocks and deterministic ID providers for freshness/state-machine tests.
- Never use production credentials or endpoints in any test.
- All tests that modify the host require an isolated disposable environment, a documented privilege requirement, a timeout, cleanup, and a failure-safe recovery plan.
- A flaky test remains a tracked defect. Do not simply increase retry counts until it looks green.

## 9. CI and repository security

Minimum pipeline grows in stages:

**Foundation:** formatting, lint/static checks, build, unit tests, schema validation, secret scanning, dependency/licence inventory.

**BPF stage:** Linux build, loader smoke test, verifier/load error capture, controlled event assertion.

**Protocol stage:** schema compatibility, test vectors, malformed-input/fuzz tests, lockfile checks.

**Peer stage:** two-node integration, replay and identity negative tests.

**Authorization/enforcement stage:** policy tests, static privilege review, action dry-run, isolated end-to-end tests.

**Release stage:** clean environment build/install, SBOM, source/dependency provenance, package integrity, secret scan, and release notes.

For GitHub Actions, set minimum workflow `permissions`, avoid making secrets available to untrusted pull requests, and pin third-party actions to reviewed full commit SHAs. See the official [GitHub Actions secure-use guide](https://docs.github.com/en/actions/reference/security/secure-use).

## 10. Performance and research integrity

- Do not set an arbitrary performance target and later call it an empirical fact. First define the user-visible requirement, hardware, workload, and threshold rationale.
- Every benchmark records commit, machine, kernel, compiler/toolchain, build profile, workload/input profile, trial count, configuration, and security-sidecar status.
- Report distributions/uncertainty appropriate to the data. Tail percentile claims require enough samples to support them.
- If security controls are disabled for a benchmark, label that result as a diagnostic baseline, not as the performance of the secure configuration.
- Preserve invalid, aborted, and failed measurement runs with reasons.

## References

- Linux kernel BPF documentation: https://docs.kernel.org/bpf/
- Linux kernel libbpf documentation: https://docs.kernel.org/bpf/libbpf/index.html
- BPF ring buffer documentation: https://docs.kernel.org/bpf/ringbuf.html
- Cargo workspace/package layout: https://doc.rust-lang.org/cargo/reference/workspaces.html and https://doc.rust-lang.org/cargo/guide/project-layout.html
- GitHub Actions security: https://docs.github.com/en/actions/reference/security/secure-use
- OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- SLSA build provenance: https://slsa.dev/spec/v1.2/build-provenance
