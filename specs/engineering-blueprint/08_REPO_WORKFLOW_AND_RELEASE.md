# K-ARGUS Repository Workflow, CI, and Release Discipline

## 1. Branch and review workflow

Use short-lived branches named by work ID, for example:

- `eng-02-b02-bpf-observation`
- `eng-04-b04-replay-guard`
- `fix-proto-invalid-length`
- `adr-0002-assessment-language`

Keep `main` buildable. Prefer small pull requests that change one component/contract and its tests. If working alone, self-review the diff against the checklists and require CI; if collaborators are active, require at least one review for security-sensitive changes and a second review for trust-boundary/authorization changes when practical.

Suggested commit pattern:

`type(scope): short imperative summary`

Examples: `feat(bpf): emit process execution observations`, `test(evidence): reject replayed record`, `docs(adr): resolve assessment language`. Avoid enormous commits mixing source, formatting, refactoring and semantics.

## 2. Pull request template

Every PR should include:

- Goal and batch/issue IDs;
- scope and explicit non-goals;
- affected requirements/ADR/source docs;
- interface/schema/config changes;
- tests run and exact commands;
- tests skipped and why;
- logs/measurements/artifacts for behavior-changing work;
- security boundary and threat implications;
- failure/rollback considerations;
- known limitations and follow-up issues.

For protocol/security changes, include before/after examples and compatibility behavior. For research claims, attach run manifests rather than screenshots alone.

## 3. CI design

Prefer several small workflows or jobs that have clear ownership over one opaque workflow:

1. **`static`** — formatting, lint, compiler/static warnings, docs/schema formatting.
2. **`unit`** — deterministic unit and property tests for portable modules.
3. **`build-linux`** — supported Linux builds and dependency-lock validation.
4. **`bpf-integration`** — isolated Linux job for load/attach/read/cleanup; required privileges and kernel support are explicit.
5. **`protocol-security`** — malformed input, canonicalization test vectors, replay/freshness and compatibility checks.
6. **`system-smoke`** — first complete event path from controlled workload to validated event/evidence.
7. **`supply-chain`** — secret scan, dependency/licence inventory, SBOM and provenance checks.
8. **`nightly-research`** — longer fault, fuzz, performance and repeated experiments; separate from required quick PR checks.
9. **`release-validation`** — clean install, package verification, smoke test, rollback path and release manifest.

Use unique job names. Explicitly declare minimum workflow permissions. Do not expose deployment secrets to fork/untrusted PRs. Pin third-party actions to immutable, reviewed full commit SHAs. Caches are performance aids, not sources of truth; a periodic clean build must succeed without relying on stale caches.

## 4. Lockfiles and dependency policy

- Commit the relevant application/workspace lockfiles.
- Pin toolchains and CI images sufficiently to reproduce results.
- Prefer the smallest set of maintained dependencies that satisfy the contract.
- Before adding a dependency, record capability, maintenance/release state, attack surface, license, compatibility, transitive dependencies, build cost and fallback path.
- Do not fork/vendor a dependency unless there is a documented reason and update strategy.
- Separate development/test dependencies from runtime dependencies.
- Review native code, unsafe blocks, FFI, build scripts and code generators as security-sensitive surfaces.

## 5. Release policy

Until operational evidence exists, use `0.x` development releases and label them experimental. Do not imply production readiness based on a successful demo.

For every release, create a release manifest connecting:

`release tag → source commit → dirty-tree status → toolchain → dependency locks → build configuration → generated BPF/program artifacts → package hashes → SBOM → provenance → smoke-test result`.

Release steps:

1. freeze source commit and environment;
2. build from a clean checkout;
3. run required CI and clean-machine smoke/upgrade/rollback tests;
4. scan secrets and verify package contents;
5. generate SBOM and provenance attestation where supported;
6. sign/tag release according to the accepted key-custody process;
7. publish release notes including supported kernels, known limitations, privilege requirements and unsafe/unavailable capabilities;
8. retain build logs, manifest and hashes.

## 6. Versioning

- Use semantic versioning for released public interfaces where applicable.
- Version protocol schema and canonical signed representation separately from application version.
- Treat changed meaning, identity binding, expiry semantics, required fields or action scope as potentially breaking even if a source-level type still compiles.
- Every wire-semantic change requires compatibility tests, migration notes and explicit version classification.
- Model/threshold configs have a model/config version and hash. A result must identify which version produced it.

## 7. Config and operational safety

- Ship safe defaults and explicit sample configurations; do not ship real secrets.
- Validate configuration at startup, report the exact field/code that failed, and refuse to start or disable the affected capability when a security-critical setting is invalid.
- Do not silently substitute a permissive default for a malformed authority/policy setting.
- High-impact actions are disabled by default in development and test environments unless the test case explicitly opts in within a disposable testbed.
- Provide one diagnostic command to report component versions, kernel compatibility, privileges, config hash, BPF attachment/health, queue/drop counters and peer state without dumping secrets.
- Define service shutdown, cleanup, state recovery and upgrade rollback before packaging.

## 8. Minimum README quality bar

The root README should answer, without scrolling through source code:

1. What problem does K-ARGUS address?
2. What exists today, and what is planned only?
3. Which Linux kernel/distro/architecture is supported?
4. How is the development environment built?
5. What is the fastest unit test and first integration smoke test?
6. Where are the architecture, protocol contracts, ADRs and security model?
7. How can a failure be debugged?
8. What does the software explicitly not guarantee?
9. How are security bugs reported?
10. Which research claims have/ have not been measured?
