# PROJECT-CODENAME
## Project Ownership, Provenance, Authorship, and Source Integrity Specification

**Document ID:** DOC-00  
**Document Status:** Foundational / Source of Truth  
**Technical Codename:** `PROJECT-CODENAME`  
**Final Public Name:** Undecided  
**Owner Placeholder:** `PROJECT_OWNER`  
**Project Mark Placeholder:** `PROJECT_MARK_PLACEHOLDER`  
**Primary Maintainer Placeholder:** `PROJECT_OWNER`  
**Version:** 0.1.0  
**Audience:** Project owner, contributors, supervisors, researchers, future maintainers, release engineers, evaluators, and legal/IP advisers  
**Precedence:** This document governs project authorship, provenance, source-file marking, attribution, and software-supply-chain provenance rules. It does not override applicable law, institutional agreements, third-party licenses, or signed contributor agreements.

---

## 0. Purpose

This document establishes the ownership, authorship, provenance, attribution, licensing, and source-integrity framework for `PROJECT-CODENAME`.

The project is intended to become a serious systems-security research and production-oriented platform. It therefore needs stronger provenance controls than a conventional student repository. The project must be able to distinguish:

1. original project work;
2. work contributed by named contributors;
3. third-party source code and data;
4. generated or machine-assisted material;
5. generated build artifacts;
6. experimental outputs;
7. externally supplied assets;
8. derivative or adapted work;
9. released artifacts and their exact source state.

The purpose of the provenance system is not merely to place a name in source files. It is to create a traceable chain from an artifact to its source, author/contributors, license, repository state, and—where applicable—build process.

This document therefore combines:

```text
AUTHORSHIP
    +
COPYRIGHT / LICENSE METADATA
    +
PROJECT MARKING
    +
GIT HISTORY
    +
SIGNED COMMITS / TAGS
    +
DEPENDENCY ATTRIBUTION
    +
BUILD PROVENANCE
    +
ARTIFACT HASHING
    +
SBOM / SUPPLY-CHAIN METADATA
```

The project will adopt a layered approach because no single mechanism proves every part of provenance.

---

# 1. Important Legal and Terminology Boundary

## 1.1 This document is not legal advice

This specification is a technical/project-governance document, not legal advice. Copyright, assignment, employment, university/project rules, joint authorship, open-source licensing, trademark rights, patents, database rights, and treatment of AI-generated material can vary by jurisdiction and by the agreements under which the work is created.

Before public release, commercialization, transfer of ownership, or formal IP registration, the project owner should obtain jurisdiction-appropriate legal advice and review any university, employer, sponsor, laboratory, grant, internship, competition, or collaboration agreement that could affect ownership.

## 1.2 Why ownership must not be inferred from a source header alone

A source-file notice can clearly identify a claimed author/owner and the intended provenance of the file, but a comment such as:

```text
Copyright © PROJECT_OWNER
```

is not, by itself, a universal legal mechanism that creates or proves ownership in every jurisdiction and circumstance.

The project therefore uses several independent records:

```text
source-file notice
    +
repository history
    +
signed commits/tags where available
    +
project manifests
    +
contributor records
    +
license records
    +
release artifacts
    +
cryptographic hashes/provenance
```

This specification treats source headers as **authorship/provenance indicators**, while legal ownership is determined by applicable law and governing agreements.

Indian context note: India recognizes computer programs within copyright protection, and official Indian copyright guidance states that software can be registered and source/object code may be required for registration. Section 17 of the Copyright Act sets out first ownership rules subject to statutory exceptions and agreements. These provisions do not mean that a header alone settles every ownership question; employment, commissioned work, assignment, and other agreements can matter. The project must therefore preserve the underlying authorship and provenance records rather than rely solely on headers. [Government of India Copyright Office](https://copyright.gov.in/Copyright_Act_1957/chapter_iv.html), [IP India](https://ipindia.gov.in/basics-of-copyright)

---

# 2. Project Identity Status

## 2.1 Technical codename

Until a final project name is selected, all internal technical references MUST use:

```text
PROJECT-CODENAME
```

This is a **temporary technical codename** and must not be represented as the final trademark, product name, or legal entity name.

## 2.2 Final project name

The final public name is intentionally undecided at this stage.

The eventual name must be reviewed for:

- uniqueness within the relevant software/security domain;
- repository/name availability;
- domain availability where relevant;
- trademark conflicts in relevant jurisdictions;
- pronunciation and discoverability;
- research-paper suitability;
- product suitability;
- namespace collision with existing open-source projects;
- offensive or misleading meanings in relevant languages;
- future commercial expansion.

A final name MUST NOT be embedded into source-code identity fields until the name has been deliberately approved.

## 2.3 Current project identity placeholders

```yaml
technical_codename: PROJECT-CODENAME
final_public_name: UNDECIDED
project_owner: PROJECT_OWNER
project_mark: PROJECT_MARK_PLACEHOLDER
project_mark_version: 0
repository_identity: PROJECT-REPOSITORY-UNDECIDED
license: UNDECIDED
```

---

# 3. Ownership Model

The project distinguishes five concepts that must never be silently conflated.

| Concept | Meaning |
|---|---|
| Author | Person or persons who actually created the relevant work, subject to applicable law |
| Copyright owner | Person/entity legally holding the relevant copyright rights |
| Project owner | The declared owner/maintainer of the overall project identity and project governance; legal ownership must be established separately |
| Contributor | Person/entity who contributes work under the project's contribution rules |
| Licensee/user | Person/entity receiving permission to use the work under the applicable license |

The project owner placeholder is currently:

```text
PROJECT_OWNER
```

The project MUST NOT state that the project owner is legally the copyright owner of every future contribution unless the necessary legal basis exists.

---

# 4. Core Ownership Principle

Every project-owned artifact MUST be identifiable as part of `PROJECT-CODENAME` and traceable to a declared provenance record.

The intended provenance chain is:

```text
PERSON / CONTRIBUTOR
        ↓
SOURCE FILE
        ↓
GIT COMMIT
        ↓
GIT TAG / RELEASE (if released)
        ↓
BUILD INPUT
        ↓
BUILD ARTIFACT
        ↓
ARTIFACT HASH / PROVENANCE
        ↓
RELEASE
```

Where external or generated inputs are involved:

```text
THIRD-PARTY INPUT
        ↓
LICENSE / ATTRIBUTION RECORD
        ↓
INTEGRATION COMMIT
        ↓
PROJECT ARTIFACT
```

This is consistent with modern software-supply-chain provenance thinking. SLSA defines provenance as verifiable information describing where, when, and how an artifact was produced and recommends recording source/dependency/build information so consumers can verify or reproduce the artifact. [SLSA Build Provenance](https://slsa.dev/spec/v1.0/provenance)

---

# 5. Project Mark System

The project will use **two complementary forms of project marking**.

## 5.1 Machine-readable provenance marker

Every project-owned source artifact SHOULD expose a stable machine-readable project identity in its header or associated metadata where the file format permits it.

Canonical conceptual fields:

```text
Project: PROJECT-CODENAME
Project-Mark: PROJECT_MARK_PLACEHOLDER
Owner: PROJECT_OWNER
File-ID: <stable-file-id>
Component: <component-id>
Provenance: PROJECT-CODENAME-ORIGINAL
```

## 5.2 Recognizable visual project mark

A consistent human-readable marker will also be used where appropriate.

Initially:

```text
PROJECT_MARK_PLACEHOLDER
```

The final mark MUST be chosen deliberately rather than generated ad hoc for individual files.

The mark SHOULD be:

- visually distinctive;
- ASCII-safe where possible;
- easy to type/search;
- stable across versions;
- non-confusable with license identifiers;
- suitable for source code, documentation, diagrams, and release artifacts;
- unrelated to a third-party project's trademark or logo.

The project mark is an **identity/provenance indicator**, not a claim that trademark registration has occurred.

---

# 6. Mandatory Source-File Marking Policy

## 6.1 Scope

All **project-owned source files created or substantially authored for `PROJECT-CODENAME`** SHOULD contain the project provenance header appropriate to their format.

This applies to, as appropriate:

- C;
- C++;
- Rust;
- Python;
- shell scripts;
- TypeScript/JavaScript;
- configuration files;
- build scripts;
- test source code;
- project-specific schema definitions;
- project-specific generated source, where a header can be safely generated;
- documentation source;
- experiment code;
- benchmark source.

## 6.2 Files that MUST NOT be modified merely to insert the project header

The project MUST NOT alter third-party source code solely to add the project's ownership marker.

Examples:

```text
vendored library
third-party source drop
copied upstream source with an existing license/header
generated file owned by another tool/project
Linux kernel source
upstream eBPF example imported unchanged
```

Instead, third-party material MUST retain its original copyright/license notices and be documented in the project's third-party attribution/provenance records.

This is especially important because SPDX explicitly states that license identifiers communicate license information but do not replace existing copyright notices. [SPDX – Handling License Information](https://spdx.dev/learn/handling-license-info/)

## 6.3 Original versus derived source

A file MUST NOT be labeled `PROJECT-CODENAME-ORIGINAL` if it is predominantly copied or derived from a third-party source.

Use explicit provenance classifications instead:

```text
ORIGINAL
DERIVED
ADAPTED
IMPORTED
VENDORED
GENERATED
GENERATED-FROM-TEMPLATE
THIRD-PARTY-UNMODIFIED
```

---

# 7. Canonical Project Header

The project will use a short standardized header rather than an enormous header on every file.

The exact license field remains `UNDECIDED` until the project's licensing model is selected.

## 7.1 Conceptual canonical header

```text
Project: PROJECT-CODENAME
Project-Mark: PROJECT_MARK_PLACEHOLDER
File-ID: <stable-file-id>
Component: <component-id>
Provenance: ORIGINAL
Owner/Author: PROJECT_OWNER
SPDX-License-Identifier: <LICENSE-EXPRESSION>
```

The project should not invent a fake SPDX identifier. Once a license is chosen, only an official SPDX license identifier/expression should be used.

SPDX identifiers are designed to be human- and machine-readable; SPDX also states that copyright notices are separate from SPDX license identifiers. [SPDX](https://spdx.dev/learn/handling-license-info/)

---

# 8. Language/File-Specific Header Templates

The following are templates only. The real project mark, owner identity, license, component IDs, and file IDs will be populated by tooling.

## 8.1 C

```c
// Project: PROJECT-CODENAME
// Project-Mark: PROJECT_MARK_PLACEHOLDER
// File-ID: <stable-file-id>
// Component: <component-id>
// Provenance: ORIGINAL
// Owner/Author: PROJECT_OWNER
// SPDX-License-Identifier: <LICENSE-EXPRESSION>
```

For C headers, use a comment form compatible with tooling and existing build expectations.

The Linux kernel is a strong precedent for placing SPDX information at the earliest possible comment position and choosing comment syntax according to the file type. [Linux Kernel licensing rules](https://docs.kernel.org/6.15/process/license-rules.html)

## 8.2 C++

```cpp
// Project: PROJECT-CODENAME
// Project-Mark: PROJECT_MARK_PLACEHOLDER
// File-ID: <stable-file-id>
// Component: <component-id>
// Provenance: ORIGINAL
// Owner/Author: PROJECT_OWNER
// SPDX-License-Identifier: <LICENSE-EXPRESSION>
```

## 8.3 Rust

```rust
// Project: PROJECT-CODENAME
// Project-Mark: PROJECT_MARK_PLACEHOLDER
// File-ID: <stable-file-id>
// Component: <component-id>
// Provenance: ORIGINAL
// Owner/Author: PROJECT_OWNER
// SPDX-License-Identifier: <LICENSE-EXPRESSION>
```

## 8.4 Python

```python
# Project: PROJECT-CODENAME
# Project-Mark: PROJECT_MARK_PLACEHOLDER
# File-ID: <stable-file-id>
# Component: <component-id>
# Provenance: ORIGINAL
# Owner/Author: PROJECT_OWNER
# SPDX-License-Identifier: <LICENSE-EXPRESSION>
```

## 8.5 Shell

The interpreter/shebang MUST remain the first line when required by the operating system/tooling. The provenance information may begin on the following line.

```bash
#!/usr/bin/env bash
# Project: PROJECT-CODENAME
# Project-Mark: PROJECT_MARK_PLACEHOLDER
# File-ID: <stable-file-id>
# Component: <component-id>
# Provenance: ORIGINAL
# Owner/Author: PROJECT_OWNER
# SPDX-License-Identifier: <LICENSE-EXPRESSION>
```

The Linux kernel's licensing guidance provides a useful precedent for scripts that require a shebang before SPDX metadata. [Linux Kernel licensing rules](https://docs.kernel.org/6.15/process/license-rules.html)

## 8.6 TypeScript / JavaScript

```ts
// Project: PROJECT-CODENAME
// Project-Mark: PROJECT_MARK_PLACEHOLDER
// File-ID: <stable-file-id>
// Component: <component-id>
// Provenance: ORIGINAL
// Owner/Author: PROJECT_OWNER
// SPDX-License-Identifier: <LICENSE-EXPRESSION>
```

## 8.7 YAML

```yaml
# Project: PROJECT-CODENAME
# Project-Mark: PROJECT_MARK_PLACEHOLDER
# File-ID: <stable-file-id>
# Component: <component-id>
# Provenance: ORIGINAL
# Owner/Author: PROJECT_OWNER
# SPDX-License-Identifier: <LICENSE-EXPRESSION>
```

## 8.8 Markdown

```markdown
<!--
Project: PROJECT-CODENAME
Project-Mark: PROJECT_MARK_PLACEHOLDER
File-ID: <stable-file-id>
Component: <component-id>
Provenance: ORIGINAL
Owner/Author: PROJECT_OWNER
SPDX-License-Identifier: <LICENSE-EXPRESSION>
-->
```

## 8.9 JSON

JSON does not have a native comment syntax. The project MUST NOT insert invalid JSON comments merely to provide a header.

For project-owned JSON files, provenance SHOULD be represented through a dedicated metadata field only if that field is part of the schema and will not break interoperability.

Example only:

```json
{
  "_project_provenance": {
    "project": "PROJECT-CODENAME",
    "project_mark": "PROJECT_MARK_PLACEHOLDER",
    "file_id": "<stable-file-id>",
    "provenance": "ORIGINAL"
  }
}
```

Such fields MUST NOT be inserted into external standards or third-party schemas without confirming compatibility.

---

# 9. Stable File Identifiers

Every project-owned source file SHOULD receive a stable `File-ID`.

Example:

```text
kms-ebpf-process-0001
kms-evidence-model-0003
kms-crypto-signature-0012
kms-network-peer-0007
```

The File-ID is not a security credential and does not need to be cryptographically secret.

It exists to make it easier to:

- identify a file across repository moves;
- correlate documentation and source;
- refer to specific artifacts in research notes;
- identify generated outputs;
- reconstruct provenance;
- distinguish similarly named files;
- connect experiments to exact implementation components.

A file move SHOULD preserve its File-ID if its identity and responsibility remain substantially the same.

---

# 10. Component Identifiers

Every substantial subsystem SHOULD have a stable Component-ID.

Initial examples:

```text
KMS-COMP-EBPF
KMS-COMP-BPF-BROKER
KMS-COMP-EVENT
KMS-COMP-EVIDENCE
KMS-COMP-PROVENANCE
KMS-COMP-CORRELATION
KMS-COMP-TRUST
KMS-COMP-NETWORK
KMS-COMP-CRYPTO
KMS-COMP-AUTHORIZATION
KMS-COMP-ENFORCEMENT
KMS-COMP-AUDIT
KMS-COMP-CONTROL
KMS-COMP-DASHBOARD
KMS-COMP-EXPERIMENTS
```

These are provisional identifiers and may be refined when the technical architecture is finalized.

---

# 11. Provenance Classification

Every project artifact SHOULD have a provenance classification.

| Classification | Meaning | Project ownership treatment |
|---|---|---|
| `ORIGINAL` | Created specifically for this project | Project provenance recorded normally |
| `DERIVED` | Substantially based on existing material | Original source and license MUST be recorded |
| `ADAPTED` | Existing material modified for the project | Upstream attribution/license MUST remain traceable |
| `IMPORTED` | External artifact imported into the repository | Upstream identity/license MUST be recorded |
| `VENDORED` | Third-party dependency intentionally copied in | Preserve upstream notices; do not claim as original |
| `GENERATED` | Produced automatically from project inputs | Record generator and source inputs |
| `GENERATED-FROM-TEMPLATE` | Produced from an external or project template | Record template provenance |
| `THIRD-PARTY-UNMODIFIED` | External material retained unchanged | Keep original notices and license |
| `EXPERIMENTAL` | Research-only artifact | Clearly separate from production code |
| `DISPOSABLE` | Temporary local artifact | Normally should not be committed |

---

# 12. Third-Party Material Policy

The project will inevitably use external libraries, examples, schemas, datasets, documentation, and possibly code fragments.

Third-party material MUST NOT be silently relabeled as project-original work.

For every intentionally retained third-party component, the project SHOULD record:

```yaml
name: <component>
source: <canonical-url>
version: <version>
commit_or_release: <exact-reference>
license: <SPDX-ID-or-expression>
copyright: <upstream-notice>
modified: <true|false>
modification_summary: <summary>
used_by: <component-id>
```

The project should prefer exact version/commit pinning rather than floating references where practical.

SPDX exists specifically to provide standardized machine-readable license identifiers and expressions, and current SPDX is an ISO/IEC international standard. [SPDX specifications](https://spdx.dev/use/specifications/)

---

# 13. License Policy

## 13.1 License is currently undecided

The project MUST NOT claim an open-source license until the owner deliberately chooses one.

Current status:

```text
LICENSE = UNDECIDED
```

A future license decision should consider:

- personal ownership goals;
- academic/research publication;
- commercial use;
- compatibility with dependencies;
- contribution model;
- whether source disclosure is desired;
- whether patent provisions matter;
- compatibility between C, C++, Rust, eBPF tooling, and libraries;
- institutional requirements.

## 13.2 Recommended future licensing workflow

Before selecting a license:

1. inventory all intended project dependencies;
2. inventory their licenses;
3. determine desired redistribution and commercial rights;
4. decide whether contributions will be accepted from others;
5. decide whether a Contributor License Agreement or Developer Certificate of Origin is appropriate;
6. obtain legal/institutional review if required;
7. select an SPDX-recognized identifier/expression;
8. place the complete license text in the repository;
9. add the SPDX identifier to project-owned files;
10. validate the repository automatically.

The SPDX specification recommends using SPDX identifiers in source files and keeping the appropriate full license text in the project. [SPDX](https://spdx.dev/learn/handling-license-info/)

---

# 14. Copyright Notice Policy

Once the owner identity is finalized, project-owned files may use a copyright notice such as:

```text
Copyright © <YEAR-RANGE> PROJECT_OWNER
```

The project SHOULD distinguish:

```text
Author:      <actual creator>
Copyright:   <legal rights holder, if established>
Project:     PROJECT-CODENAME
```

These fields may contain the same person but should not be assumed to be identical in every case.

For example, if an authorized external contributor creates a file and assigns rights to the project owner under a valid agreement, the source header must not falsely state that the project owner personally authored the code.

India's Copyright Office describes the author as the person who actually created/executed the work in the relevant context and separately provides rules around first ownership and ownership interests. The project's records therefore need to preserve both authorship and ownership information. [Copyright Office of India](https://copyright.gov.in/documents/handbook.html), [Copyright Act §17](https://copyright.gov.in/Copyright_Act_1957/chapter_iv.html)

---

# 15. Contributor Policy

The project will eventually need explicit contributor rules before accepting significant external contributions.

At minimum, contributor records SHOULD capture:

```text
name / approved identity
contribution date
commit(s)
files/components affected
whether work is original, adapted, or imported
license under which contribution is provided
required attribution
any applicable assignment/license agreement
```

The project MUST NOT assume that opening a repository automatically transfers contributor copyright to the project owner.

Before accepting external contributions, the project should choose a contribution model such as:

```text
Contributor License Agreement
```

or:

```text
Developer Certificate of Origin
```

or another legally appropriate mechanism.

The exact mechanism should be selected only after reviewing the desired ownership/licensing model.

---

# 16. University, Employer, Sponsor, and Collaboration Boundaries

This project is intended to support BTech/MTech/research work. Academic status does not automatically answer ownership questions.

Before committing significant original work, the owner SHOULD check for applicable:

- university IP policy;
- course project rules;
- laboratory policy;
- supervisor agreements;
- employment agreements;
- internship agreements;
- sponsored research terms;
- grant terms;
- competition terms;
- collaboration agreements;
- use-of-institutional-resource restrictions.

If a project assignment or agreement changes ownership, licensing, or publication rights, the project provenance record MUST reflect that condition rather than asserting unconditional personal ownership.

---

# 17. AI-Assisted Development Policy

AI tools may be used during development, but AI assistance does not automatically determine authorship or copyright ownership.

The project will maintain a distinction between:

```text
human-authored original work
AI-assisted human-authored work
AI-generated draft subsequently reviewed/modified
third-party model output
third-party source code
generated build artifacts
```

## 17.1 AI may assist with

- brainstorming;
- documentation drafts;
- test generation;
- boilerplate generation;
- code explanation;
- code review assistance;
- refactoring suggestions;
- experiment planning;
- non-core prototyping.

## 17.2 AI MUST NOT be treated as an unquestioned authority

AI-generated code MUST be reviewed before being accepted into a security-critical component.

In particular, AI output MUST NOT be trusted without verification for:

- kernel code;
- eBPF programs;
- cryptographic implementation;
- authorization logic;
- sandbox policy;
- privilege-management code;
- security protocol logic.

## 17.3 AI provenance

Where AI materially contributes to a security-sensitive component, the project SHOULD preserve:

```text
tool/provider
model/version where known
date
purpose
human reviewer
resulting commit
security tests performed
```

The objective is reproducibility and accountability, not to claim that the AI tool owns project output.

---

# 18. Generated Code Policy

Generated code is still project code if the project deliberately generates and distributes it, but its provenance MUST identify the generator.

Example:

```text
Provenance: GENERATED
Generator: <tool>
Generator-Version: <version>
Input-Schema: <schema-id>
Input-Hash: <digest>
```

Generated code SHOULD NOT be hand-edited unless the project explicitly allows that workflow.

If generated code contains third-party material, the upstream provenance MUST remain available.

---

# 19. Git as the Primary Development Provenance Layer

Git history is a major project provenance source.

The project SHOULD preserve:

- meaningful commit history;
- stable commit identities;
- author identity;
- committer identity;
- release tags;
- annotated tags where appropriate;
- branch history for significant research work;
- experiment commits;
- reproducible build references.

Git itself supports cryptographic commit/tag signing, and GitHub currently supports GPG, SSH, and S/MIME signing mechanisms. [GitHub – Signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits)

---

# 20. Commit Signing Policy

Once the project is mature enough for a formal development repository, the owner SHOULD enable signed commits by default.

Preferred progression:

```text
Phase 1:
normal Git history

Phase 2:
owner signs important commits/releases

Phase 3:
ownership/release commits are signed systematically

Phase 4:
release tags and production artifacts are signed

Phase 5:
automated provenance/attestation is generated in CI
```

Signed commits establish cryptographic evidence about the signer of a commit; they do not by themselves prove that every line of code is original or that the signer owns all incorporated material.

GitHub documents verification of signed commits/tags and notes that signature verification helps establish confidence in the identity attributed to commits. [GitHub](https://docs.github.com/en/authentication/managing-commit-signature-verification/displaying-verification-statuses-for-all-of-your-commits)

---

# 21. Release Tagging

Every significant release SHOULD have:

```text
version
release tag
commit reference
release date
build environment
source hash / commit
dependency lock state
SBOM reference
provenance reference
release signature
```

Example:

```text
v0.1.0-alpha
v0.2.0-btech-demo
v1.0.0-research
v2.0.0-production-candidate
```

These labels are examples only and do not yet constitute the project's official versioning scheme.

---

# 22. Build Provenance

Once reproducible/controlled builds become a project requirement, releases SHOULD record:

```text
source repository
source commit
build definition
builder identity
build environment
compiler/toolchain versions
dependency lockfiles
build parameters
artifact digest
build logs or references where appropriate
```

SLSA's provenance model explicitly treats provenance as an attestation describing what built an artifact, how it was built, and what inputs were involved. It also emphasizes defining the trusted builder boundary. [SLSA Provenance](https://github.com/slsa-framework/slsa/blob/main/spec/build-provenance.md)

The project may adopt SLSA/in-toto-compatible provenance later rather than inventing a proprietary build-provenance format.

---

# 23. Artifact Hashing

Released artifacts SHOULD have cryptographic digests.

At minimum, the release metadata SHOULD include:

```text
artifact name
version
SHA-256 digest
source commit
build provenance ID
```

Example:

```text
PROJECT-CODENAME-linux-x86_64-v0.1.0
sha256:<digest>
source:<commit>
provenance:<provenance-id>
```

For security-sensitive signed artifacts, the digest should be covered by an appropriate signature/attestation.

---

# 24. SBOM Policy

Production or release candidates SHOULD provide a Software Bill of Materials (SBOM).

The SBOM should identify relevant:

- direct dependencies;
- transitive dependencies where supported;
- versions;
- package identifiers;
- licenses;
- component hashes where available;
- dependency relationships;
- project-specific components.

Preferred standard formats for future evaluation include:

```text
SPDX
CycloneDX
```

The exact format is a future implementation decision.

The SBOM is not an ownership document. It is a component/provenance and software-supply-chain artifact.

---

# 25. Repository-Level Ownership Files

The repository SHOULD eventually contain the following:

```text
LICENSE
NOTICE
AUTHORS.md
CONTRIBUTING.md
CODE_OF_CONDUCT.md
SECURITY.md
PROVENANCE.md
PROJECT_MANIFEST.md
THIRD_PARTY_NOTICES.md
SBOM/
ATTESTATIONS/
```

Not all files need to be created immediately, but they are part of the target governance architecture.

---

# 26. `AUTHORS.md`

Purpose:

```text
Human-readable authorship and contributor history.
```

It SHOULD distinguish:

```text
Project owner
Primary author(s)
Maintainer(s)
Contributors
Institutional affiliations where appropriate
```

It MUST NOT falsely imply that every contributor transferred copyright unless a valid agreement establishes that result.

---

# 27. `NOTICE`

Purpose:

```text
Attribution notices and third-party legal notices.
```

This is especially useful when dependencies impose notice requirements.

The repository MUST preserve upstream notices when required by applicable licenses.

---

# 28. `PROVENANCE.md`

Purpose:

```text
Explain where project artifacts came from and how provenance is tracked.
```

It SHOULD document:

- repository identity;
- source-of-truth documents;
- provenance classifications;
- source-header conventions;
- signing policy;
- release policy;
- generated-code policy;
- dependency attribution;
- build provenance;
- SBOM generation;
- artifact hashing.

This document is the technical implementation companion to DOC-00.

---

# 29. `PROJECT_MANIFEST.md`

The project manifest SHOULD identify:

```yaml
project:
  technical_codename: PROJECT-CODENAME
  final_name: UNDECIDED
  owner: PROJECT_OWNER
  mark: PROJECT_MARK_PLACEHOLDER

architecture:
  primary_family: V2_PLUS_SELECTED_V3_V4
  deferred_family: V3_REMAINDER_V4_REMAINDER_V5
  future_research: V6_V7

languages:
  ebpf: C
  analytical_core: C++
  security_boundaries: Rust

provenance:
  source_headers: required_for_project_owned_source
  git_signing: planned
  release_signing: planned
  sbom: planned
  build_provenance: planned
```

The exact manifest schema will be defined when the repository architecture is finalized.

---

# 30. Third-Party Code and eBPF Source Rules

This project will use the Linux/eBPF ecosystem. That creates a particularly important attribution boundary.

The project MUST distinguish:

```text
our eBPF programs
        ≠
libbpf
        ≠
Linux kernel code
        ≠
upstream example code
        ≠
third-party BPF libraries
```

For any copied/adapted kernel or upstream example code:

1. retain the original license/copyright information where required;
2. record the upstream URL;
3. record the exact version/commit where practical;
4. record modifications;
5. record the project's integration boundary;
6. avoid re-labeling upstream work as `ORIGINAL`.

The Linux kernel itself uses explicit SPDX identifiers and licensing rules across source files, making it a strong precedent for machine-readable license attribution in a low-level systems project. [Linux Kernel documentation](https://docs.kernel.org/6.15/process/license-rules.html)

---

# 31. Research Paper and Publication Provenance

Every experimental result intended for publication SHOULD record:

```text
paper/reference ID
experiment ID
software commit
configuration version
hardware
OS/kernel
compiler/toolchains
BPF toolchain
container runtime
Kubernetes version, if applicable
dataset version
random seeds where relevant
benchmark parameters
result artifact hashes
```

This is essential because the project is intended to support research-grade evaluation.

A published figure SHOULD be traceable back to:

```text
paper figure
     ↓
experiment ID
     ↓
experiment configuration
     ↓
source commit
     ↓
release / artifact
```

This is a scientific provenance chain rather than a legal ownership mechanism.

---

# 32. Data Provenance

Security datasets and experiment data require their own provenance.

Every imported dataset SHOULD record:

```text
provider
URL
license
version/date
hash
collection method
transformation steps
privacy restrictions
redistribution restrictions
```

Synthetic test data created by the project should be marked:

```text
Dataset-Provenance: PROJECT-CODENAME-SYNTHETIC
```

Real credentials, private telemetry, uncontrolled malware, or unauthorized third-party data MUST NOT be committed simply because it was useful for an experiment.

This is consistent with the project's broader safety boundary: research experiments are intended to use owned/controlled systems and synthetic credentials rather than uncontrolled public exploitation.

---

# 33. Secrets and Ownership Records

Project source code MUST NOT contain:

- private signing keys;
- production credentials;
- personal passwords;
- API secrets;
- cloud access keys;
- real customer secrets;
- private TLS keys.

A source header stating ownership does not justify storing sensitive keys in source control.

Identity should be represented by a public identifier/fingerprint where needed, while secret material remains in an appropriate secret/key-management system.

---

# 34. Security of the Provenance System Itself

Because provenance may later be used to establish confidence in project artifacts, the provenance infrastructure becomes security-sensitive.

Threats include:

```text
fake authorship metadata
rewritten Git history
compromised developer account
stolen signing key
malicious dependency
malicious release artifact
compromised CI/CD runner
fake SBOM
forged build provenance
```

Therefore the target integrity chain is:

```text
Developer identity
      ↓
Signed commit
      ↓
Reviewed source
      ↓
Controlled build
      ↓
Signed provenance
      ↓
Artifact digest
      ↓
Signed release
```

The SLSA model is relevant because it explicitly treats the builder and trusted build platform as part of the provenance trust model rather than treating a source repository alone as sufficient proof of artifact integrity. [SLSA](https://slsa.dev/spec/v1.0/provenance)

---

# 35. Source Header Automation

Manual header management is error-prone.

The project SHOULD eventually have a tooling command such as:

```text
kms-provenance check
```

or:

```text
kms-provenance lint
```

that checks:

```text
missing project marker
missing File-ID
invalid Component-ID
invalid Provenance value
missing SPDX identifier after license adoption
third-party file incorrectly marked ORIGINAL
duplicate File-ID
malformed header
```

A future command may also generate headers for newly created project files.

---

# 36. Pre-Commit / CI Provenance Checks

Future CI SHOULD validate:

```text
[ ] Project-owned files have required provenance metadata
[ ] No missing SPDX identifier after license decision
[ ] Third-party notices are preserved
[ ] Dependency licenses are compatible with project policy
[ ] No private keys/secrets are committed
[ ] File-IDs are unique
[ ] Component-IDs are valid
[ ] Generated files identify their generators
[ ] Release manifests reference exact commits
[ ] SBOM generation succeeds
[ ] Artifact hashes are reproducible/recorded
```

CI SHOULD fail closed for clearly invalid provenance metadata in release branches.

---

# 37. File Ownership Matrix

The following ownership matrix is provisional and will be refined when the technical architecture is finalized.

| Artifact | Primary provenance owner | Typical language | Header required? | Separate license/notice handling? |
|---|---|---|---|---|
| eBPF programs | Project / named author | C | Yes | Yes |
| C++ analytical core | Project / named author | C++ | Yes | Yes |
| Rust security services | Project / named author | Rust | Yes | Yes |
| dashboard source | Project / named author | TS/React | Yes | Yes |
| project scripts | Project / named author | Shell/Python | Yes | Yes |
| source-of-truth docs | Project / named author | Markdown | Yes | Yes |
| generated protobuf code | Project + generator | generated | Generated header | Generator license |
| third-party libraries | Upstream | varies | Preserve upstream | Yes |
| copied upstream examples | Upstream + project modification record | varies | Preserve upstream | Yes |
| benchmark outputs | Experiment owner | varies | Metadata record | Dataset/license dependent |
| release binaries | Project release | binary | Metadata | Release manifest |
| SBOM | Generated | SPDX/CycloneDX | Metadata | N/A |
| build provenance | Build system | attestation | Metadata | N/A |

---

# 38. Ownership Invariants

The following are project invariants.

### OI-001 — No false ownership claims

The project MUST NOT label third-party or predominantly copied material as original project work.

### OI-002 — Every project-owned source file is identifiable

Every project-owned source file SHOULD contain the standardized project marker and provenance metadata.

### OI-003 — Copyright and license are separate concepts

The project MUST NOT treat an SPDX license identifier as a replacement for copyright attribution.

### OI-004 — Legal ownership is not inferred from comments

Source headers are provenance indicators, not automatic legal ownership instruments.

### OI-005 — Third-party notices are preserved

Existing required copyright/license notices MUST remain intact.

### OI-006 — Secrets never enter provenance headers

Private keys, passwords, tokens, or sensitive credentials MUST NOT be embedded in project provenance metadata.

### OI-007 — Releases are traceable

Every official release MUST be traceable to a source commit and release artifact.

### OI-008 — Research results are reproducible where practical

Every publication-grade experiment MUST record the software/configuration state needed to reproduce or audit the result.

### OI-009 — Generated artifacts disclose origin

Generated source/artifacts MUST identify the generator and relevant inputs where practical.

### OI-010 — Project identity is stable

The technical codename and project mark SHOULD remain stable during development unless intentionally changed through a recorded decision.

---

# 39. Provenance Levels

The project will use a progressive provenance maturity model.

## P0 — Basic identity

```text
project name
owner placeholder
project mark
source headers
```

## P1 — Repository provenance

```text
Git history
authors
contributors
third-party records
license metadata
```

## P2 — Cryptographic source provenance

```text
signed commits
tags
release signing
```

## P3 — Build provenance

```text
source commit
builder
build parameters
dependencies
artifact digest
```

## P4 — Supply-chain assurance

```text
SBOM
attestation
dependency policy
CI verification
```

## P5 — High-assurance release provenance

```text
controlled builders
strong signing
hardware-backed keys where justified
reproducible builds where feasible
SLSA/in-toto-compatible attestations
independent verification
```

The project does not need P5 before the BTech demonstration. P0/P1 are foundational; P2+ should increase with project maturity.

---

# 40. Relationship to the Main Security Architecture

The source-provenance architecture is deliberately related to, but separate from, K-MeshShield's runtime security architecture.

There are two different provenance concepts:

## 40.1 Software provenance

```text
Who created/built this software artifact?
```

Examples:

```text
Git commit
release tag
SBOM
build provenance
artifact digest
```

## 40.2 Runtime security evidence provenance

```text
Who observed this event?
What exactly was observed?
Was the evidence modified?
What causal history supports it?
```

Examples:

```text
Node identity
Evidence ID
Observation ID
Signature
Causal reference
Timestamp
Policy context
```

These two provenance systems MUST NOT be conflated.

The first protects the project's software supply chain.

The second is part of the runtime security research system.

They are conceptually related because both ask:

> **Where did this artifact/claim come from, and can I verify the claimed provenance?**

---

# 41. Future Connection to Runtime BPF Signing

The project may later evaluate cryptographically signing approved eBPF program artifacts before they are loaded into the kernel.

This would create an additional chain:

```text
Project source
    ↓
build
    ↓
eBPF object
    ↓
artifact hash
    ↓
project/release signature
    ↓
privileged BPF broker
    ↓
validate approved artifact
    ↓
load
```

This is complementary to the kernel's own BPF verification model: signature/provenance answers where an artifact came from, while kernel verification determines whether the BPF program satisfies the kernel's execution-safety rules.

The project MUST NOT treat signing as a replacement for kernel verification.

---

# 42. Ownership and Security Boundaries

The ownership/provenance mechanism must itself respect the project's broader security architecture.

For example:

```text
C++ analytical core
       │
       │ cannot rewrite release history by itself
       ▼
Git / release process
       │
       ▼
signed release
```

Similarly:

```text
network gateway compromise
       │
       X
       │
       cannot automatically obtain
       ▼
release signing key
```

Therefore long-term signing identities SHOULD be isolated from ordinary runtime services.

---

# 43. Project Mark Design Requirements

When the final mark is selected, it SHOULD satisfy:

### Identity

It is visually distinctive and strongly associated with this project.

### Searchability

It can be searched in source code without excessive false positives.

### Stability

Changing the mark should be a deliberate project-identity event.

### Portability

It can appear in:

```text
C
C++
Rust
Python
Shell
Markdown
web interfaces
diagrams
terminal output
release notes
```

### Non-infringement

It should not intentionally imitate an existing project's protected logo/mark.

### Machine-readable companion

The visual mark SHOULD have a stable ASCII-safe identifier such as:

```text
PROJECT-MARK-ID
```

The final choice remains pending.

---

# 44. Name Selection and Ownership Order

The final project name SHOULD be selected in this order:

```text
research identity
    ↓
name candidates
    ↓
software/repository collision search
    ↓
web/domain collision search if relevant
    ↓
trademark/IP screening if commercialization is intended
    ↓
final selection
    ↓
repository identity update
    ↓
project mark finalization
```

The project MUST NOT assume that an unused GitHub repository name means a name is legally available.

---

# 45. Change Control for Ownership Metadata

Changes to the following should require an explicit project decision:

```text
project owner identity
final project name
project mark
license
copyright policy
contribution model
release signing identity
repository canonical location
```

Such changes SHOULD be recorded in:

```text
DECISIONS.md
```

or the project's formal architecture decision record system.

---

# 46. Decision Record Format

Use the following structure for major ownership/provenance decisions:

```markdown
## ADR-OWN-<NUMBER>: <TITLE>

Status: Proposed | Accepted | Rejected | Superseded
Date: <YYYY-MM-DD>
Decision Owner: <identity>

### Context
<why the decision is needed>

### Decision
<what was decided>

### Alternatives Considered
<alternatives>

### Consequences
<positive and negative consequences>

### Provenance / Evidence
<references>
```

This creates an auditable decision history.

---

# 47. Minimum Repository Bootstrap

Before substantive code development begins, the repository SHOULD eventually contain:

```text
PROJECT-CODENAME/
├── README.md
├── LICENSE                 # created after license decision
├── NOTICE
├── AUTHORS.md
├── CONTRIBUTING.md
├── SECURITY.md
├── PROVENANCE.md
├── PROJECT_MANIFEST.md
├── THIRD_PARTY_NOTICES.md
├── DECISIONS.md
├── docs/
├── src/
├── ebpf/
├── tests/
├── experiments/
├── scripts/
├── sbom/
└── attestations/
```

This is an intended target, not a requirement to create every directory immediately.

---

# 48. Immediate Implementation Requirements

Before the first real source files are committed:

1. Select a temporary technical codename representation: `PROJECT-CODENAME`.
2. Define the project owner placeholder: `PROJECT_OWNER`.
3. Define the initial project mark placeholder: `PROJECT_MARK_PLACEHOLDER`.
4. Define stable File-ID and Component-ID conventions.
5. Add source-header templates to project tooling.
6. Create a third-party attribution policy.
7. Decide the eventual license before public redistribution.
8. Create repository provenance records.
9. Enable secret scanning as soon as repository infrastructure permits.
10. Establish a Git signing plan before formal releases.

---

# 49. Future Implementation Requirements

Before research/public release:

```text
[ ] Final project name selected
[ ] Project mark selected
[ ] License selected
[ ] COPYRIGHT/author policy reviewed
[ ] University/employer/sponsor ownership checked
[ ] Contributor policy selected
[ ] Third-party inventory complete
[ ] Signed release process established
[ ] SBOM generated
[ ] Build provenance generated
[ ] Release artifacts hashed
[ ] Security policy published
[ ] Project provenance documentation complete
```

Before a commercial release, add formal IP/legal review appropriate to the intended jurisdictions and ownership structure.

---

# 50. Relationship to the Remaining Source-of-Truth Documents

DOC-00 governs provenance and ownership policy.

It does not define the runtime security architecture.

The dependency order is:

```text
DOC-00
Project ownership / provenance
        ↓
DOC-01
Master Vision / Problem / Scope
        ↓
DOC-02
System Architecture / Trust Model / Technical Design
        ↓
DOC-03
Implementation / Validation / Research / Enhancements
```

DOC-01 through DOC-03 MUST follow the project provenance conventions defined here once the repository is implemented.

---

# 51. Future Research and High-Assurance Provenance

The project may eventually investigate:

- signed source attestations;
- reproducible builds;
- hermetic builds;
- SLSA provenance;
- in-toto attestations;
- SBOM signing;
- dependency vulnerability provenance;
- BPF object signing;
- hardware-backed signing keys;
- secure build workers;
- remote attestation of build infrastructure;
- release transparency logs.

These are **future enhancements**, not requirements for the first BTech implementation.

The project should adopt standards where practical rather than inventing new proprietary provenance formats.

---

# 52. What This Document Does Not Claim

This document does NOT claim that:

- a source header automatically proves copyright ownership;
- a project mark automatically creates a trademark;
- signed Git commits prove every line of code is original;
- an SPDX identifier transfers ownership;
- an SBOM proves authorship;
- SLSA provenance proves legal copyright ownership;
- cryptographic signatures prove that an artifact is safe;
- a project can prevent every form of source-code theft;
- provenance mechanisms eliminate all supply-chain risk.

Instead, the project uses multiple independent controls because provenance is multi-dimensional.

---

# 53. Foundational Ownership Invariant

The project adopts the following rule:

> **Every project-owned artifact must be identifiable, attributable, traceable, and distinguishable from third-party material. Every released artifact must be traceable to an exact source state and, as the project matures, to a verifiable build/provenance record.**

In compact form:

```text
IDENTITY
   ↓
AUTHORSHIP
   ↓
PROVENANCE
   ↓
LICENSE
   ↓
SOURCE HISTORY
   ↓
BUILD HISTORY
   ↓
ARTIFACT INTEGRITY
   ↓
RELEASE
```

---

# 54. Current Decisions

| Decision | Status |
|---|---|
| Technical codename | `PROJECT-CODENAME` |
| Final project name | Undecided |
| Project owner placeholder | `PROJECT_OWNER` |
| Dual provenance marking | **Accepted** |
| Visual project mark | Placeholder pending final design |
| Machine-readable provenance | **Accepted** |
| Source-file marking | **Required for project-owned source** |
| Third-party source headers | Preserve upstream; do not relabel |
| Stable File-ID | **Accepted** |
| Component-ID | **Accepted** |
| SPDX metadata | **Planned / license pending** |
| License | Undecided |
| Signed Git commits | Planned |
| Signed release tags/artifacts | Planned |
| SBOM | Planned |
| Build provenance | Planned |
| SLSA/in-toto | Future evaluation |
| AI-assisted code provenance | **Required for significant security-sensitive use** |
| Legal review before commercialization | Required |

---

# 55. Research References and Standards Consulted

This document's technical recommendations were informed by the following authoritative sources and standards:

1. **Linux Kernel — Licensing Rules**  
   https://docs.kernel.org/6.15/process/license-rules.html  
   Used for source-file SPDX placement, file-type comment conventions, and the principle of machine-readable source licensing metadata.

2. **SPDX — Handling License Information**  
   https://spdx.dev/learn/handling-license-info/  
   Used for SPDX identifier usage and the important distinction between license metadata and copyright notices.

3. **SPDX Specifications**  
   https://spdx.dev/use/specifications/  
   Used to confirm SPDX's standards status and current specification lineage.

4. **GitHub — Signing Commits**  
   https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits  
   Used for Git commit-signing practices and supported signature mechanisms.

5. **GitHub — Commit Verification Status**  
   https://docs.github.com/en/authentication/managing-commit-signature-verification/displaying-verification-statuses-for-all-of-your-commits  
   Used for the distinction between commit identity/signature verification and broader authorship claims.

6. **SLSA — Build Provenance**  
   https://slsa.dev/spec/v1.0/provenance  
   Used for the model of artifact provenance, builder identity, build inputs, and verification.

7. **SLSA — Security Levels**  
   https://slsa.dev/spec/v1.0/levels  
   Used for the maturity progression from provenance existence to signed/hardened build provenance.

8. **Government of India Copyright Office — Copyright Act, Chapter IV**  
   https://copyright.gov.in/Copyright_Act_1957/chapter_iv.html  
   Used for the statutory discussion of first ownership, subject to applicable exceptions/agreements.

9. **Government of India Copyright Office — Handbook of Copyright Law**  
   https://copyright.gov.in/documents/handbook.html  
   Used for the official explanation of computer-program copyright and authorship context.

10. **IP India — Basics of Copyright**  
    https://ipindia.gov.in/basics-of-copyright  
    Used for current Indian guidance on computer-program registration and source-code requirements.

11. **IP India — Copyright FAQs**  
    https://ipindia.gov.in/pages/copyright/learn/faqs  
    Used for current official statements on registration of software/computer programs and source/object code.

---

# 56. Source-of-Truth Status

This document is the **authoritative source for project ownership/provenance policy** until explicitly superseded by a later version.

It MUST be updated before changing any of the following:

```text
project ownership declaration
final name
project mark
license
contribution policy
source-header standard
release-signing policy
provenance maturity requirements
```

The project must never silently change ownership metadata in source files without recording the corresponding decision and migration.

---

# 57. Final Principle

The project is not merely attempting to prove:

> “This code has my name on it.”

It is attempting to make the project's entire technical history traceable:

```text
WHO created it?
        ↓
WHAT exactly was created?
        ↓
WHICH source state contains it?
        ↓
WHO contributed changes?
        ↓
WHICH third-party materials were incorporated?
        ↓
UNDER WHICH license?
        ↓
HOW was it built?
        ↓
WHICH artifact was released?
        ↓
CAN the artifact be cryptographically identified?
```

That is the standard of provenance this project should aim for as it evolves from a BTech system into a research platform and, potentially, a production system.

---

**Document end — DOC-00**
