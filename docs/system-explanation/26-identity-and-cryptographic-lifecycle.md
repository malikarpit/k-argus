# 26 — Identity, signed bytes, SVIDs, rotation, and revocation

[Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · **Read when:** somebody asks how trust material stays correct over time · **Prerequisites:** [core concepts](02-core-concepts.md), [data flow](05-data-flow.md), [security](07-security-and-trust.md) · **Scope: cryptographic roles and lifecycle obligations, not a fresh implementation audit**

Cryptographic verification needs more than a mathematical signature check. The receiver must know which identity/key context is allowed, what exact bytes were protected, whether the object is current for this use, and how revocation or restart affects it. The key lifecycle and the evidence lifecycle interact but remain different contracts.

## Keep these cryptographic objects distinct

| Object/mechanism | Main role | What it cannot do alone |
|---|---|---|
| BLAKE3 digest | Identify/check bytes under the digest contract | Establish an authorized sender without trusted binding |
| Ed25519 signature | Protect a byte statement under a signing key | Prove physical truth, freshness, or safe action permission |
| DSSE envelope | Carry a payload, authenticated payload type, and signatures | Define the entire evidence schema or automatic trust policy |
| Peer transport identity | Authenticate a session endpoint under the transport policy | Replace statement provenance or target admission |
| SVID | Represent a workload identity in the SPIFFE model | Prove workload behavior is benign or grant this project's action authority |
| Capability | Bind an explicitly authorized bounded operation | Override the target's current local checks |

Ed25519 and BLAKE3 are approved algorithm choices in ADR-0005. Use maintained approved libraries; this guide provides no custom cryptographic primitives. Algorithm selection and API availability are not measurements of signing latency or evidence of a qualified lifecycle.

## DSSE protects a typed statement

The [DSSE protocol](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) signs a pre-authentication encoding, or **PAE**, of payload type and payload bytes. The payload-type binding helps prevent a valid signature over one kind of object being reinterpreted as another. The envelope representation and the statement's canonical byte/schema contract are related but different layers.

```text
Create the exact statement bytes under the canonical contract.
Bind the declared payload type and bytes through DSSE PAE.
Sign with the approved key and retain the protected statement.
At receipt, resolve the allowed identity/key context and verify binding.
Then apply schema, provenance, freshness, replay, scope, and use checks.
```

This is a semantic outline, not a complete verifier or a required evaluation order. A key identifier in an envelope is not self-authenticating authority; the permitted key must be resolved and checked against the receiver's approved trust/lifecycle context. A signature does not make arbitrary extra fields outside its protected bytes trustworthy.

A relay preserves the original statement and signature context. A correction or appraisal creates a distinct object referencing the historical statement rather than rewriting it. Re-signing altered content does not preserve the original source's signed observation.

## Workload identity and SVIDs

SPIFFE defines a workload identity name within a trust domain. An **SVID**, or SPIFFE Verifiable Identity Document, is a verifiable representation of that identity, such as an X.509 certificate or JWT under the relevant specification. The [SPIFFE concepts documentation](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/) explains identity, trust domains, SVIDs, and the Workload API.

The architectural benchmark is useful vocabulary, not proof that this checkout operates a fully qualified SPIRE deployment or every advertised lifecycle feature. The actual identity provider, attestation, issuance, delivery, custody, and rotation contracts must be stated and tested.

The identity of a peer or service also does not replace the process anchor. A service-level identity and a specific kernel process incarnation answer different questions. Mapping between them needs an explicit binding; shared naming is insufficient.

## Custody follows the trust boundary

ADR-0005 separates evidence signing material from authorization signing material, and gives Zone 2 no signing keys. Each owning process needs the minimum key access for its role. Loading a crypto library into a process does not create isolation by itself.

Use approved in-memory custody/zeroization mechanisms and avoid exposing secrets through logs, errors, crash artifacts, or generated examples. Zeroization is one control, not proof that every copy, dump, or external storage path is protected. Public verification context and private signing material need different handling.

## Rotation without implicit authority expansion

![Approved key lifecycle distinguishes future use, retirement, revocation, and historical verification context](diagrams/identity-lifecycle.svg)

The lifecycle diagram is explanatory. Overlap windows, issuance/activation events, expiry semantics, historical trust records, and revocation persistence come from the actual protocol and policy.

| Lifecycle stage | Question to establish |
|---|---|
| Provision/issue | Which authority approved this identity/key binding, for which role? |
| Distribute verification context | Which receiver may accept it, from when, under which generation? |
| Activate/sign | Is the key currently permitted for this exact object class and scope? |
| Rotate/overlap | Which old/new uses remain valid without widening the allowed authority? |
| Retire/expire | Which future uses are no longer acceptable? |
| Revoke/quarantine | What must stop immediately under the declared lifecycle rules? |
| Recover/verify history | Which retained evidence supports historical interpretation without reviving current use? |

“Zero-downtime rotation” is an intended availability/lifecycle property requiring measurements and negative cases. It must not be implemented by accepting every old key indefinitely or falling back to a bootstrap key that resurrects revoked authority.

## Historical verification is not current permission

A statement can remain part of immutable history after its key or context changes. Whether it can be cryptographically and semantically validated historically depends on retained approved trust context, signature/issuance metadata, compromise/revocation policy, and freshness semantics. Do not infer that all past statements are valid—or all are invalid—from a single current key-ring entry.

Even an acceptable historical statement is not a fresh grant. A capability with an expired lease, spent nonce, wrong generation, or revoked current authority cannot be used simply because its old signature still verifies mathematically. Restoring an old checkpoint must not reverse that rule.

## Four times to distinguish

| Time/context | Why it matters |
|---|---|
| The occurrence and evidence validity | Whether the report is suitable for the current assessment |
| Signature/key lifecycle | Whether the signer binding is permitted under its protocol |
| Receiver continuity/replay state | Whether this use was seen or spent under the correct generation |
| Capability use at target | Whether the exact operation is currently admitted immediately before execution |

These are not necessarily one comparable clock. Pin the clock domain, epoch, validity interval, and replay history; a recent-looking wall timestamp does not establish them.

## Negative cases and independent oracles

Check wrong payload type, altered bytes, unknown key, a valid key for the wrong role, revoked/expired context, ambiguous identity mapping, stale grant after restart, rotation overlap boundaries, retired-key fallback, and copied remote statements claiming local origin. Confirm the downstream absence of unauthorized effects rather than stopping at a signature-rejection log.

For historical verification, include preserved raw signed bytes and retained trust/lineage context. For rotation availability, include load and timing plus rejection of obsolete use. For confidentiality, inspect the relevant logging and key-custody paths without exposing the secrets themselves.

**Teach it back:** “Signatures bind typed bytes to a key; identity policy says whether that key is allowed for this role and time. Evidence stays immutable, but current admissibility and action permission can change. Rotation and recovery must preserve that distinction.”

**Sources:** [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0004–ADR-0007, ADR-0016–ADR-0017, ADR-0020; [P1](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), protected identity/provenance and immutability; [P5](../../specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md), capability/lifecycle and target admission; [protocol foundation](../../specs/foundation/06_Evidence_Event_and_Protocol_Specification.md); DSSE and SPIFFE references linked above. Statements here explain roles, not a newly measured cryptographic security level or runtime performance.

<!-- learning-navigation:start -->
---

[Previous: 25](25-kernel-fast-paths.md) · [Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Practice explaining](16-explain-the-project.md)
<!-- learning-navigation:end -->
