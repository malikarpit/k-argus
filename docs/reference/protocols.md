# Protocol & Wire Contracts Reference

All inter-zone and peer-to-peer messages in **K-ARGUS** conform to versioned Protocol Buffers v3 schemas in [`proto/kargus/v1/`](../../proto/kargus/v1/) (mirrored with synthetic test fixtures in [`contracts/`](../../contracts/)).

---

## Core Wire Schemas (`proto/kargus/v1/`)

| Schema File | Object Stage | Responsibility |
| :--- | :---: | :--- |
| [`common.proto`](../../proto/kargus/v1/common.proto) | Shared | 5-tuple `ProcessAnchor` (`host_pid`, `start_time_ns`, `cgroup_id`, `mnt_ns`, `net_ns`), `SecurityLevel` (`E0`–`E5`), DSSE envelope wrappers, and BLAKE3 digest primitives |
| [`observation.proto`](../../proto/kargus/v1/observation.proto) | $O_1$ | Normalized kernel observation events emitted from Zone 0/Zone 1 (`exec`, `socket_connect`, `file_open`, `mmap`, process lifecycle) |
| [`evidence.proto`](../../proto/kargus/v1/evidence.proto) | $O_2$ | Cryptographically signed DSSE Ed25519 evidence envelopes with provenance lineage and monotonic sequence bounds |
| [`proposal.proto`](../../proto/kargus/v1/proposal.proto) | $O_4$ | Pure analytical Action Proposals from Zone 2 carrying Consequence Certificates ($CC_A$) — explicitly carrying **zero execution authority** |
| [`capability.proto`](../../proto/kargus/v1/capability.proto) | $O_5$ | Scoped Capability Tokens minted by Zone 3A (`kargus-auth`) with target identity, bounded action scope, expiry lease, anti-replay nonce, and blast-radius cap |
| [`audit.proto`](../../proto/kargus/v1/audit.proto) | $O_6$ | Sealed post-actuation accountability records chained by BLAKE3 digests |
| [`failure.proto`](../../proto/kargus/v1/failure.proto) | Fault | Fail-closed refusal, loss-accounting, and replay-rejection diagnostics |

---

## Cross-Language Wire Parity

K-ARGUS enforces byte-identical framing and envelope parsing between **Rust** (Zone 1/3) and **C++20** (Zone 2):
- Shared literal corpus: [`tests/wire/envelope_structure/vectors.txt`](../../tests/wire/envelope_structure/vectors.txt)
- Rust qualification suite: [`crates/kargus-obs/tests/test_envelope_structure_cross_language.rs`](../../crates/kargus-obs/tests/test_envelope_structure_cross_language.rs)
- C++20 qualification suite: [`tests/wire/envelope_structure/test_envelope_structure.cpp`](../../tests/wire/envelope_structure/test_envelope_structure.cpp)

## Cryptographic Primitives
- **Signatures:** RFC 8032 Ed25519 (`ed25519-dalek` in Rust, OpenSSL `EVP_PKEY_ED25519` in C++20) wrapped in Dead Simple Signing Envelopes (DSSE).
- **Content Digests:** BLAKE3 (`blake3` crate in Rust, portable C reference in `services/kargus-assess/src/crypto/`).
- **Peer Transport Identity:** SPIFFE X.509 SVIDs (`spiffe://kargus.mesh/node/<id>`) over mTLS 1.3 with strict single-URI SAN validation.
