# Protocol & Wire Contracts Reference

All wire communications adhere to versioned Protocol Buffers v3 schemas located in `proto/kargus/v1/`:

- `common.proto`: 5-tuple `ProcessAnchor`, `SecurityLevel` (E0–E5), DSSE envelopes.
- `observation.proto`: Raw kernel observation events ($O_1$).
- `evidence.proto`: Signed evidence objects ($O_2$) with provenance trees.
- `proposal.proto`: Action proposals ($O_4$) carrying Consequence Certificates ($CC_A$).
- `capability.proto`: Capability tokens ($O_5$) with monotonic nonces and lease bounds.
- `audit.proto`: Sealed post-execution audit records ($O_6$) with BLAKE3 hash chains.
