# Mesh to assessor ingress v2

Implementation contract for ENG-06 receiving, ENG-04-B04/B05,
REQ-EVID-001/002/003, REQ-PROTO-001/002 and REQ-ID-001. This implements part of
the [repair ledger](../project-state/observation-signed-ingress-repair.md).
It does not close the Problem 1 invariant crosswalk or qualify a release.

## Request and receipt

The canonical [protobuf contract](../../contracts/protobuf/kargus/v2/mesh_ingress.proto)
is a separate message family from local observation IPC. A four-byte big-endian
body length precedes the body, whose entire size, including context, is at most
65,536 bytes. Required fields appear exactly once in ascending order with
minimal varints. Unknown fields require a version change. Explicit remote-only
trust status and false local-action authority are mandatory, including the
otherwise default-valued false field.

The request carries the exact original journaled `MeshEvidenceMessage`, never a
newly serialized DSSE envelope. Transport sender, original observer, receiver
boot, receiver-local MONOTONIC arrival and the gateway work identity remain
distinct. The work hash uses the existing domain `mesh inbound work exact frame
v1` plus its terminating zero byte, little-endian u64 peer byte length, exact peer
bytes and exact original frame bytes. These gateway facts require an
authenticated local gateway UID; their presence is not authentication.

The receiver independently verifies the original DSSE signature using an
explicit key-ID-to-observer enrollment, validates observation semantics, checks
the payload hash, and checks the work/frame/transport binding. An enrolled key
may be addressed by its BLAKE3-derived ID or its explicit observer alias on this
remote family. The local decoder retains its stricter key-ID contract.

`KMR2` is an 88-byte custody receipt described in the protobuf source. It is
distinct from local `KAR2` admission receipts and from legacy four-zero-byte
transport ACKs. Retained status requires the exact receiver boot, work identity
and BLAKE3 of the complete request body. Wrong/missing/partial/unknown/rejected
receipts do not release gateway custody. The listener checks receipt family
against the actual ingress channel.

## Persistence and recovery

New requests pass signature and source validation before the receiver commits
the complete request bytes. File and directory persistence barriers precede a
retained receipt. An ambiguous write/sync stops new custody confirmation and
keeps the gateway responsible. No accepted remote bytes are reclaimed by this
component. File-system rollback or physical power-loss qualification remains
outside current local test evidence.

The assessor's dedicated private `StateDirectory=kargus-assess`, mode 0700,
persists across service and host restarts. Per-boot files keep archive BOOTTIME
coordinates scoped to their boot. Prior files stay intact. The aggregate logical
archive byte ceiling across boots is the existing mesh spool budget, 16 MiB;
the current file receives the remaining budget. Exhaustion or an unknown,
unsafe, conflicting or unreadable directory state refuses startup/admission
without deleting accepted history. Metadata indexes and scratch are allocated
at initialization, with at most 10,000 records per active boot archive.

An exact retained request may receive `AlreadyRetained` after current enrollment
changes. That is a historical custody statement about immutable bytes, not a
new signature admission, assessment completion, refreshed lifetime or authority.
Changed context or frame bytes under an existing handle cannot acquire such a
receipt. New evidence must satisfy current enrollment.

## Clock and authority boundaries

Gateway arrival uses `CLOCK_MONOTONIC`, matching the existing transport. Its
delivery window is arrival plus the payload's declared duration; it is only a
receiver-local transport retention policy. It does not prove origin freshness.
The receiver samples MONOTONIC for checking that local arrival coordinate and
BOOTTIME for the archive's storage coordinate. Sender timestamps are never
compared with either local coordinate in this custody path.

Received work stays explicitly remote-only historical evidence. The peer branch
does not fall through to local B0 assessment, local proposals or PEP dispatch.
Qualified live remote assessment, the signed cross-host freshness lease, and
cross-boot assessment recovery are still required. This is a deliberately
unfinished dependency in the full repair objective, not a replacement for it.

## Configuration and proof limits

Mesh egress requires an explicit assessor UID. Assessor mesh ingress requires
its separate mesh UID/account, `--mesh-state-dir`, and repeated
`--mesh-evidence-key-file <observer SPIFFE ID>=<public key path>` enrollments.
The unit and environment example show one observer; additional observers need
explicit repeated arguments. Keys are public, exact 32-byte root/service-owned,
non-group/world-writable regular files. No signing seed belongs in Zone 2.

Wire tests pin both implementations to a literal also checked with `protoc`.
Tests cover complete/invalid/partial receipts, authority/type confusion, frame
bounds, exact retained bytes, invalid signature, unknown/changed enrollment,
capacity refusal and process restart. A real Rust-client/C++-daemon test is
explicitly invoked with `KARGUS_ASSESS_BIN` and `--ignored`; a regular Cargo run
reports it as ignored. It observes no authority-socket request. That does not
prove a full Linux service/BPF path or independent target PEP effect denial.

Wrapping context reduces the maximum representable original mesh-frame size.
With an assessor destination configured, the authenticated admission owner now
preflights the exact body size using the observer selected by signature
verification, before committing ownership or replay state. Over-limit input is
rejected with the frame-ceiling status and an assessor-body diagnostic. Relay-only
configurations retain the original mesh-family ceiling.

Older accepted over-limit records remain Pending in the authoritative journal.
Recovery classifies them as `held_for_assessor_contract`, keeps their original
bytes and ownership, and leaves them outside the runnable FIFO. Fresh,
representable work can proceed. The separate boot-proof hold count remains
accurate. A future compatible reader/operator migration must resolve these held
records; there is no implicit truncation, eviction or false downstream receipt.
The full repair goal and release qualification remain open.
