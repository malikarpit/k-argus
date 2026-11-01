# Mesh replay incarnation recovery

Work: OI-01, ENG-04-B04 and ENG-06-B03/B04; `REQ-EVID-002/003`,
`INV-E02/E06/E07`. Owner: `kargus-mesh` receiving boundary. This is a local
persistence contract, not a new peer wire protocol or an authority grant.

Status: implementation in progress. The old audit and captured failures remain
historical evidence; this document does not declare the finding closed.
Component regressions now exercise shared compaction with a held peer, legacy
generation ambiguity, inconsistent old epochs, and partial ownership recovery.
The full migration/fault matrix remains incomplete. These checks do not close
the entire audit finding or qualify Linux operation.

## Required state and ordering

An accepted dot binds `(transport peer, full u64 sender incarnation, sequence,
content digest)`. An incarnation transition and its first dot must be recoverable
as one WAL record. Before that record is durable, any compaction snapshots the
prior committed state. Memory publishes the reset only after the WAL sync.

Sequence windows belong to one incarnation. Signed-content replay fences span
incarnation changes. Their bounded horizon is the most recent `window + 1`
accepted contents per peer, using a monotonically increasing per-peer admission
ordinal, rather than comparing slots from different incarnations. Rejected
input does not advance that ordinal. Overflow refuses before ownership changes.
The current peer bound (64), window (2,048) and WAL ceiling (16 MiB) remain.

## WAL framing and records

The 64-byte `KGMESH01` framing header, generation/checksum and 608-byte record
length remain readable. Records are individually versioned:

- `KGMRCD01`: legacy record; its redundant watermark equals its sequence. It
  carries no incarnation and cannot be treated as an authenticated epoch zero.
- `KGMRCD02`: bytes 528..536 carry the full big-endian sender incarnation,
  bytes 536..544 carry sequence, bytes 544..576 carry content digest. The
  peer/reserved fields retain their v1 layout. Bytes 576..608 are BLAKE3 of
  bytes 0..576. Old readers reject the new record magic.

Complete corrupt or inconsistent records refuse recovery and retain the input.
Only a torn final record suffix can be discarded under the existing uncommitted
append rule. Generational snapshot/WAL replacement retains its existing sync,
rename and directory-sync ordering.

## Snapshot version 2

The v2 snapshot uses magic `KGMSNP02`, numeric version 2 and the existing
64-byte header structure: entry count, generation, payload length and BLAKE3 of
header bytes `0..32` followed by the entry stream. Header binding prevents a
corrupt generation from causing removal of newer WAL admissions. The v1 input
checksum remains interpreted according to its legacy format. Each 600-byte entry contains:

| Bytes | Meaning |
|---|---|
| 0..2 | Big-endian peer byte length |
| 2 | Flags: 0 canonical; 1 held/unknown epoch; 3 held/known epoch |
| 3 | Held source kind (0 for canonical entries) |
| 4..8 | Reserved zero |
| 8..520 | Peer text, padded with zero |
| 520..528 | Current peer incarnation |
| 528..536 | Current-incarnation high watermark |
| 536..544 | Last accepted admission ordinal |
| 544..552 | This replay entry's original incarnation |
| 552..560 | This replay entry's sequence |
| 560..568 | This replay entry's admission ordinal |
| 568..600 | This entry's content digest |

Canonical entries are ordered by peer then ordinal. Each entry reconstructs one content
replay fence. Only entries in the current incarnation and active sequence window
reconstruct slot state. Per-peer metadata must agree, ordinals must be unique
and within their horizon, the last ordinal must be present, and the current
high-watermark dot must exist.

Held entries preserve opaque legacy constraints without asserting a chronology
or permitting new admissions for that peer. Bytes 520..528 and 536..544 are zero;
byte 3 identifies a copied canonical fence (1), v1 snapshot claim (2), or original
WAL commit (3). Bytes 528..536 preserve its original admission ordinal, 1-based
snapshot entry index, or aligned WAL record byte offset respectively. Bytes
544..552 contain the epoch only when flag 2 is set; bytes 552..560 contain the
nonzero sequence; bytes 560..568 are a contiguous per-peer constraint index,
starting at 1, rather than an admission ordinal. Bytes 568..600 retain the
content digest. A peer cannot mix held and canonical entries. Unknown flag bits,
nonzero reserved metadata, invalid sequence/index and malformed bounds refuse
recovery. Proof pruning skips held peers.

Distinct WAL rows attest distinct commits, even when their epoch-less content
and sequence tuples coincide. Reconciliation matches those claims to separate
exact owned frames in their original order; a set-membership check is
insufficient. Copied canonical fences retain their known epoch and ordinal.
V1 snapshot claims cannot establish original epoch/order or prove overlap with
the WAL from an unchecked generation. They remain peer-held pending an
independently bound migration; matching owned content alone cannot remove that
hold. A checksum-bound v2 generation does establish which older WAL is already
covered, so recovery does not duplicate those obligations.

The maximum snapshot count includes the previous canonical snapshot's
`64 * 2,049` entries plus at most `floor((16 MiB - 64) / 608)` opaque WAL
constraints. A held peer cannot append; unrelated compactions carry its existing
constraints forward without growing them. The 600-byte representation derives
its finite bound from both pre-existing input files. This increases the snapshot
ceiling and cold migration memory; aggregate storage, RSS and CPU still require
qualification under ADR-0027. The additional
metadata bytes and bounded in-memory index overhead need resource qualification.
No nominal CPU/RSS or latency PASS follows from this layout.

## Legacy migration and authoritative owned work

Legacy files must remain recoverable without fabricating an epoch. Prefer exact
reauthenticated frames from the ownership journal; structurally bound proof-vault
frames are secondary historical material, not new network authentication. In
particular, DSSE does not sign the auxiliary vault's transport header. V1 input
therefore stays held until exact ownership frames establish the missing epochs;
a vault header cannot make an old epoch admissible. Missing
or ambiguous evidence requires a visible peer-scoped hold, preserving legacy
replay fences and bytes while allowing unrelated peers to proceed. Rejecting
every legacy store or clearing its history is not a finished migration.

The v1 snapshot generation is not checksum-bound. It never authorizes WAL
replacement. Every complete WAL record remains a held constraint until migration,
including records for peers absent from the snapshot; the checksummed WAL header
supplies the working generation. A later v2 compaction preserves these constraints
before replacing the WAL. An inconsistent owned chronology, including epochs
regressed by the old bug, keeps only its peer held; it cannot stop all startup or
be silently promoted to a valid chronology. Such a hold remains an operational
recovery gap, rather than an assertion of automatic repair. Automatic migration
of ambiguous v1 snapshots remains unimplemented; this is an explicit OI-01 gap.

Owned frames must be reconciled in verified original ownership-commit order.
Sorting by transport dot can invent a forward jump that was never admitted;
the ordered journal is also the source for admission ordinals, not a snapshot's
slot order. A certified
older admission is historical owned work, not a new live old-epoch message.
Reconciliation cannot roll the current epoch backward, consume new work capacity
or erase newer fences. Migration must preserve exact ownership identities and
configuration bindings.

## Required acceptance

- Valid signed newer-incarnation reuse of an old sequence survives reopen; an
  older incarnation remains rejected, while a fresh current-epoch control works.
- Ordinary 16 MiB WAL compaction preserves another peer's incarnation and
  cross-incarnation content replay fences, without depending on proof-vault I/O.
- Snapshot and WAL corruption, torn appends, crash boundaries, generation
  changes, peer/window bounds and ordinal exhaustion fail closed.
- Legacy complete, partial and missing proof material; authoritative journal
  fallback; peer-scoped holds; unrelated-peer progress; repeatable migration and
  byte preservation are exercised independently.
- Work commitment before replay persistence is reconciled after restart; old
  certified admissions do not become new admissions or duplicate effects.

Native component tests are distinct from Linux/systemd, independent hosts,
target-PEP effects and P12/research qualification.
