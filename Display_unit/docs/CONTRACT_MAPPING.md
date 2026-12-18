# K-ARGUS Display-Envelope v1 Compatibility Notes

`app/fixtures/display-envelope.example.json` is a synthetic structural reference illustrating a proposed read-only `display-envelope` v1 projection for `Display_unit`. It is **not** a compiled Protobuf message, a live observation export, or a production authority wire contract.

## Proposed Envelope Fields & UI Invariants

| Envelope Field | Visual Responsibility | Integration Rule |
| :--- | :--- | :--- |
| `schema_version` | Decoder / compatibility | Reject or visibly mark unsupported versions |
| `mode` | Live / recorded / demo / replay badge | Never silently promote fixture or replay data to live |
| `record_id` | Stable UI identity | Scope explicitly; never join records on naked PID |
| `source.{node_id,component,generation,clock_domain}` | Source identity & timeline | Retain boot/generation; honor distinct clock domains |
| `source_time_ns`, `sampled_at`, `received_at` | Clock alignment & freshness | Preserve origin, receive, and uncertainty; never invent global sync |
| `availability` | Source support status | Keep wire, internal, proposed, and unavailable visibly distinct |
| `origin` | Claim provenance | Separate configured, observed, derived, and inferred values |
| `quality` | Freshness & telemetry gaps | Keep unavailable, redacted, disconnected, partial, and failed states explicit |
| `complete`, `hidden_count_decimal`, `cursor` | Bounded pagination | Surface truncation and hidden counts; never treat an empty page as all-clear |
| `correlation.*` | `O1`–`O6` pipeline links | Disable unknown joins rather than guessing relationships |
| `summary.{kind,title,status,...}` | Compact cards & inspector | Labels must match the exact producing contract |

## Wire Taxonomy & Anti-False-Claim Rules

| UI Object | Authoritative Source | False Claim Explicitly Rejected |
| :--- | :--- | :--- |
| **Process lineage** | Source-local observation & 5-tuple anchor | Remote peer evidence proving local parent/child ancestry |
| **Socket attempt** | Source-local LSM hook evidence | `connect()` implying an established session or transferred bytes |
| **Evidence relay** | DSSE envelope & peer receipt | Signed message implying execution authorization |
| **Action proposal** | Zone 2 (`kargus-assess`) proposal `O4` | Proposal implying policy approval |
| **Capability issuance** | Zone 3A (`kargus-auth`) signed token `O5` | Issuance implying admission on target |
| **Local decision** | Zone 3E (`kargus-pep`) audit `O6` | Admission implying kernel commit succeeded |
| **Kernel commit** | Verified target actuation receipt | Commit implying independent downstream effect |
| **Effect observation** | Independent oracle / post-state check | Absence of alerts implying containment worked |

## Planned Read-Only Adapter Sketch

```text
readonlyExporter.query({ mode, scope, cursor, limit, until })
  -> validated sanitized display-envelope v1
  -> mapper preserving quality, provenance, and clock domains
  -> bounded view models for fleet, node, edge, trace, and evidence inspector
```

Any concrete query transport, pagination limits, and authentication bindings remain governed by the K-ARGUS protocol contracts under [`../../proto/kargus/v1/`](../../proto/kargus/v1/) and [`../../docs/reference/protocols.md`](../../docs/reference/protocols.md).
