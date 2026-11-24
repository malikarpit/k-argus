# K-mesh display-envelope compatibility notes

The private K-mesh repository exposes a **proposed**, non-authoritative, read-only display envelope schema under `docs/architecture-gap-and-evolution/display-layer/display-envelope.schema.json`, observed blob SHA `db8a9326c51149a579ae7c784f60004db43300f6`.

The `app/fixtures/display-envelope.example.json` file is a synthetic shape example. It is **not a compiled Protobuf message, not an exported live observation, and not proof of validated schema negotiation**.

| Proposed envelope field | Visual responsibility | Rule before integration |
|---|---|---|
| `schema_version` | Decoder/compatibility | Reject or visibly mark unsupported versions |
| `mode` | Synthetic/replay/live badge | Never silently promote fixture or replay to live |
| `record_id` | Stable UI identity | Scope adequately; do not join on naked PID |
| `source.{node_id,component,generation,clock_domain}` | Source identity and timeline | Retain boot/generation; honor distinct clock domains |
| `source_time_ns`, `sampled_at`, `received_at` | Clock alignment and freshness | Preserve origin, receive and uncertainty; no inferred synchronized ordering |
| `availability` | Source support | Wire/internal/proposed/unavailable are not equal |
| `origin` | Claim provenance | Configured, observed, derived and inferred must remain distinct |
| `quality` | Known good/stale/gap states | Keep unavailable, redacted, disconnected, partial, query failed, etc. visibly distinct |
| `complete`, `hidden_count_decimal`, `cursor` | Pagination, bounded counts | Show truncation and hidden counts; never assume complete from an empty page |
| `correlation.*` | O0 kernel observation, O1 local record, O2 signed evidence, O3 assessment, O4 proposal, O5 capability and O6 result | Unknown joins must be disabled rather than guessed |
| `summary.{kind,title,status,...}` | Compact cards and inspector | Labels must reflect the actual producing contract |

## Wire taxonomy and UI semantics

| UI object | Authoritative source sought | Example false claim to reject |
|---|---|---|
| Process lineage | Source-local observation and canonical process anchor | Remote peer evidence proving local parent/child process link |
| Socket attempt | Source-local hook evidence | `connect()` implies established connection or transferred bytes |
| Evidence relay | DSSE object and peer receipt | Signed message means authorized action |
| Action proposal | Zone 2 assessment | Proposal means policy approval |
| Capability issuance | Zone 3A signed capability | Issuance means admitted on target |
| Local decision | Zone 3E audit | Admitted implies committed |
| Kernel commit | Verified target write receipt | Commit implies independent effect observed |
| Effect observation | Separate effect/oracle record | No alerts means enforcement was effective |

## Data adapter plan (not implemented)

```
readonlyExporter.query({mode,scope,cursor,limit,until})
    -> validated sanitized display-envelope v1 or later
    -> mapper with quality + provenance + clock-domain preservation
    -> bounded view models for fleet, node, edge, trace and evidence inspector
```

Any actual query API, transport binding, limits and authentication must be reviewed in the K-mesh repository; the signature above is a **design sketch**, not a deployed endpoint or promise.
