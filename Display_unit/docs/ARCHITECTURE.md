# Frontend architecture and K-ARGUS security boundaries

## Visual modules

```text
src/main.js                 DOM boot, action event delegation, playback scheduler
   └── state.js             one app state object; pure transition(state, action)
   └── views.js             workbench layout, themes, navigation
         ├── graph.js       stable fixed synthetic mesh, 4 cutaway patterns, node internals
         ├── trace.js       typed evidence relay and local receipt animation
         ├── operations.js  fleet/region/assurance records
         ├── inspector.js   selected object, provenance limits, time-filtered audit
         └── timeline.js    shared clock and event jumps
   └── lifecycle.js         capability/veto/admitted/committed/effect states at cursor
   └── fixtures.js          Synthetic replay data
   └── inspection-contract.js  Fixed service scope, typed snapshot and freshness checks
   └── live.js              System status, service inventory and visibility gaps
```

The normal console reads the loopback `GET /api/v1/inspection` endpoint. The host reads Lima lifecycle and selected properties from guest systemd. When the guest runs, the same unprivileged collector also reads the fixed guest path `/sys/kernel/security/lsm` in parallel with the systemd query. A complete, parseable list yields a boolean `bpfLsm` membership result. An unreadable or malformed list yields an unknown result. The two queries can fail independently. Earlier version-1 responses without this optional field remain valid. Hook attachment and loss require their own sources. The collector publishes bounded, allowlisted values. No credentials, raw journals, effect controls, or remote endpoints are exposed by the collector. Recorded evidence and replay use bundled data in separate views. The standalone preview has network connections disabled.

## Source / trust boundaries for future real integrations

```text
Linux Z0 eBPF observations
         ↓ (bounded kernel sensor)
Rust Z1 observation broker → DSSE evidence → Z1 authenticated mesh
         ↓                                 (remote observation only)
C++ Z2 assessment / proposal (no actuation rights)
         ↓
Rust Z3A scoped capability issuance
         ↓
Rust Z3E target-local independent admission or veto
         ↓ (only if admitted)
Kernel policy commit → independently recorded effect

       APPROVED SANITIZED READ-ONLY PROJECTION (NOT IMPLEMENTED)
                             ↓
                    Browser workbench
```

The display-layer exporter must be a separate least-privilege, unprivileged service that presents **read-only, bounded, redacted** observations. No private signing keys, agent control endpoints or raw kernel sockets may be exposed through this app.

### Four graph lenses are not interchangeable

- **Peering:** authenticated logical relationship; stable topology in this reconstruction.
- **Workload:** source-local attempt observations, not established network flows.
- **Evidence:** signed data provenance and a bounded, synthetic relay sequence.
- **Authority:** proposal, scoped capability, independent local PEP admission, commit and observed effect.

For production fidelity, different link families should eventually use separate graph semantic types and non-interchangeable tooltips. Current 10-node schematic is strictly illustrative.

## State and timing

`state.time` is a selected sample UTC timestamp. `lifecycleAt()` derives the highest supportable action state at that time. The fixture expires capability authority after 30 seconds, but this sample ends before expiry; the renderer makes no continuous renewal claim. Use source clock domain, uncertainty and provenance when integrating real records.

`traceStep` models the nine steps of one synthetic admitted path; `path='veto'` truncates it at stage 7 (0-index 6) and never renders commit/effect.

## Data / source truth

The existing K-mesh proposed schema is in `docs/architecture-gap-and-evolution/display-layer/display-envelope.schema.json` in the owner's private repository (observed blob SHA `db8a9326c51149a579ae7c784f60004db43300f6` during handover). It is **proposed**, not a production authority wire contract. The compatibility example in `app/fixtures/` is illustrative and is not a negotiated adapter contract.
