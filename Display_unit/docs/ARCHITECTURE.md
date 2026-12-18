# Frontend Architecture & K-ARGUS Security Boundaries

## Visual Modules

```text
app/src/main.js             DOM boot, action event delegation, playback scheduler
   ├── state.js             Single immutable app state; pure transition(state, action)
   ├── views.js             Workbench layout, light/dark themes, navigation
   │     ├── graph.js       10-node mesh schematic, 4 cutaway lenses, node internals
   │     ├── trace.js       Typed evidence relay and local trust-boundary trace theater
   │     ├── operations.js  Fleet, region, and peacetime assurance records
   │     ├── inspector.js   Selected entity, provenance limits, time-filtered audit
   │     └── timeline.js    Shared forensic clock and event jumps
   ├── lifecycle.js         Time-aware capability / admission / veto / commit state
   ├── fixtures.js          Clearly labeled synthetic replay dataset
   ├── inspection-contract.js  Fixed service scope, typed snapshot & freshness checks
   └── live.js              Local collector status, service inventory, visibility gaps
```

When served locally via `npm run dev`, the console reads loopback `GET /api/v1/inspection`. The unprivileged collector queries allowlisted systemd properties and reads `/sys/kernel/security/lsm` in parallel when a local Linux guest is running. A complete, parseable list yields a boolean `bpfLsm` membership flag; an unreadable or malformed list yields `unknown`. No credentials, raw journals, actuation controls, or remote endpoints are exposed. Recorded evidence and synthetic replay live in separate, explicitly labeled workspaces, and `ONE_CLICK_PREVIEW.html` disables all network fetches.

## Four-Zone Read-Only Projection Boundary

```text
Zone 0  Linux eBPF LSM / XDP probes (bounded 64B cache-line ring buffer)
   ↓
Zone 1  Rust kargus-obs & kargus-mesh (5-tuple anchor, DSSE Ed25519, SPIFFE mTLS)
   ↓
Zone 2  C++20 kargus-assess (unprivileged causal DAG & zero-authority proposals O4)
   ↓
Zone 3A Rust kargus-auth (independent policy check & leased capability O5)
   ↓
Zone 3E Rust kargus-pep (target-local Phi_admit admission or veto + BLAKE3 audit O6)
   ↓
   ───  Read-Only Sanitized Projection (zero keys, zero actuation sockets)  ───
   ↓
Display_unit Browser Workbench
```

Any production display-layer exporter must remain a separate, least-privilege, unprivileged service exposing **read-only, bounded, redacted** projections only.

### Four Non-Interchangeable Graph Lenses

- **Peering:** Authenticated logical mesh topology (stable node coordinates across lenses).
- **Workload:** Source-local execution/connection attempts—never extrapolated into unverified remote flows.
- **Evidence:** Signed DSSE provenance and bounded evidence relay hops.
- **Authority:** Proposal (`O4`), scoped capability (`O5`), independent target-local PEP admission/veto, and audit receipt (`O6`).

## State & Time Semantics

`state.time` tracks a selected UTC timestamp. `lifecycleAt()` derives the highest supportable action state at that instant without retroactive assumptions. In Trace Theater, `traceStep` models the nine steps of an admitted path; `path='veto'` terminates cleanly at stage 7 (0-index 6) and never renders a kernel commit or effect claim.

## Display Envelope Compatibility

`app/fixtures/display-envelope.example.json` illustrates the proposed read-only `display-envelope` v1 shape documented in [`CONTRACT_MAPPING.md`](CONTRACT_MAPPING.md). It is a synthetic schema reference, not a production authority wire contract.
