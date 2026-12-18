# K-ARGUS Visual Operator Console (`Display_unit`)

**Zero-dependency, strictly read-only forensic workbench and live local telemetry console for the K-ARGUS four-zone runtime security mesh.**

**[Launch Live Console → malikarpit.github.io/k-argus/console/](https://malikarpit.github.io/k-argus/console/)** &nbsp;&bull;&nbsp; **[Interactive Architecture Lab → malikarpit.github.io/k-argus/](https://malikarpit.github.io/k-argus/)**

---

<table>
  <tr>
    <td width="50%">
      <img src="dashboard_dark.png" alt="K-ARGUS Operator Console dark mode showing Cell-07 cryptographic peering topology" />
      <p align="center"><sub><b>Dark Mode</b> — Cell-07 cryptographic peering &amp; forensic timeline</sub></p>
    </td>
    <td width="50%">
      <img src="trace_theater_light.png" alt="K-ARGUS Trace Theater light mode showing signed evidence hops across trust zones" />
      <p align="center"><sub><b>Trace Theater (Light Mode)</b> — Step-by-step O1 → O6 handoff &amp; PEP veto replay</sub></p>
    </td>
  </tr>
</table>

---

## Core Capabilities

- **Zero External Dependencies:** Pure modular ES modules, CSS custom properties, and SVG—no `npm install`, no bundler, no telemetry beacons, and zero network calls in offline mode.
- **Strictly Read-Only Security Boundary:** Holds zero signing keys, zero kernel/BPF map handles, and zero actuation sockets. All views distinguish **Live Local Collector**, **Recorded Native Evidence**, **Demo Workspace**, and **Synthetic Replay** explicitly.
- **Four Non-Interchangeable Graph Lenses:** Inspect **Peering** (authenticated logical mesh), **Workload** (source-local attempts), **Evidence** (DSSE provenance & relay hops), and **Authority** (proposals, leased capabilities, PEP admission/veto, and audit receipts).
- **Interactive Cutaways & Trace Theater:** Switch between **Aperture**, **Section Cut**, **Deep Dive**, and **Connection Seam** node views, scrub the shared 6-minute investigation clock, and compare **ADMITTED** vs. **PEP VETO** paths.
- **Local Linux Guest Collector:** When served locally alongside a running Linux guest, reads allowlisted systemd unit properties, `/sys/kernel/security/lsm`, procfs CPU/memory/network rates, and bounded `kargus-obs` numeric snapshots (`/run/kargus-obs-metrics/display-metrics.json`) over loopback `127.0.0.1` only.

---

## Quick Start

### 1. Instant Offline Preview (No Server Required)
Open [`ONE_CLICK_PREVIEW.html`](ONE_CLICK_PREVIEW.html) directly in any modern browser, or visit **[malikarpit.github.io/k-argus/console/](https://malikarpit.github.io/k-argus/console/)**.

### 2. Local Loopback Server (Node.js 20+)
```bash
cd Display_unit/app
npm run dev
# Open http://127.0.0.1:4173
```

### 3. Tests, Integrity Checksums & Standalone Rebuild
```bash
# Run 124+ Node tests and syntax checks across all 90 JS/MJS modules
cd Display_unit/app && npm run check

# Run backend collector & API tests (31 pytest tests)
pytest Display_unit/backend/tests

# Verify SHA-256 asset integrity
(cd Display_unit && shasum -a 256 -c SHA256SUMS.txt)

# Regenerate ONE_CLICK_PREVIEW.html after editing app/src or app/styles
cd Display_unit/app && npm run preview
```

---

## Architecture & Directory Layout

| Path | Responsibility |
| :--- | :--- |
| [`ONE_CLICK_PREVIEW.html`](ONE_CLICK_PREVIEW.html) | Self-contained offline bundle generated from `app/src/` and `app/styles/` |
| [`app/index.html`](app/index.html) & `app/src/` | Modular frontend: state machine (`state.js`), topology graph (`graph.js`), trace theater (`trace.js`), lifecycle clock (`lifecycle.js`), inspector (`inspector.js`), and destination views |
| `app/styles/` | Dark/light semantic tokens, responsive layouts, graph styling, and `prefers-reduced-motion` rules |
| `app/scripts/` | Zero-dependency loopback server (`serve.mjs`), read-only collector (`inspection.mjs`, `guest-telemetry.py`), standalone bundler (`build-standalone.mjs`), and check runner (`check.mjs`) |
| `app/tests/` | Built-in `node:test` unit, route, accessibility, and contract suites |
| `backend/` | Local Python backend API and test suite (`backend/tests/`) |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Frontend module graph and four-zone trust-boundary projection model |
| [`docs/CONTRACT_MAPPING.md`](docs/CONTRACT_MAPPING.md) | Read-only display-envelope v1 field taxonomy and anti-false-claim rules |
| [`docs/VERIFICATION.md`](docs/VERIFICATION.md) | Recorded verification scope, collector contracts, and evidence limitations |
| [`SHA256SUMS.txt`](SHA256SUMS.txt) | Verifiable SHA-256 digest manifest enforced in CI |

---

## Explicit Security Non-Goals

By design, `Display_unit` **never** includes:
- Direct eBPF map access, kernel control sockets, DSSE signing keys, or privileged PEP actuation commands.
- Silent promotion of synthetic fixtures or recorded evidence into live operational claims.
- Unbounded queries or hidden truncation without explicit completeness/gap indicators.

Licensed under the [Apache License 2.0](../LICENSE). See [`NOTICE.md`](NOTICE.md) for asset provenance notes.
