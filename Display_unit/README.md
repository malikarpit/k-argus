# K-ARGUS Operator Workbench — source-code handover

**Prepared:** 13 November 2026  
**Package:** Editable visual reconstruction + standalone offline preview + test suite  
**Status:** Read-only local system inspection, recorded native evidence, a linked demo workspace, and synthetic replay.

## Operator console · 20 November 2026

The console opens on **Overview**. Use **Analytics**, **Workloads & nodes**, **Evidence**, **Assessments**, **Decisions & recovery**, or **Coverage & health** in the left navigation or phone workspace selector. Search by record or run ID, sort by a column, and open a row for its capture. A case’s **Operator handoff** supplies a copyable local summary with its run ID, observation and packet fingerprint. A saved case or node URL reopens that retained record.

Overview compares the two recorded fleet runs. Select a bar to open that node’s burst capture, or expand the counts to compare its nominal and burst receipts. The actuation panel displays a [D17/M1 Linux measurement](../docs/project-state/demo-phase-2-2026-11-02/execution/D17-M1/coordinator-final-live-closeout-1/REPORT.md) alongside its stage budget. Service accounting shows systemd memory charges and cumulative CPU time when the local collector has sampled the guest.

**Analytics** opens **Local telemetry** at `#/analytics/live`. Its guest CPU, memory and per-interface traffic and drop counters come from Linux procfs. Two comparable samples from the same boot are required for rates. Network counters cover all guest applications. The observer panel uses a bounded numeric snapshot matched to the running stock service’s PID and systemd invocation. It displays received, validated and rejected records, queue drops, local egress failures and a kernel drop lower bound. The collector omits missing or expired snapshots. Independent counters can advance during sampling.

Select **Synthetic examples** for seven views from the [static reference](../docs/architecture-gap-and-evolution/display-layer/prototype/index.html). The node selector filters both directions of peer traffic. The forensic timeline exposes eight milestones. The example deep links, including `#/analytics/health`, also work in the offline console.

### Demo workspace

From Overview select **Open demo**. Follow the thumbnail worker scenario through workload identity, evidence custody, assessment, target decision, and recovery. The same operator navigation exposes ten sample nodes, service and endpoint readings, delivery counts, and timing. The **Demo data** strip identifies the source on every page.

Open a node or evidence checkpoint to inspect its record. You can bookmark a detail, such as `#/demo/evidence/receipt`. **Share demo investigation** in Decisions & recovery supplies a copyable summary with its demo label. **Exit demo** returns to the corresponding console workspace. On a locally served console, Linux polling resumes on workspaces that use the collector.


The local collector reads the host Lima inventory and samples systemd and bounded Linux kernel counters inside the existing repository-local `kargus-demo` guest when it is running. The view reports stopped guests, source failures, expired samples, failed and missing units, service restarts, and available CPU and memory readings. The inspector lists security data it cannot yet observe. See [live scope, source contracts, and verification](docs/VERIFICATION.md).

**Coverage & health** has seven inspection categories. Infrastructure shows the guest and service inventory. Fleet & mesh, Incidents, Kernel sensors, Policy drift, Enforcement, and Evidence ledger show the corresponding service readings, missing security feeds, and a related recorded case with its source label.

On a laptop, choose a workspace in the left rail or open a visibility gap and follow its inspection link. **Kernel sensors** reports whether the guest kernel lists the BPF security module when that information is readable. Hook attachment and event loss have separate fields. **Recorded evidence** offers a side-by-side case context, a refusal/recovery comparison, and a return to the originating inspection workspace.

The stock `kargus-obs.service` enables its numeric snapshot with `KARGUS_OBS_DISPLAY_METRICS=1`. The observer replaces `/run/kargus-obs-metrics/display-metrics.json` every two seconds. The local collector checks directory and file ownership, Linux boot time, service PID and invocation. An older installation continues to supply whichever guest measurements are available. The console’s refresh operation is read-only. CPU accounting follows the [Linux procfs documentation](https://www.kernel.org/doc/html/latest/filesystems/proc.html). Device counts follow the [Linux network statistics documentation](https://docs.kernel.org/networking/statistics.html).

After a collector response, select **Inspect reading history**, choose a timestamp, and switch workspaces to inspect the same sample. **Return to live** restores the current collector state. History holds up to 60 distinct readings in browser memory and clears on page reload. The standalone file can show the recorded cases and synthetic replay. Session history requires the locally served collector.

The laptop layout keeps **Console**, **Recorded evidence**, and **Synthetic replay** in the same positions. Inside replay, the workspace has its own **Dashboard**, **Operations console**, **Investigation**, and **Focus** controls. Check laptop layouts at 1280 × 720, 1366 × 768, and 1440 × 900.

**Synthetic replay** opens the Cell 07 topology, node cutaway, and investigation clock. **Open issues** opens the supporting list in the **Operations console**.

- Filter Issues, Data paths, Evidence, Actions, Endpoints, and Resources by node or record text. Issue rows inspect their source. Timed records open their own receipt and can take you to the matching replay step.
- **Recorded evidence** opens the two D26/M1 Linux cases and the D07/M3 fleet capture. Inspect a case from the target, workload, or audit perspective. In **Fleet delivery**, select a node and switch between **Burst** and **Nominal** to compare its signed observations and assessor receipts.
- Use **Run trace** to play from the beginning or **Investigation** to open the selected step. The clock, stage, audit, and outcome follow the same replay cursor. The veto branch ends at the refusal. Closing the trace returns to the workspace you started from.
- On mobile, select a node from the graph or the **Inspect node** picker. Escape closes the inspector and restores focus to the opening control.

The screenshots included with the original handover are historical. [Verification details](docs/VERIFICATION.md)

> **Important provenance:** This is **not** a byte-for-byte export of the previously deployed ChatGPT Sites application. The original Sites source repository was not accessible through the tools available for this handover. The application here is a new, editable **functional reconstruction** based on the workbench design, behavior, screenshot, and constraints established in the project. See `docs/ORIGINAL_SOURCE_RECOVERY.md` for the exact source recovery path. Do not use this reconstruction to infer what lines of code are deployed on the original private Site.

## Offline review

Open **`ONE_CLICK_PREVIEW.html`** in a modern browser. It's a self-contained, static offline preview with HTML/CSS/JavaScript bundled together. It does not require npm or an internet connection. Use **Open demo** from Overview or select Recorded evidence or Synthetic replay in the header.

## Run the live console

Use Node.js 20+ and the installed Lima CLI on the Mac that hosts the existing demo VM. From this bundle in the repository, run

```bash
cd app
npm run dev
```

Open **http://127.0.0.1:4173** in your browser.

No `npm install` is required: the handover has **zero third-party runtime or build dependencies**. The local server binds only to loopback (`127.0.0.1`). It follows the guest lifecycle. Stop the console server with `Ctrl+C`.

Tests and source validation:

```bash
cd app
npm run check
```

Regenerate the standalone file after edits:

```bash
cd app
npm run preview
```

## Package contents

| Path | Purpose |
|---|---|
| `ONE_CLICK_PREVIEW.html` | Portable no-install preview; generated from the editable source |
| `app/index.html` | Modular application entry |
| `app/src/fixtures.js` | Clearly synthetic 10-node, 5,000-node aggregate, trace and assurance sample data |
| `app/src/state.js` | Navigation, interaction, trace controls and state machine |
| `app/src/lifecycle.js` | Time-aware capability / admission / kernel status |
| `app/src/graph.js` | SVG peer topology, four expansion mechanisms and node-internals view |
| `app/src/trace.js` | Animated evidence relay and local trust-boundary trace theater |
| `app/src/operations.js` | Fleet, region and peacetime assurance views |
| `app/scripts/inspection.mjs` | Reads Lima lifecycle and allowlisted systemd properties |
| `app/src/live.js` | Console shell, local source coverage, service readings and forensic samples |
| `app/src/destinations.js` and `app/src/routes.js` | Searchable retained investigations and bounded case, workspace and node links |
| `app/src/demo-data.js` and `app/src/demo-workspace.js` | Simulated scenario and read-only demo views in the operator workbench |
| `app/src/console.js` | Shared cell health and scoped operations record views |
| `app/src/recorded-evidence.js` | Generated allowlisted display fields from pinned native evidence, including D06/M3 hook observations and D07/M3 delivery counts |
| `app/scripts/prepare-recorded.mjs` | Builds the local projection after checking the source hashes and their acceptance receipts |
| `app/src/inspector.js` | Contextual identity, evidence limits and action audit |
| `app/src/timeline.js` and `app/src/replay-flow.js` | Shared cursor, signal lanes, modeled transfer counts and explicit checkpoint relationships |
| `app/src/views.js` | Header, status, left rail, layout composition |
| `app/styles/` | Palette tokens, responsive layout, graph styling and motion |
| `app/tests/` | Node built-in tests (no test dependencies) |
| `app/fixtures/display-envelope.example.json` | Example shaped like the *proposed* K-mesh display-envelope v1 contract |
| `docs/` | Architecture, integration path, recovery plan and verification notes |
| `reference/` | Screenshot of previously deployed visual design (not of this reconstruction) |

## Demonstrated interactions

- Explore the synthetic 5,000-node fleet aggregates, a region, Cell 07, and one node.
- Choose **Aperture**, **Section Cut**, **Deep Dive**, or **Connection Seam**.
- Switch between neutral light and dark themes.
- Click a node or peer link and inspect known versus missing local evidence.
- Open Operations / Assurance: Visibility, Policy Drift, Resources, Crypto Trust.
- Run the synthetic trace with signed-evidence hops and local pipeline stages; pause, step and change speed.
- Compare **ADMITTED** against **VETO**: local PEP veto prevents kernel commit and effect claims.
- Jump to event timestamps; capability status is derived from the selected clock, not retroactively assumed.
- Open the inspector on narrow screens; keyboard focus and reduced-motion fallbacks are included.

## What's deliberately *not* included

- Live eBPF event ingestion, DSSE key access, C++ assessor IPC, peer transport, or privileged PEP commands.
- Any direct connection from the browser to kernel maps, key material, UDS actuator sockets, or production logs.
- A real 5,000-node topology data source; the fleet figures are synthetic aggregates.
- An exact source export of the separately hosted Sites Version 6.
- A production-grade authorization layer, RBAC, or verified data-contract adapter.
- Formal accessibility, security, performance or cross-browser certification.

## Source-of-truth rule

In **Synthetic replay**, the colored lanes share a cursor with the mesh and each node’s component handoffs. Use **Deliveries** on the map to open the directional inventory, or **Inspect components** to see a node’s local, inbound and outbound records. Two modeled deliveries carry the same envelope. Wire bytes and throughput are unavailable in this fixture.

The **Recorded evidence library** and **Recorded node data** buttons are available from Console and Recorded evidence. Use node data to compare the D07/M3 nominal and burst counts and open the D06/M3 hook observations. The observation table shows the expected, signed and matched counts with SHA-256 event references. These are distinct retained captures linked for navigation by logical node label. Console also links directly to service readings, kernel sensors, local mesh receipts and the separately labeled replay node.

Use **Find** (Ctrl+K or Command+K) to open a workspace, retained capture, or replay node from any source tab. The finder indexes navigation labels rather than evidence payloads. The Recorded evidence library has its own filter and keeps the linked captures visible when the filter is clear.

**Keep `app/src` and `app/styles` as the editable source.** `ONE_CLICK_PREVIEW.html` is a generated convenience copy. The original private Site is still a different deployment and will not update when this ZIP is edited.

The operator workbench ships the generated recorded projection. Regenerating it from the repository requires the [accepted D26/M1 export](../docs/project-state/demo-phase-2-2026-11-02/execution/D26-M1/coordinator-closeout-1/REPORT.md) and [D07/M3 independent verification](../docs/project-state/demo-phase-2-2026-11-02/execution/D07-M3/coordinator-closeout-1/independent-verification.json). The browser uses the projection and keeps the raw source and original verification evidence in the repository.

See `docs/HANDOVER_STATUS.md`, `docs/ARCHITECTURE.md`, `docs/INTEGRATION_PLAN.md`, `docs/VERIFICATION.md`, `docs/CODEX_HANDOFF.md` and `docs/ORIGINAL_SOURCE_RECOVERY.md` before integrating into K-mesh.
