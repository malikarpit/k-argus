# K-ARGUS Opaque-Box E2E Test Suite (`TEST_READY.md`)

**Status:** Complete & Verified (M2 Alignment Checked)  
**Location:** `Display_unit/app/tests/e2e/`  
**Boundary:** Strictly opaque-box — **0** imports from `app/src/` anywhere in `app/tests/e2e/`; interacts solely via HTTP (`/api/v1/inspection`, `/display/v1/*`), hash routes (`#/...`), rendered DOM/ARIA/SVG/CSS in headless Chrome CDP, `display-envelope.schema.json`, pinned verification artifacts, and CLI subprocesses (`npm run check`, `npm test`, `shasum`, `tools/verify_project.py`, `tools/p13_recorder`, `verify_artifacts.py`).

---

## 1. File Inventory (`9,431` lines across `11` `.mjs` modules + `TEST_READY.md`)

| File | Lines | Role |
|---|---:|---|
| `run.mjs` | 355 | CLI test runner (`--tier`, `--mode`, `--feature`, `--filter`, `--list`, `--json`, `--fail-fast`) |
| `lib/cdp.mjs` | 576 | Zero-dependency Node 20+ WebSocket CDP client (`KARGUS_E2E_TMP` isolated profiles, clean listener/timer teardown, `Enter` `\r`, AXTree, device/media emulation) |
| `lib/server.mjs` | 391 | Dual ephemeral server harness (`startRealServe()` via `serve.mjs` `PORT=0`, `startMockCollector()` on `127.0.0.1:0` with HTTP/SSE support, `previewFileUrl()`) |
| `lib/browser.mjs` | 274 | Page lifecycle (`BrowserPool`), normalized-base `openHash`, `click`, `keyboardActivate`, `fillInput`, `selectValue`, `assertNoConsoleErrors`, `assertLocalRequestsOnly` |
| `lib/oracles.mjs` | 603 | Zero-`src/`-import independent oracles (`validateDisplayEnvelope`, inspection/envelope builders, WCAG 2.2 AA contrast, `320px` overflow, sticky-focus visibility, `prefers-reduced-motion`, AXTree `role="status"` live-region check, pinned D06/D07/D12/D17/D25/D26/ARM64 loaders, CSV formula-safety & secret-exclusion assertions) |
| `suites/tier1-f01-f11.mjs` | 1,500 | Tier 1 Category-Partition tests for Features `F01`–`F11` (`55` tests: `T1-F01-01`..`T1-F11-05`) |
| `suites/tier1-f12-f22.mjs` | 1,497 | Tier 1 Category-Partition tests for Features `F12`–`F22` (`55` tests: `T1-F12-01`..`T1-F22-05`) |
| `suites/tier2-f01-f11.mjs` | 1,521 | Tier 2 Boundary, Corner & Negative/Fault-Injection tests for `F01`–`F11` (`55` tests: `T2-F01-01`..`T2-F11-05`) |
| `suites/tier2-f12-f22.mjs` | 1,513 | Tier 2 Boundary, Corner & Negative/Fault-Injection tests for `F12`–`F22` (`55` tests: `T2-F12-01`..`T2-F22-05`) |
| `suites/tier3-pairwise.mjs` | 693 | Tier 3 Cross-Feature Pairwise Combinatorial tests (`24` tests: `T3-01`..`T3-24`) |
| `suites/tier4-scenarios.mjs` | 508 | Tier 4 Real-World Operator (`T4-O01`..`T4-O06`) & Auditor (`T4-A01`..`T4-A06`) workflows across `1440px`/`1024px`/`736px`/`320px`, light/dark, keyboard-only, focus restoration, WCAG AA contrast, `role="status"`, `prefers-reduced-motion` (`12` tests) |
| `TEST_READY.md` | — | This readiness report and baseline matrix summary |

---

## 2. Test Counts by Tier & Feature (`256` Total `>= 253` Required)

| Tier | Description | Count | Required Min |
|---|---|---:|---:|
| **Tier 1** | Feature Coverage (`F01`–`F22` × 5) | **110** | 110 |
| **Tier 2** | Boundary / Negative / Fault Injection (`F01`–`F22` × 5) | **110** | 110 |
| **Tier 3** | Cross-Feature Pairwise Combinations (`T3-01`..`T3-24`) | **24** | 22 |
| **Tier 4** | Real-World Operator (`O-01..O-06`) & Auditor (`A-01..A-06`) Scenarios | **12** | 11 |
| **Total** | **All 4 Tiers (`22` Features `F01`–`F22`)** | **256** | **253** |

---

## 3. CLI Invocation

```bash
# List all 256 tests and counts without executing
node --experimental-websocket Display_unit/app/tests/e2e/run.mjs --list --json

# Run full 256-test suite
node --experimental-websocket Display_unit/app/tests/e2e/run.mjs --tier=all

# Filter by tier, execution mode, feature(s), or substring
node --experimental-websocket Display_unit/app/tests/e2e/run.mjs --tier=1 --feature=F01,F02,F03,F08
node --experimental-websocket Display_unit/app/tests/e2e/run.mjs --tier=2 --mode=http
node --experimental-websocket Display_unit/app/tests/e2e/run.mjs --tier=4 --filter=T4-O01 --json
```

---

## 4. Verification & Post-M1 Baseline Run Results

### 4.1 Static & Opaque-Box Hygiene Checks (All Passed)
- `node --check` on all `11` `.mjs` files under `app/tests/e2e/`: **PASS (exit 0)**
- Zero `app/src/` imports (`grep -rn -E "from ['\"].*src/|import\(['\"].*src/" app/tests/e2e/`): **PASS (0 matches)**
- Port isolation: `startRealServe()` spawns `serve.mjs` with `PORT=0` on `127.0.0.1` and `startMockCollector()` binds `127.0.0.1:0` (zero `:4173` conflict).
- Chrome profile teardown: `lib/cdp.mjs` isolates profiles under `KARGUS_E2E_TMP || os.tmpdir()`, removes signal/exit listeners in `Browser.close()`, clears `goto` timers, and deletes temporary profile directories.

### 4.2 Full 256-Test Baseline Run (`run.mjs --tier=all`, Post-M1)
- **Total:** `256` | **Passed:** `153` | **Failed:** `103` | **Duration:** `179,810 ms` (`~180s`)
- **By Tier:**
  - `T1`: `65 / 110`
  - `T2`: `74 / 110`
  - `T3`: `9 / 24`
  - `T4`: `5 / 12`
- **By Feature:**
  - `F01`: `10/11` (`T1-F01-02` fails on `SHA256SUMS.txt` M5 sealing deferral)
  - `F02`: `10/10`
  - `F03`: `11/11`
  - `F04`: `9/10` (`T2-F04-04` leading-zero `'01'` strictness check)
  - `F05`: `7/10` (M2/M3 `#/lineage` and M4 `/display/v1/*` `prop-` guard)
  - `F06`: `10/12` (`T1-F06-03` & `T4-A01`/`T3-01` lens/route parity across remaining M2 items)
  - `F07`: `9/11` (`T1-F07-05`/`T2-F07-03` D12/D07/ARM64 UTC wording + `T3-14`)
  - `F08`: `11/11`
  - `F09`: `12/12`
  - `F10`: `7/13` (M2 Companion 5-panel node composition parity: coverage link, omitted peer count)
  - `F11`: `6/10` (M2 Companion 5-boundary transfer & lens parity)
  - `F12`: `7/11` (M2 dual time-scale toggle)
  - `F13`: `9/11` (M2 CSS `--surface` `#f5f7fa`/`#111a29` consolidation in `replay.css` vs `#f9f9f8`/`#0b0b0b`)
  - `F14`: `9/13` (M2/M4 `commit-unknown-effect` & `changed-incarnation` negative cases)
  - `F15`: `0/14` (M3 `#/compare` Scope Comparison & Contradictions not yet implemented)
  - `F16`: `1/12` (M3 `#/drift` Quality & Drift Panel not yet implemented)
  - `F17`: `0/11` (M3 `#/lineage` Lineage & Dependency Exploration not yet implemented)
  - `F18`: `0/13` (M3 `#/mesh-cost` Directional Mesh Cost not yet implemented)
  - `F19`: `1/13` (M3 `#/handoff` Investigation Handoff & Formula-Safe Export not yet implemented)
  - `F20`: `10/13` (M4 `/display/v1/*` bounded collection & SSE `export_lag` integration)
  - `F21`: `3/13` (M4 `/display/v1/*` read-model, RBAC, session expiry & SSE `resync_required` integration)
  - `F22`: `11/11`

### 4.3 M2 Alignment Check (`run.mjs --tier=1,2 --feature=F09,F10,F11,F12,F13,F22`)
- **Tier 1 (`F09,F10,F11,F12,F13,F22`):** **30 / 30 Passed** (`F09: 5/5`, `F10: 5/5`, `F11: 5/5`, `F12: 5/5`, `F13: 5/5`, `F22: 5/5`; `22,106 ms`)
- **Tier 2 (`F09,F10,F11,F12,F13,F22`):** **29 / 30 Passed** (`F09: 5/5`, `F10: 5/5`, `F11: 5/5`, `F12: 4/5`, `F13: 5/5`, `F22: 5/5`; `11,790 ms`)
- **Aligned E2E assertions against M2 DOM:**
  - `T1-F10-02` / `T2-F10-04`: target `#node-peer-context` and reconcile `5` neighbor rows + `11 non-adjacent peer links omitted` (`16` total links).
  - `T1-F10-03`: matches M2's `7 local · 0 in · 1 out` (`8` rows) on `#/replay/node/node-03` Step 9/9.
  - `T2-F10-03`: asserts `Host Boot UUID` (`Unavailable in fixture`) alongside `Cgroup UUID` and `Mount Namespace`.
  - `T1-F11-02..05` / `T1-F12-03`: verify node-local boundary transitions (`#node-transfers .flow-table`) and `.pipeline` (`O1 record`, `O3 claim`, `ZONE 0 / O0`) on `#/replay/node/node-03`, while verifying mesh deliveries (`Zone 1 → Zone 1`) and 5-lane timeline on `#/replay`.
  - `T2-F12-01` (remaining fail): cleanly checks `[M4 F12/DISPLAY-T06]` `/display/v1/*` runtime clock-domain query and cross-clock `TIMELINE_SCALE` prohibition.
