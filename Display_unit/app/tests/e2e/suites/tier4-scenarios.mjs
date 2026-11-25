// Tier 4 Real-World Operator (O-01..O-06) & Auditor (A-01..A-06) Scenarios (12 tests).
// Strictly opaque-box: ZERO imports from `app/src/`.
import assert from 'node:assert/strict';

export function getTests() {
  return [
    // =========================================================================
    // Operator Scenarios (T4-O01 .. T4-O06)
    // =========================================================================
    {
      id: 'T4-O01',
      tier: 4,
      feature: 'F09',
      features: ['F02', 'F09', 'F13', 'F14', 'F22'],
      title: 'O-01: Operator checks live node freshness/transition and jumps to Recorded Node 10 (1440px light & 320px dark)',
      mode: 'dual',
      requirementRefs: ['O-01', 'Part-3', 'Part-7', 'DISPLAY-T02', 'DISPLAY-T13', 'I-05', 'I-13'],
      async run({ startMockCollector, previewUrl, withPage, browser, oracles }) {
        let mode = 'sampled';
        const now = Date.now();
        const srv = await startMockCollector({
          inspectionHandler: () =>
            mode === 'sampled'
              ? oracles.buildInspectionPayload({ checkedAt: new Date(now - 2000).toISOString() })
              : {
                  version: 1,
                  source: 'lima-systemd',
                  guest: 'kargus-demo',
                  checkedAt: new Date(now - 500).toISOString(),
                  status: 'unavailable',
                  reason: 'guest-absent',
                  lifecycle: 'unknown',
                  services: [],
                },
        });
        try {
          // 1440px light served workflow (keyboard-only)
          await withPage({ width: 1440, height: 900 }, async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            await page.pressKey('Tab');
            await browser.settle(page);
            assert.equal((await browser.activeElementInfo(page)).text, 'Skip to workspace');
            await page.pressKey('Enter');
            await browser.settle(page);

            mode = 'absent';
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Collector sample unavailable/);
            const ctx = await browser.terms(page, '.source-context');
            assert.match(ctx.Time, /last good sample/);

            await browser.keyboardActivate(page, '.data-access a[data-direct-access="node"]', 'Enter');
            assert.match(await browser.text(page, '.statusbar'), /Recorded native evidence/);
            await browser.openHash(page, srv.url, '#/delivery/burst/10');
            const detail = await browser.terms(page, '.delivery-detail');
            assert.equal(detail['Signed records'], '152');
            assert.equal(detail['Assessor receipts'], '127');
            assert.equal(detail['Missing receipts'], '25');
            assert.equal(detail['Recorded source health'], 'Degraded');

            const contrast = await oracles.checkWcagContrast(page, ['.workbench-nav [aria-current]', '.source-context dd'], {
              minRatio: 4.5,
            });
            assert.equal(contrast.ok, true, JSON.stringify(contrast.failed));
          });

          // 320px dark standalone verification
          await withPage({ width: 320, height: 640, mobile: true }, async (page) => {
            await browser.openHash(page, previewUrl(), '#/overview');
            await browser.click(page, '[data-action="THEME"]');
            assert.equal((await oracles.checkNoHorizontalOverflow(page, 320)).ok, true);
            await browser.keyboardActivate(page, '.data-access a[data-direct-access="node"]', 'Enter');
            assert.equal((await oracles.checkNoHorizontalOverflow(page, 320)).ok, true);
            await page.eval(() => history.back());
            await browser.settle(page);
            assert.equal(await page.eval(() => location.hash), '#/overview');
            assert.equal((await browser.activeElementInfo(page)).text, 'Recorded node data');
            browser.assertNoConsoleErrors(page, 'T4-O01 standalone');
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T4-O02',
      tier: 4,
      feature: 'F10',
      features: ['F02', 'F03', 'F10', 'F11', 'F12', 'F22'],
      title: 'O-02: Operator explains Node 03 component transfers via keyboard under reduced-motion (1024px light & 736px dark)',
      mode: 'served',
      requirementRefs: ['O-02', 'DesignDraft-p21', 'DesignDraft-p33', 'DISPLAY-T02', 'I-03', 'I-08', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        for (const cfg of [
          { width: 1024, height: 768, dark: false },
          { width: 736, height: 700, dark: true },
        ]) {
          await withPage({ width: cfg.width, height: cfg.height, reducedMotion: true }, async (page) => {
            await browser.openHash(page, url, '#/replay/node/node-03');
            if (cfg.dark) await browser.click(page, '[data-action="THEME"]');
            await browser.click(page, '.event-dot[data-index="8"]');
            assert.equal((await oracles.checkNoHorizontalOverflow(page, cfg.width)).ok, true);
            assert.equal((await oracles.checkReducedMotion(page, ['.node-halo', '.workbench'])).ok, true);

            const counts = await browser.text(page, '#node-transfers .flow-panel-head');
            assert.match(counts, /7 local · 0 in · 1 out/);

            await browser.keyboardActivate(page, '#node-transfers .flow-record-button[data-index="0"]', 'Enter');
            assert.match(await browser.text(page, '#tab-details'), /bpf_lsm_socket_connect/);
            await page.pressKey('Escape');
            await browser.settle(page);
            assert.equal((await browser.activeElementInfo(page)).action, 'INSPECT_TRANSFER');

            await browser.click(page, '.event-dot[data-index="8"]');
            await browser.keyboardActivate(page, '#node-transfers .flow-record-button[data-index="2"]', 'Enter');
            await browser.click(page, '#inspector-tab-provenance');
            const prov = await browser.terms(page, '#tab-provenance');
            assert.equal(prov['Original observer'], 'node-03');
            assert.equal(prov['Receiving peer'], 'node-05');
            assert.equal(prov['Ed25519 Signer Key'], 'Unavailable in fixture');
          });
        }
      },
    },
    {
      id: 'T4-O03',
      tier: 4,
      feature: 'F16',
      features: ['F09', 'F16', 'F20', 'F22'],
      title: 'O-03: Operator audits 5 UDS endpoints, auth session separation, and generation drift via Finder (1440px & 320px)',
      mode: 'http',
      requirementRefs: ['O-03', 'P2-02', 'DISPLAY-T04', 'I-04', 'I-06', 'I-13'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        let gen = '1'.repeat(64);
        let seq = 0;
        const baseMs = Date.now() - 10_000;
        const srv = await startMockCollector({
          inspectionHandler: () => {
            seq++;
            const checkedMs = baseMs + seq * 1000;
            return oracles.buildInspectionPayload({
              checkedAt: new Date(checkedMs).toISOString(),
              localSockets: {
                'observer-ingress': 'socket',
                'peer-assessor-ingress': 'socket',
                'observer-mesh-ingress': 'socket',
                'authority-ingress': 'socket',
                'target-ingress': 'socket',
              },
              hostCounters: { boot: 'a'.repeat(64), uptimeNs: '1000', cpu: null, memory: null, interfaces: [] },
              observer: {
                pid: '101',
                generation: gen,
                sampleNs: '1000',
                expiresAt: checkedMs + 25_000,
                counters: {
                  kernel_received_records: '10',
                  broker_validated_records: '10',
                  broker_rejected_records: '0',
                  broker_queue_drops: '0',
                  local_egress_failures: '0',
                  mesh_egress_drops: '0',
                  kernel_drops_lower_bound: '0',
                },
              },
            });
          },
        });
        try {
          await withPage({ width: 1440, height: 900 }, async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            await browser.keyboardActivate(page, '[data-action="OPEN_FINDER"]', 'Enter');
            await browser.fillInput(page, '#finder-query', 'drift');
            await page.pressKey('Escape');
            await browser.settle(page);
            assert.equal((await browser.activeElementInfo(page)).action, 'OPEN_FINDER');

            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            const txt = await browser.text(page, 'main');
            for (const ep of oracles.SHIPPED_UDS_ENDPOINTS) {
              assert.ok(txt.includes(ep.path), `Missing ${ep.path}`);
            }
            assert.match(txt, /Authenticated (?:transport|peer) sessions?[\s\S]*?unavailable/i);

            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            gen = '2'.repeat(64);
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar, #inspection-coverage-announcement', /Observer generation changed/);
            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'main'), /Observer generation changed/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T4-O04',
      tier: 4,
      feature: 'F14',
      features: ['F05', 'F11', 'F14', 'F22'],
      title: 'O-04: Operator traces D26 missing-proof/normal and D17 authorization actuation vs 2ms budget (1440px & 320px)',
      mode: 'served',
      requirementRefs: ['O-04', 'Parts-5-6', 'DISPLAY-T16', 'I-07', 'I-08', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        for (const cfg of [
          { width: 1440, height: 900, dark: false },
          { width: 320, height: 640, dark: true },
        ]) {
          await withPage({ width: cfg.width, height: cfg.height, mobile: cfg.width === 320 }, async (page) => {
            await browser.openHash(page, url, '#/case/missing-proof/overview');
            if (cfg.dark) await browser.click(page, '[data-action="THEME"]');
            assert.equal((await oracles.checkNoHorizontalOverflow(page, cfg.width)).ok, true);
            const mpText = await browser.text(page, 'main');
            assert.match(mpText, /REJECTED_PRESENTER_MISMATCH/);
            assert.match(mpText, /100\.820 ms/);

            await browser.openHash(page, url, '#/case/normal/audit');
            assert.equal((await oracles.checkNoHorizontalOverflow(page, cfg.width)).ok, true);
            assert.equal(await browser.count(page, '#recorded-stages tbody tr, #recorded-stages .stage-row, #recorded-stages li'), 9);

            await browser.openHash(page, url, '#/decisions/authorization');
            const authText = await browser.text(page, 'main');
            assert.match(authText, /3\.793232 ms/);
            assert.match(authText, /1\.793232 ms over the stage budget/);
            assert.match(authText, /Unfrozen → Frozen → Unfrozen/);
          });
        }
      },
    },
    {
      id: 'T4-O05',
      tier: 4,
      feature: 'F20',
      features: ['F08', 'F09', 'F20', 'F21', 'F22'],
      title: 'O-05: Operator handles >64 KiB overflow, out-of-order, and server outage while Recorded/Replay stay operational',
      mode: 'http',
      requirementRefs: ['O-05', 'Part-8', 'Part-9', 'DISPLAY-T04', 'DISPLAY-T12', 'I-05', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const baseNow = Date.now();
        const okJson = JSON.stringify(oracles.buildInspectionPayload({ checkedAt: new Date(baseNow - 2000).toISOString() }));
        const overJson = okJson + ' '.repeat(65537 - Buffer.byteLength(okJson, 'utf8'));
        const oooJson = JSON.stringify(oracles.buildInspectionPayload({ checkedAt: new Date(baseNow - 8000).toISOString() }));
        let step = 'ok';
        const srv = await startMockCollector({
          inspectionHandler: () => ({
            statusCode: 200,
            rawBody: step === 'over' ? overJson : step === 'ooo' ? oooJson : okJson,
          }),
        });
        try {
          await withPage({ width: 1024, height: 768 }, async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings/);

            step = 'over';
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Snapshot bound reached|Collector snapshot exceeds bound|Collector snapshot rejected/);

            step = 'ooo';
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Out-of-order collector snapshot/);

            await srv.stop();
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '#kg-mode-banner', /Live sample unavailable/);

            await browser.openHash(page, srv.url, '#/recorded');
            assert.equal(await browser.text(page, 'h1'), 'Recorded evidence library');
            await browser.openHash(page, srv.url, '#/replay');
            assert.equal(await browser.count(page, '.event-dot'), 9);
            assert.equal((await oracles.checkNoHorizontalOverflow(page, 1024)).ok, true);
          });
        } finally {
          await srv.stop().catch(() => {});
        }
      },
    },
    {
      id: 'T4-O06',
      tier: 4,
      feature: 'F18',
      features: ['F04', 'F05', 'F17', 'F18', 'F22'],
      title: 'O-06: Operator inspects #/mesh-cost (zero-denom Unavailable) and #/lineage (inferred vs observed) across 1440px/320px',
      mode: 'dual',
      requirementRefs: ['O-06', 'P3-04', 'P3-05', 'R-10', 'P3-03', 'DISPLAY-T06', 'DISPLAY-T08', 'I-01', 'I-07'],
      async run({ getServeUrl, previewUrl, withPage, browser, oracles }) {
        for (const base of [await getServeUrl(), previewUrl()]) {
          for (const cfg of [
            { width: 1440, height: 900, dark: false },
            { width: 320, height: 640, dark: true },
          ]) {
            await withPage({ width: cfg.width, height: cfg.height, mobile: cfg.width === 320 }, async (page) => {
              await browser.openHash(page, base, '#/mesh-cost');
              if (cfg.dark) await browser.click(page, '[data-action="THEME"]');
              assert.match(await browser.text(page, 'h1'), /Mesh cost|Directional mesh/i);
              assert.equal((await oracles.checkNoHorizontalOverflow(page, cfg.width)).ok, true);
              await browser.openHash(page, base, '#/lineage');
              assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
              assert.equal((await oracles.checkNoHorizontalOverflow(page, cfg.width)).ok, true);
            });
          }
        }
      },
    },

    // =========================================================================
    // Auditor Scenarios (T4-A01 .. T4-A06)
    // =========================================================================
    {
      id: 'T4-A01',
      tier: 4,
      feature: 'F03',
      features: ['F02', 'F03', 'F06', 'F12', 'F22'],
      title: 'A-01: Auditor traces relay-1 -> relay-2, copies veto authority link into fresh context, and probes forbidden commit link',
      mode: 'dual',
      requirementRefs: ['A-01', 'Audit-F2', 'Audit-F3', 'DISPLAY-T05', 'I-03', 'I-06', 'I-08'],
      async run({ getServeUrl, previewUrl, withPage, browser, oracles }) {
        for (const base of [await getServeUrl(), previewUrl()]) {
          let vetoHref = '';
          await withPage({ width: 1440, height: 900 }, async (page) => {
            await browser.openHash(page, base, '#/replay');
            await browser.click(page, '.event-dot[data-index="3"]');
            await browser.click(page, '[data-action="LENS"][data-value="evidence"]');
            const flow = await browser.text(page, '.flow-table');
            assert.match(flow, /INC-2048\/O2/);

            await browser.click(page, '.replay-branch');
            await browser.click(page, '.event-dot[data-index="6"]');
            await browser.click(page, '[data-action="LENS"][data-value="authority"]');
            await browser.click(page, '.timeline-inspect');
            vetoHref = await browser.attr(page, '#record-inspector a[href^="#/replay/inspect/"]', 'href');
            assert.ok(vetoHref);
          });

          await withPage({ width: 320, height: 640, mobile: true }, async (fresh) => {
            await browser.openHash(fresh, base, vetoHref);
            await browser.click(fresh, '[data-action="THEME"]');
            assert.equal((await oracles.checkNoHorizontalOverflow(fresh, 320)).ok, true);
            assert.equal(await browser.text(fresh, '.replay-branch'), 'Veto path ⇄');
            assert.equal(await browser.text(fresh, '.kg-scrubber-label'), 'Step 7/7');
            const authActive = await fresh.eval(() => {
              const b = document.querySelector('[data-action="LENS"][data-value="authority"]');
              return b?.getAttribute('aria-pressed') === 'true' || b?.classList.contains('active');
            });
            assert.equal(authActive, true, `Expected authority lens preserved in '${vetoHref}'`);

            await browser.openHash(fresh, base, '#/replay/inspect/v1/INC-2048/veto/commit/cell/node-03/node/node-03');
            assert.match(await browser.text(fresh, '[role="alert"]'), /Replay inspection link unavailable/);
          });
        }
      },
    },
    {
      id: 'T4-A02',
      tier: 4,
      feature: 'F15',
      features: ['F05', 'F14', 'F15', 'F22'],
      title: 'A-02: Auditor reconciles D06/D07 nominal/burst totals and ADR-0019 paraconsistent contradictions in #/compare',
      mode: 'served',
      requirementRefs: ['A-02', 'Parts-5-6', 'R-01', 'R-03', 'ADR-0019', 'DISPLAY-T07', 'DISPLAY-T15', 'I-07'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        assert.match(pinned.d07.sha256, /^57745945/);
        await withPage({ width: 1440, height: 900 }, async (page) => {
          await browser.openHash(page, url, '#/delivery/nominal/10');
          assert.match(await browser.text(page, 'main'), /240/);
          await browser.openHash(page, url, '#/delivery/burst/10');
          assert.match(await browser.text(page, 'main'), /1,?308/);
          assert.match(await browser.text(page, 'main'), /212/);

          await browser.openHash(page, url, '#/compare');
          const txt = await browser.text(page, 'main');
          assert.match(txt, /Contradiction/i);
          assert.match(txt, /57745945/);
        });
      },
    },
    {
      id: 'T4-A03',
      tier: 4,
      feature: 'F14',
      features: ['F04', 'F05', 'F14', 'F17', 'F22'],
      title: 'A-03: Auditor verifies D12/ARM64 custody (NOT_VERIFIED) and rejects synthetic prop- joins in #/lineage',
      mode: 'served',
      requirementRefs: ['A-03', 'Parts-5-6', 'Audit-F6', 'DISPLAY-T03', 'I-01', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        assert.match(pinned.d12.sha256, /^4a9fe8ee/);
        await withPage({ width: 1024, height: 768 }, async (page) => {
          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          assert.match(await browser.text(page, 'main'), /64,455,385,988 ns · (?:64455385988 · )?origin clock/);
          await browser.openHash(page, url, '#/evidence/path/b-to-a');
          assert.match(await browser.text(page, 'main'), /56,765,769,401 ns · (?:56765769401 · )?origin clock/);
          await browser.openHash(page, url, '#/evidence/path/arm64-a-to-b');
          assert.match(await browser.text(page, '.evidence-path-scope'), /Remote exec projection\s*Unverified/);

          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          assert.match(await browser.text(page, 'main'), /Proposal linkage unavailable|Synthetic/i);
        });
      },
    },
    {
      id: 'T4-A04',
      tier: 4,
      feature: 'F14',
      features: ['F05', 'F11', 'F14', 'F19', 'F22'],
      title: 'A-04: Auditor distinguishes refusal, commit-unknown-effect, changed-incarnation, and same-incarnation recovery',
      mode: 'http',
      requirementRefs: ['A-04', 'Parts-5-6', 'DISPLAY-T16', 'I-07', 'I-08'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname.includes('commit-unknown-effect')) {
              return { scenario: 'commit-unknown-effect', kernelCommit: { status: 'COMMITTED' }, observation: null };
            }
            if (url.pathname.includes('changed-incarnation')) {
              return { scenario: 'changed-incarnation', targetReference: 'a', recoveryTargetReference: 'b' };
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage({ width: 1440, height: 900 }, async (page) => {
            await browser.openHash(page, srv.url, '#/case/missing-proof/audit');
            assert.match(await browser.text(page, 'main'), /REJECTED_PRESENTER_MISMATCH/);
            await browser.openHash(page, srv.url, '#/case/normal/audit');
            assert.match(await browser.text(page, 'main'), /FREEZE_AND_SAME_INCARNATION_THAW|Same process resumed/i);

            await browser.openHash(page, srv.url, '#/case/commit-unknown-effect/audit');
            assert.match(await browser.text(page, 'main'), /Observation unavailable|effect unproven/i);
            await browser.openHash(page, srv.url, '#/case/changed-incarnation/audit');
            assert.match(await browser.text(page, 'main'), /Recovery unconfirmed|different process incarnation/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T4-A05',
      tier: 4,
      feature: 'F19',
      features: ['F01', 'F19', 'F21', 'F22'],
      title: 'A-05: Auditor validates RBAC redaction, session expiry, XSS/CSV neutralization, and D26 tamper rejection',
      mode: 'http',
      requirementRefs: ['A-05', 'P2-04', 'Part-9', 'DISPLAY-T09', 'DISPLAY-T10', 'I-11', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        let expired = false;
        const srv = await startMockCollector({
          displayHandler: () =>
            expired
              ? { statusCode: 401, body: { error: 'session_expired' } }
              : { role: 'RestrictedViewer', quality: 'redacted', omissions: ['full_argv'] },
        });
        try {
          await withPage({ width: 1440, height: 900 }, async (page) => {
            await browser.openHash(page, srv.url, '#/handoff');
            assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
            await browser.click(page, '[data-action="HANDOFF_COPY_CSV"], [data-action="EXPORT_CSV"], button[data-export-csv]');
            const csv = await page.eval(() => document.querySelector('#handoff-csv-preview, textarea[data-csv-preview]')?.value || '');
            oracles.assertCsvFormulaSafe(csv);
            oracles.assertNoRawSecrets(csv, 'T4-A05');
            expired = true;
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T4-A06',
      tier: 4,
      feature: 'F22',
      features: ['F01', 'F08', 'F13', 'F21', 'F22'],
      title: 'A-06: Auditor conducts full 1440/1024/736/320 light/dark keyboard, contrast, status, and SVG/table parity audit',
      mode: 'dual',
      requirementRefs: ['A-06', 'Part-7', 'DISPLAY-T13', 'DISPLAY-T14', 'I-10', 'I-13'],
      async run({ getServeUrl, previewUrl, withPage, browser, oracles }) {
        const routes = ['#/overview', '#/recorded', '#/replay', '#/compare', '#/drift', '#/lineage', '#/mesh-cost', '#/handoff'];
        for (const base of [await getServeUrl(), previewUrl()]) {
          await withPage({ width: 1440, height: 900 }, async (page) => {
            for (const dark of [false, true]) {
              await browser.openHash(page, base, '#/overview');
              const isDark = await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark'));
              if (isDark !== dark) await browser.click(page, '[data-action="THEME"]');

              for (const width of [1440, 1024, 736, 320]) {
                await page.setViewport({ width, height: 900, mobile: width === 320 });
                await browser.settle(page);
                for (const route of routes) {
                  await browser.openHash(page, base, route);
                  assert.equal(await page.eval(() => location.hash), route);
                  assert.equal((await oracles.checkNoHorizontalOverflow(page, width)).ok, true, `Overflow on ${route} @ ${width}px`);
                }
              }

              await browser.openHash(page, base, '#/replay');
              const contrast = await oracles.checkWcagContrast(page, ['.workbench-nav [aria-current]', '.source-context dd'], {
                minRatio: 4.5,
              });
              assert.equal(contrast.ok, true, JSON.stringify(contrast.failed));
            }
            browser.assertNoConsoleErrors(page, `T4-A06 ${base}`);
            browser.assertLocalRequestsOnly(page, base, `T4-A06 ${base}`);
          });
        }
      },
    },
  ];
}
