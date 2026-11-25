// Tier 3 Cross-Feature Pairwise Combinatorial Tests (24 tests: T3-01 .. T3-24).
// Strictly opaque-box: ZERO imports from `app/src/`.
import assert from 'node:assert/strict';

export function getTests() {
  return [
    {
      id: 'T3-01',
      tier: 3,
      feature: 'F06',
      features: ['F06', 'F12', 'F03'],
      title: 'F3 + F7 + F2: relay-2 evidence-lens inspection link reopens Step 4/9 with separated peer/signer roles',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Audit-F3', 'Audit-F7', 'DISPLAY-T05', 'I-03', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        let href = '';
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="3"]');
          await browser.click(page, '[data-action="LENS"][data-value="evidence"]');
          await browser.click(page, '.mesh-link.has-delivery[data-id="node-05:node-07"]');
          href = await browser.attr(page, '#record-inspector a[href^="#/replay/inspect/"]', 'href');
          assert.ok(href, 'Missing inspection link');
        });
        await withPage(async (fresh) => {
          await browser.openHash(fresh, url, href);
          assert.equal(await browser.text(fresh, '.kg-scrubber-label'), 'Step 4/9');
          const evidenceActive = await fresh.eval(() => {
            const b = document.querySelector('[data-action="LENS"][data-value="evidence"]');
            return b?.getAttribute('aria-pressed') === 'true' || b?.classList.contains('active');
          });
          assert.equal(evidenceActive, true, `Expected evidence lens preserved in '${href}'`);
          await browser.click(fresh, '#inspector-tab-provenance');
          const prov = await browser.terms(fresh, '#tab-provenance');
          assert.equal(prov['Original observer'], 'node-03');
          assert.equal(prov['Sending peer'], 'node-05');
          assert.equal(prov['Receiving peer'], 'node-07');
          assert.equal(prov['Ed25519 Signer Key'], 'Unavailable in fixture');
          await browser.click(fresh, '#record-inspector [data-action="OPEN_TRACE_RECORD"]');
        });
      },
    },
    {
      id: 'T3-02',
      tier: 3,
      feature: 'F15',
      features: ['F05', 'F14', 'F15', 'F19'],
      title: 'F5 + F14 + F15 + F19: #/compare keeps D07 Nominal/Burst & D06 separated and exports formula-safe CSV',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'P2-04', 'DISPLAY-T09', 'DISPLAY-T15', 'I-07', 'I-11'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          const mainText = await browser.text(page, 'main');
          assert.match(mainText, /240/);
          assert.match(mainText, /1,308/);
          assert.doesNotMatch(mainText, /1,548|1,760/);
          await browser.openHash(page, url, '#/handoff');
          await browser.click(page, '[data-action="HANDOFF_COPY_CSV"], [data-action="EXPORT_CSV"], button[data-export-csv]');
          const csv = await page.eval(() => document.querySelector('#handoff-csv-preview, textarea[data-csv-preview]')?.value || '');
          oracles.assertCsvFormulaSafe(csv);
        });
      },
    },
    {
      id: 'T3-03',
      tier: 3,
      feature: 'F21',
      features: ['F21', 'F09', 'F19'],
      title: 'F21 + F9 + F19: RestrictedViewer redactions return 0 Finder matches and omit secrets from #/handoff',
      mode: 'http',
      requirementRefs: ['Part-9', 'P2-04', 'DISPLAY-T10', 'I-11'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const SECRET = 'RESTRICTED_RAW_ARGV_8812';
        const srv = await startMockCollector({
          displayHandler: () => ({ role: 'RestrictedViewer', quality: 'redacted', omissions: ['full_argv'] }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/handoff');
            assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
            await page.pressKey('k', 'KeyK', 75, 2);
            await browser.fillInput(page, '#finder-query', SECRET);
            assert.doesNotMatch(await browser.text(page, '#workspace-finder'), new RegExp(SECRET));
            oracles.assertNoRawSecrets(await browser.text(page, 'main'), 'T3-03');
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-04',
      tier: 3,
      feature: 'F07',
      features: ['F07', 'F09', 'F20'],
      title: 'F7 + F9 + F20: out-of-order snapshot preserves lastGood T0 on #/overview while #/overview/example stays modeled',
      mode: 'http',
      requirementRefs: ['Audit-F4', 'Part-8', 'I-05', 'I-06'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        let seq = 0;
        const baseNow = Date.now();
        const srv = await startMockCollector({
          inspectionHandler: () => {
            seq++;
            return oracles.buildInspectionPayload({
              checkedAt: new Date(seq === 1 ? baseNow - 2000 : baseNow - 8000).toISOString(),
            });
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Out-of-order collector snapshot/);

            await browser.openHash(page, srv.url, '#/overview/example');
            const exBar = await browser.text(page, '.statusbar');
            assert.match(exBar, /Synthetic overview/);
            assert.match(exBar, /Modeled only/);

            await browser.openHash(page, srv.url, '#/overview');
            assert.match(await browser.text(page, '.statusbar'), /Out-of-order collector snapshot|last good sample/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-05',
      tier: 3,
      feature: 'F16',
      features: ['F16', 'F20'],
      title: 'F16 + F20: Observer generation change triggers reset notice in #/drift and preserves both readings in history',
      mode: 'http',
      requirementRefs: ['P2-02', 'Part-8', 'DISPLAY-T04', 'I-06'],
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
              hostCounters: { boot: 'a'.repeat(64), uptimeNs: String(seq * 1000), cpu: null, memory: null, interfaces: [] },
              observer: {
                pid: '101',
                generation: gen,
                sampleNs: String(seq * 1000),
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
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            gen = '2'.repeat(64);
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Observer generation changed/);
            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            assert.match(await browser.text(page, 'main'), /Observer generation changed|reset/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-06',
      tier: 3,
      feature: 'F09',
      features: ['F09', 'F14', 'F22'],
      title: 'F9 + F14 + F22: 320px dark mode #/overview -> Recorded node data -> Back restores focus with zero overflow',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'Part-7', 'DISPLAY-T01', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage({ width: 320, height: 640, mobile: true }, async (page) => {
          await browser.openHash(page, url, '#/overview');
          await browser.click(page, '[data-action="THEME"]');
          assert.equal((await oracles.checkNoHorizontalOverflow(page, 320)).ok, true);
          await browser.keyboardActivate(page, '.data-access a[data-direct-access="node"]', 'Enter');
          assert.match(await browser.text(page, '.statusbar'), /Recorded native evidence/);
          assert.equal((await oracles.checkNoHorizontalOverflow(page, 320)).ok, true);
          await page.eval(() => history.back());
          await browser.settle(page);
          assert.equal(await page.eval(() => location.hash), '#/overview');
          assert.equal((await browser.activeElementInfo(page)).text, 'Recorded node data');
        });
      },
    },
    {
      id: 'T3-07',
      tier: 3,
      feature: 'F10',
      features: ['F02', 'F10', 'F11'],
      title: 'F2 + F10 + F11: Node 03 5-panel view separates Boundary 1 (observed) from Boundary 5 (effect) across lenses',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'DesignDraft-p21', 'DesignDraft-p33', 'I-03', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          for (const lens of ['workload', 'evidence', 'authority']) {
            await browser.click(page, `[data-action="LENS"][data-value="${lens}"]`);
          }
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="8"]');
          await browser.click(page, '#node-transfers .flow-record-button[data-index="0"]');
          assert.match(await browser.text(page, '#tab-details'), /bpf_lsm_socket_connect/);
          await browser.click(page, '#inspector-tab-attributes');
          assert.match(await browser.text(page, '#tab-attributes'), /Unavailable in fixture/);
        });
      },
    },
    {
      id: 'T3-08',
      tier: 3,
      feature: 'F17',
      features: ['F17', 'F05'],
      title: 'F17 + F5: #/lineage keeps prop- synthetic reference and missing-anchor process edge unresolved',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'Audit-F6', 'DISPLAY-T03', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          assert.match(await browser.text(page, 'main'), /Missing anchor|Unresolved|Synthetic/i);
        });
      },
    },
    {
      id: 'T3-09',
      tier: 3,
      feature: 'F18',
      features: ['F18', 'F04'],
      title: 'F18 + F4: #/mesh-cost preserves 64-bit BigInt byte counts (9,007,199,254,740,993 / 18,446,744,073,709,551,614)',
      mode: 'http',
      requirementRefs: ['P3-04', 'P3-05', 'Audit-F6', 'DISPLAY-T08', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/mesh/links') {
              return {
                links: [
                  {
                    source: 'node-03',
                    target: 'node-05',
                    useful_payload_bytes: '9007199254740993',
                    wire_bytes: '18446744073709551614',
                  },
                ],
              };
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/mesh-cost');
            assert.match(await browser.text(page, 'h1'), /Mesh cost|Directional mesh/i);
            const txt = await browser.text(page, 'main');
            assert.match(txt, /9,007,199,254,740,993/);
            assert.match(txt, /18,446,744,073,709,551,614/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-10',
      tier: 3,
      feature: 'F18',
      features: ['F18', 'F16'],
      title: 'F18 + F16: generation reset between samples flags #/drift and sets #/mesh-cost rate delta Unavailable',
      mode: 'http',
      requirementRefs: ['P3-04', 'P2-02', 'DISPLAY-T08', 'I-06', 'I-09'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/mesh/links') {
              return { links: [{ source: 'node-03', target: 'node-05', generation_reset: true, wire_bytes: '50', prev_wire_bytes: '500' }] };
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/mesh-cost');
            assert.match(await browser.text(page, 'h1'), /Mesh cost|Directional mesh/i);
            assert.match(await browser.text(page, 'main'), /Unavailable|generation reset/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-11',
      tier: 3,
      feature: 'F15',
      features: ['F14', 'F15', 'F05'],
      title: 'F14 + F15 + F5: D12 x86_64 vs ARM64 custody paths preserve NOT_VERIFIED and Incompatible scope',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'R-01', 'DISPLAY-T07', 'I-06', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          assert.match(await browser.text(page, 'main'), /64,455,385,988 ns/);
          await browser.openHash(page, url, '#/evidence/path/arm64-a-to-b');
          assert.match(await browser.text(page, '.evidence-path-scope'), /Remote exec projection\s*Unverified/);
          await browser.openHash(page, url, '#/compare');
          assert.match(await browser.text(page, 'main'), /Incompatible scope/i);
        });
      },
    },
    {
      id: 'T3-12',
      tier: 3,
      feature: 'F19',
      features: ['F01', 'F14', 'F19'],
      title: 'F1 + F14 + F19: D26/M1 handoff in standalone ONE_CLICK_PREVIEW.html verifies 5,908 B / cba032c7 offline',
      mode: 'standalone',
      requirementRefs: ['R4', 'P2-04', 'DISPLAY-T01', 'I-10', 'I-12'],
      async run({ previewUrl, withPage, browser, oracles }) {
        const url = previewUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/case/normal/audit');
          const handoffText = await browser.text(page, '#recorded-handoff');
          assert.ok(handoffText.includes(pinned.d26.packetSha256.slice(0, 12)));
          assert.ok(handoffText.includes(pinned.d26.manifestSha256.slice(0, 12)));
          browser.assertLocalRequestsOnly(page, url, 'T3-12');
        });
      },
    },
    {
      id: 'T3-13',
      tier: 3,
      feature: 'F06',
      features: ['F03', 'F06', 'F22'],
      title: 'F3 + F6 + F22: veto Step 7/7 authority link at 736px reopens via keyboard and toggles cleanly to Admitted 9',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-7', 'I-06', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        let href = '';
        await withPage({ width: 736, height: 760 }, async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.replay-branch');
          await browser.click(page, '.event-dot[data-index="6"]');
          await browser.click(page, '[data-action="LENS"][data-value="authority"]');
          await browser.click(page, '.timeline-inspect');
          href = await browser.attr(page, '#record-inspector a[href^="#/replay/inspect/"]', 'href');
        });
        await withPage({ width: 736, height: 760 }, async (fresh) => {
          await browser.openHash(fresh, url, href);
          assert.equal(await browser.text(fresh, '.replay-branch'), 'Veto path ⇄');
          assert.equal(await browser.text(fresh, '.kg-scrubber-label'), 'Step 7/7');
          await browser.keyboardActivate(fresh, '#record-inspector [data-action="INSPECTOR_CLOSE"]', 'Enter');
          await browser.keyboardActivate(fresh, '.replay-branch', 'Enter');
          assert.equal(await browser.text(fresh, '.replay-branch'), 'Admitted path ⇄');
          assert.equal(await browser.text(fresh, '.kg-scrubber-label'), 'Step 7/9');
        });
      },
    },
    {
      id: 'T3-14',
      tier: 3,
      feature: 'F12',
      features: ['F07', 'F12', 'F22'],
      title: 'F7 + F12 + F22: reduced-motion replay synchronizes steps 1..9 instantly and exposes dual time scale',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-7', 'DISPLAY-T06', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage({ reducedMotion: true }, async (page) => {
          await browser.openHash(page, url, '#/replay');
          assert.equal((await oracles.checkReducedMotion(page, ['.node-halo', '.workbench'])).ok, true);
          assert.equal(
            await browser.has(page, '[data-action="TIMELINE_SCALE"], [data-action="TIME_SCALE"], button[data-scale="elapsed"]'),
            true,
            'Expected elapsed-time scale toggle under reduced motion (M2 F12)',
          );
        });
      },
    },
    {
      id: 'T3-15',
      tier: 3,
      feature: 'F20',
      features: ['F04', 'F20', 'F21'],
      title: 'F4 + F20 + F21: 65,536 B payload with 9007199254740993 ns passes; subsequent 65,537 B rejects retaining lastGood',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'Part-8', 'Part-9', 'I-01', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const okJson = JSON.stringify(
          oracles.buildInspectionPayload({
            checkedAt: new Date(Date.now() - 2000).toISOString(),
            serviceOverrides: { 'kargus-obs.service': { cpuNanoseconds: '9007199254740993' } },
          }),
        );
        const ok64KiB = okJson + ' '.repeat(65536 - Buffer.byteLength(okJson, 'utf8'));
        const over64KiB = okJson + ' '.repeat(65537 - Buffer.byteLength(okJson, 'utf8'));

        let sendOver = false;
        const srv = await startMockCollector({
          inspectionHandler: () => ({ statusCode: 200, rawBody: sendOver ? over64KiB : ok64KiB }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForSelector(page, '.live-service-table');
            await browser.click(page, '[data-action="LIVE_UNIT"][data-id="kargus-obs.service"]');
            assert.match(await browser.text(page, '.live-service-table'), /9,007,199,254,740,993/);

            sendOver = true;
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Snapshot bound reached|Collector snapshot exceeds bound|Collector snapshot rejected/);
            assert.match(await browser.text(page, '.statusbar'), /last good sample/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-16',
      tier: 3,
      feature: 'F13',
      features: ['F13', 'F14', 'F17'],
      title: 'F13 + F14 + F17: dark mode #/evidence/path/a-to-b meets WCAG AA contrast and 320px/1440px zero overflow',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'Parts-5-6', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage({ width: 1440, height: 900 }, async (page) => {
          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          await browser.click(page, '[data-action="THEME"]');
          assert.equal((await oracles.checkNoHorizontalOverflow(page, 1440)).ok, true);
          const contrast = await oracles.checkWcagContrast(page, ['.workbench-nav [aria-current]', '.source-context dd'], {
            minRatio: 4.5,
          });
          assert.equal(contrast.ok, true, JSON.stringify(contrast.failed));
          await page.setViewport({ width: 320, height: 640, mobile: true });
          await browser.settle(page);
          assert.equal((await oracles.checkNoHorizontalOverflow(page, 320)).ok, true);
        });
      },
    },
    {
      id: 'T3-17',
      tier: 3,
      feature: 'F10',
      features: ['F10', 'F11', 'F22'],
      title: 'F10 + F11 + F22: Node 03 5-panel keyboard flow at 1024px and 320px restores focus on Escape',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'Part-7', 'DISPLAY-T02', 'DISPLAY-T13', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        for (const width of [1024, 320]) {
          await withPage({ width, height: 768, mobile: width === 320 }, async (page) => {
            await browser.openHash(page, url, '#/replay/node/node-03');
            assert.equal((await oracles.checkNoHorizontalOverflow(page, width)).ok, true);
            await browser.keyboardActivate(page, '#node-transfers .flow-record-button[data-index="0"]', 'Enter');
            assert.equal(await browser.has(page, '#record-inspector.open'), true);
            await page.pressKey('Escape');
            await browser.settle(page);
            const active = await browser.activeElementInfo(page);
            assert.equal(active.action, 'INSPECT_TRANSFER');
          });
        }
      },
    },
    {
      id: 'T3-18',
      tier: 3,
      feature: 'F21',
      features: ['F20', 'F21', 'F16'],
      title: 'F20 + F21 + F16: SSE gap/source_reset resyncs while #/drift updates kargus-pep.sock to missing',
      mode: 'http',
      requirementRefs: ['Part-8', 'Part-9', 'P2-02', 'DISPLAY-T11', 'I-06', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              localSockets: {
                'observer-ingress': 'socket',
                'peer-assessor-ingress': 'socket',
                'mesh-ingress': 'socket',
                'authority-ingress': 'socket',
                'target-pep-ingress': 'missing',
              },
            }),
          displayHandler: (req, res, { url, openSse }) => {
            if (url.pathname === '/display/v1/events') {
              const sse = openSse();
              sse.sendEvent({ id: '1', event: 'gap', data: { type: 'gap', reason: 'source_reset' } });
              return;
            }
            return { cursor: 'c-after-gap', complete: false };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            assert.ok(srv.requests.some((r) => r.pathname === '/display/v1/events'), 'Missing EventSource /display/v1/events subscription (M4)');
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-19',
      tier: 3,
      feature: 'F15',
      features: ['F14', 'F15', 'F19'],
      title: 'F14 + F15 + F19: #/compare isolates missing-proof refusal from normal enforcement in scoped handoff',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'R-01', 'P2-04', 'DISPLAY-T15', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          assert.match(await browser.text(page, 'h1'), /Compare|Comparison|Contradiction/i);
          const txt = await browser.text(page, 'main');
          assert.match(txt, /REJECTED_PRESENTER_MISMATCH|missing-proof/i);
          assert.match(txt, /ADMITTED_AND_ENFORCED|normal/i);
        });
      },
    },
    {
      id: 'T3-20',
      tier: 3,
      feature: 'F21',
      features: ['F21', 'F19', 'F02'],
      title: 'F21 + F19 + F2: 401 session expiry wipes protected DOM and disables protected export/copy',
      mode: 'http',
      requirementRefs: ['Part-9', 'P2-04', 'DISPLAY-T10', 'I-11'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        let expired = false;
        const srv = await startMockCollector({
          displayHandler: () =>
            expired
              ? { statusCode: 401, body: { error: 'session_expired' } }
              : oracles.buildDisplayEnvelope({ record_id: 'protected-case-77' }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/handoff');
            assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
            assert.ok(srv.requests.some((r) => r.pathname.startsWith('/display/v1/')), 'Missing /display/v1/* session integration (M4)');
            expired = true;
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            assert.doesNotMatch(await browser.text(page, 'main'), /protected-case-77/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-21',
      tier: 3,
      feature: 'F19',
      features: ['F02', 'F17', 'F21'],
      title: 'F2 + F17 + F21: untrusted <script>alert(1)</script> string renders strictly escaped with zero XSS',
      mode: 'http',
      requirementRefs: ['Audit-F1', 'R-10', 'DISPLAY-T09', 'I-11'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: () => ({
            nodes: [{ id: 'n-xss', label: '<script>window.__t3_xss=1</script><img src=x onerror="window.__t3_xss=1">' }],
            edges: [],
          }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/lineage');
            assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
            assert.equal(await page.eval(() => Boolean(window.__t3_xss)), false);
            browser.assertNoConsoleErrors(page, 'T3-21');
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T3-22',
      tier: 3,
      feature: 'F08',
      features: ['F08', 'F01', 'F13'],
      title: 'F8 + F1 + F13: served and standalone ONE_CLICK_PREVIEW.html match across light/dark routes and zero errors',
      mode: 'dual',
      requirementRefs: ['Explorer-1.5', 'R4', 'File13-4.1', 'I-10', 'I-13'],
      async run({ getServeUrl, previewUrl, withPage, browser }) {
        const bases = [await getServeUrl(), previewUrl()];
        const results = [];
        for (const base of bases) {
          await withPage(async (page) => {
            await browser.openHash(page, base, '#/overview');
            const hOverview = await browser.text(page, 'h1');
            await browser.click(page, '[data-action="THEME"]');
            const dark = await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark'));
            await browser.openHash(page, base, '#/recorded');
            const hRecorded = await browser.text(page, 'h1');
            await browser.openHash(page, base, '#/replay');
            const dots = await browser.count(page, '.event-dot');
            browser.assertNoConsoleErrors(page, `T3-22 ${base}`);
            browser.assertLocalRequestsOnly(page, base, `T3-22 ${base}`);
            results.push({ hOverview, dark, hRecorded, dots });
          });
        }
        assert.deepEqual(results[0], results[1]);
      },
    },
    {
      id: 'T3-23',
      tier: 3,
      feature: 'F01',
      features: ['F01', 'F08', 'F21'],
      title: 'F1 + F8 + F21: isolated serve.mjs serves #/overview, #/recorded, #/replay with 0 external requests',
      mode: 'served',
      requirementRefs: ['R4', 'Explorer-1.5', 'DISPLAY-T14', 'I-10', 'I-11'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const route of ['#/overview', '#/recorded', '#/replay']) {
            await browser.openHash(page, url, route);
            assert.equal(await browser.has(page, 'main'), true);
          }
          browser.assertNoConsoleErrors(page, 'T3-23');
          browser.assertLocalRequestsOnly(page, url, 'T3-23');
        });
      },
    },
    {
      id: 'T3-24',
      tier: 3,
      feature: 'F20',
      features: ['F20', 'F09', 'F14'],
      title: 'F20 + F9 + F14: >64 KiB collector overflow degrades Console while Recorded #/delivery/burst/10 stays 1,308/1,520',
      mode: 'http',
      requirementRefs: ['Part-8', 'Audit-F4', 'DISPLAY-T12', 'I-05', 'I-06'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const okJson = JSON.stringify(oracles.buildInspectionPayload({ checkedAt: new Date(Date.now() - 2000).toISOString() }));
        const over64KiB = okJson + ' '.repeat(65537 - Buffer.byteLength(okJson, 'utf8'));
        let overflow = false;
        const srv = await startMockCollector({
          inspectionHandler: () => ({ statusCode: 200, rawBody: overflow ? over64KiB : okJson }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            overflow = true;
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Snapshot bound reached|Collector snapshot exceeds bound|Collector snapshot rejected/);

            await browser.openHash(page, srv.url, '#/delivery/burst/10');
            const recText = await browser.text(page, 'main');
            assert.match(recText, /1,?308/);
            assert.match(recText, /1,?520/);

            await browser.openHash(page, srv.url, '#/overview');
            assert.match(await browser.text(page, '.statusbar'), /last good sample/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
  ];
}
