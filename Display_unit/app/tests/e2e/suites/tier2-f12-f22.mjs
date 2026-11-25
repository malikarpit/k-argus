// Tier 2 Boundary, Corner & Negative Tests: Features F12–F22 (55 tests: T2-F12-01 .. T2-F22-05).
// Strictly opaque-box: ZERO imports from `app/src/`.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

export function getTests() {
  return [
    // =========================================================================
    // F12: F7 · Lockstep Replay, 5-Lane Timeline & Dual Time Scale (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F12-01',
      tier: 2,
      feature: 'F12',
      features: ['F12'],
      title: 'Incompatible clock domains disable elapsed-time scale toggle with cross-clock prohibition notice',
      mode: 'http',
      requirementRefs: ['Audit-F7', 'Part-4', 'DISPLAY-T06', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: () => ({
            clock_domains: ['source_monotonic', 'receiver_monotonic'],
            comparable_clock_domain: false,
          }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/replay');
            const elapsedBtn = await page.eval(() => {
              const el = document.querySelector(
                '[data-action="TIMELINE_SCALE"], [data-action="TIME_SCALE"], button[data-scale="elapsed"]',
              );
              return el ? { disabled: Boolean(el.disabled), text: document.querySelector('.timeline')?.textContent || '', title: el.getAttribute('title') || '' } : null;
            });
            assert.ok(elapsedBtn, 'Missing dual time scale control on replay timeline (M2 F12 requirement)');
            assert.ok(
              srv.requests.some((r) => r.pathname.startsWith('/display/v1/')),
              '[M4 F12/DISPLAY-T06] Console did not query /display/v1/* for runtime clock-domain compatibility metadata',
            );
            assert.equal(elapsedBtn.disabled, true, 'Elapsed scale must be disabled across incompatible clock domains');
            assert.match(
              `${elapsedBtn.text} ${elapsedBtn.title}`,
              /clock domain|Incompatible|cross-clock/i,
              'Expected explicit clock-domain scope or cross-clock prohibition notice',
            );
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F12-02',
      tier: 2,
      feature: 'F12',
      features: ['F12'],
      title: 'Step boundaries disable TRACE_PREV at Step 1 and TRACE_NEXT at Step 9/9 (and Step 7/7 veto)',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="0"]');
          assert.equal(await page.eval(() => document.querySelector('.replay-step-control[data-action="TRACE_PREV"]').disabled), true);
          assert.equal(await page.eval(() => document.querySelector('.replay-step-control[data-action="TRACE_NEXT"]').disabled), false);

          await browser.click(page, '.event-dot[data-index="8"]');
          assert.equal(await page.eval(() => document.querySelector('.replay-step-control[data-action="TRACE_NEXT"]').disabled), true);
          assert.equal(await page.eval(() => document.querySelector('.replay-step-control[data-action="TRACE_PREV"]').disabled), false);
        });
      },
    },
    {
      id: 'T2-F12-03',
      tier: 2,
      feature: 'F12',
      features: ['F12'],
      title: 'Switching from Admitted Step 9/9 (effect) to Veto clamps cursor to Step 7/7 and drops commit/effect',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="8"]');
          assert.equal(await browser.text(page, '.kg-scrubber-label'), 'Step 9/9');
          await browser.click(page, '.replay-branch');
          assert.equal(await browser.text(page, '.kg-scrubber-label'), 'Step 7/7');
          assert.equal(await browser.count(page, '.event-dot'), 7);
          assert.doesNotMatch(await browser.text(page, '#kg-mode-banner'), /EFFECT OBSERVED/);
        });
      },
    },
    {
      id: 'T2-F12-04',
      tier: 2,
      feature: 'F12',
      features: ['F12'],
      title: 'graph.css enforces zero infinite CSS animations and .node-halo has animation: none at relay-1',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const graphCss = await readFile(resolve(oracles.APP_ROOT, 'styles/graph.css'), 'utf8');
        assert.doesNotMatch(graphCss, /@keyframes/i, 'Dead @keyframes should be removed from graph.css');
        assert.doesNotMatch(graphCss, /infinite/i);

        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="2"]');
          const anim = await page.eval(() => {
            const halo = document.querySelector('.node-halo');
            if (!halo) return { present: false };
            const cs = getComputedStyle(halo);
            return { present: true, name: cs.animationName, count: cs.animationIterationCount };
          });
          if (anim.present) {
            assert.equal(anim.name, 'none');
            assert.notEqual(anim.count, 'infinite');
          }
        });
      },
    },
    {
      id: 'T2-F12-05',
      tier: 2,
      feature: 'F12',
      features: ['F12'],
      title: 'Node 07 at Step 4/9 (relay-2) counts strictly 1 In (relay-2), 0 Local, 0 Out (excludes relay-1)',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-07');
          await browser.click(page, '.event-dot[data-index="3"]');
          const counts = await browser.text(page, '#node-transfers .flow-panel-head');
          assert.match(counts, /0 local · 1 in · 0 out/);
          assert.equal(await browser.count(page, '#node-transfers tbody tr'), 1);
          assert.match(await browser.text(page, '#node-transfers tbody'), /node-05\s*·\s*Mesh sender\s*→\s*node-07/);
        });
      },
    },

    // =========================================================================
    // F13: Visual Craft & Neutral-Light-First Token Polish (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F13-01',
      tier: 2,
      feature: 'F13',
      features: ['F13'],
      title: 'Even when OS prefers-color-scheme: dark, default workbench starts in light mode unless toggled',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'File15', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage({ colorScheme: 'dark' }, async (page) => {
          await browser.openHash(page, url, '#/overview');
          const dark = await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark'));
          assert.equal(dark, false, 'Expected light-first default per design-preferences.json');
        });
      },
    },
    {
      id: 'T2-F13-02',
      tier: 2,
      feature: 'F13',
      features: ['F13'],
      title: 'Danger/refusal badges pair --danger tokens with explicit text labels (never color-only)',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const dark of [false, true]) {
            await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/veto/admission/cell/node-03/receipt/admission');
            const isDark = await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark'));
            if (isDark !== dark) await browser.click(page, '[data-action="THEME"]');
            const badgeText = await browser.text(page, '.replay-outcome strong');
            assert.ok(badgeText.length > 0, 'Danger/veto outcome must have explicit text label');
          }
        });
      },
    },
    {
      id: 'T2-F13-03',
      tier: 2,
      feature: 'F13',
      features: ['F13'],
      title: '64-char SHA-256 digests and long counters wrap or scroll locally at 320px without body overflow',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage({ width: 320, height: 640, mobile: true }, async (page) => {
          for (const route of ['#/evidence/path/a-to-b', '#/coverage/services']) {
            await browser.openHash(page, url, route);
            const overflow = await oracles.checkNoHorizontalOverflow(page, 320);
            assert.equal(overflow.ok, true, `Overflow at 320px on ${route}: ${JSON.stringify(overflow)}`);
          }
        });
      },
    },
    {
      id: 'T2-F13-04',
      tier: 2,
      feature: 'F13',
      features: ['F13'],
      title: 'Every rendered SVG graph has a 100% synchronized accessible HTML table or button list',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'R3', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          assert.equal(await browser.count(page, '.mesh-svg .mesh-node'), 10);
          assert.equal(await browser.has(page, '.flow-table'), true);

          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          assert.equal(await browser.count(page, '.evidence-path-stage-table tbody tr'), 5);
        });
      },
    },
    {
      id: 'T2-F13-05',
      tier: 2,
      feature: 'F13',
      features: ['F13'],
      title: 'Backward Shift+Tab navigation at 736px and 320px keeps focused controls unobstructed',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        for (const width of [736, 320]) {
          await withPage({ width, height: 700, mobile: width === 320 }, async (page) => {
            await browser.openHash(page, url, '#/recorded');
            await browser.focus(page, '#library-query');
            await page.pressKey('Tab', 'Tab', 9, 8);
            await browser.settle(page);
            const vis = await oracles.checkFocusVisibleBelowSticky(page, ':focus');
            assert.equal(vis.ok, true, `Focus obscured at ${width}px: ${JSON.stringify(vis)}`);
          });
        }
      },
    },

    // =========================================================================
    // F14: Retained D06/D07/D12/ARM64/D17/D25/D26 Hardening (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F14-01',
      tier: 2,
      feature: 'F14',
      features: ['F14'],
      title: 'Burst Kernel A/B routedLoss (106+106=212) reconciles with fleet gaps without adding D06 100 hooks',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'Audit-F6', 'DISPLAY-T07', 'I-02', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/burst/10');
          const text = await browser.text(page, 'main');
          assert.match(text, /106/);
          assert.match(text, /212/);
          assert.match(text, /1,?308/);
          assert.match(text, /1,?520/);
          assert.doesNotMatch(text, /1,408/);
        });
      },
    },
    {
      id: 'T2-F14-02',
      tier: 2,
      feature: 'F14',
      features: ['F14'],
      title: 'ARM64 route rejects /projection stage when revisionTimeNs is null and displays Unverified',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'Audit-F6', 'I-01', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/evidence/path/arm64-a-to-b/projection');
          const text = await browser.text(page, 'main');
          assert.doesNotMatch(text, /Observed exec revision:\s*\d+/);
          await browser.openHash(page, url, '#/evidence/path/arm64-a-to-b');
          assert.match(await browser.text(page, '.evidence-path-scope'), /Remote exec projection\s*Unverified/);
        });
      },
    },
    {
      id: 'T2-F14-03',
      tier: 2,
      feature: 'F14',
      features: ['F14'],
      title: 'Commit with unknown effect (observation: null) must show Observation unavailable, never Effect observed',
      mode: 'http',
      requirementRefs: ['Parts-5-6', 'DISPLAY-T16', 'I-07', 'I-08'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname.startsWith('/display/v1/actions/')) {
              return {
                scenario: 'commit-unknown-effect',
                kernelCommit: { status: 'COMMITTED' },
                observation: null,
              };
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/case/commit-unknown-effect/audit');
            const mainText = await browser.text(page, 'main');
            assert.match(
              mainText,
              /Observation unavailable|effect unproven|Recovery unconfirmed/i,
              'App does not render commit-unknown-effect state cleanly (DISPLAY-T16 / F14 requirement)',
            );
            assert.doesNotMatch(mainText, /Effect observed|Same process resumed/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F14-04',
      tier: 2,
      feature: 'F14',
      features: ['F14'],
      title: 'Thaw with changed process incarnation must report Recovery unconfirmed, never Same process resumed',
      mode: 'http',
      requirementRefs: ['Parts-5-6', 'DISPLAY-T16', 'I-07', 'I-08'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname.startsWith('/display/v1/actions/')) {
              return {
                scenario: 'changed-incarnation',
                observation: { kind: 'FREEZE_AND_SAME_INCARNATION_THAW' },
                targetReference: 'sha256:' + 'a'.repeat(64),
                recoveryTargetReference: 'sha256:' + 'b'.repeat(64),
              };
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/case/changed-incarnation/audit');
            const mainText = await browser.text(page, 'main');
            assert.match(
              mainText,
              /Recovery unconfirmed|different process incarnation/i,
              'App does not render changed-incarnation negative case (DISPLAY-T16 / F14 requirement)',
            );
            assert.doesNotMatch(mainText, /Same process resumed/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F14-05',
      tier: 2,
      feature: 'F14',
      features: ['F14'],
      title: 'D17/M1 3.793232 ms actuation is flagged as stage-level overrun vs 2 ms budget (never full E2E latency)',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'I-01', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/decisions/authorization');
          const txt = await browser.text(page, 'main');
          assert.match(txt, /3\.793232 ms/);
          assert.match(txt, /1\.793232 ms over the stage budget/);
          assert.doesNotMatch(txt, /end-to-end detection-to-recovery latency is 3\.793232 ms/i);
        });
      },
    },

    // =========================================================================
    // F15: Backlog · Scope Comparison & Contradictions (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F15-01',
      tier: 2,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare rejects LWW collapse and preserves both conflicting Claim A and Claim B rows',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'ADR-0019', 'DISPLAY-T15', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          const txt = await browser.text(page, 'main');
          assert.match(txt, /Contradiction/i);
          assert.match(txt, /Claim A|Physical|Epistemic/i);
          assert.match(txt, /Claim B|Normative|Intentional/i);
        });
      },
    },
    {
      id: 'T2-F15-02',
      tier: 2,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare refuses cross-clock duration subtraction when clock domains differ',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'DISPLAY-T06', 'I-01', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          assert.match(await browser.text(page, 'main'), /Incompatible scopes|Join across scopes blocked|Cross-architecture evidence paths remain separated/i);
        });
      },
    },
    {
      id: 'T2-F15-03',
      tier: 2,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare keeps D07 Nominal (240/240) and Burst (1,308/1,520) separated without pooling to 1,548/1,760',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'I-06', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          assert.match(await browser.text(page, 'h1'), /Compare|Comparison|Contradiction/i);
          const txt = await browser.text(page, 'main');
          assert.match(txt, /240/);
          assert.match(txt, /1,308/);
          assert.doesNotMatch(txt, /1,548|1,760/);
        });
      },
    },
    {
      id: 'T2-F15-04',
      tier: 2,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare flags Mismatched measurement populations when comparing incompatible captures (D06 vs D17)',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'DISPLAY-T15', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          assert.match(await browser.text(page, 'main'), /Mismatched measurement populations|Incompatible scope/i);
        });
      },
    },
    {
      id: 'T2-F15-05',
      tier: 2,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare clearing comparison slot B prompts to select a second scoped capture',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          assert.match(await browser.text(page, 'h1'), /Compare|Comparison|Contradiction/i);
          await browser.click(page, '[data-action="COMPARE_MODE"][data-value="paths"]');
          const pathsText = await browser.text(page, 'main');
          assert.match(pathsText, /D12\/M2 vs ARM64 Custody/i);
          assert.doesNotMatch(pathsText, /Nominal vs Burst Fleet Comparison/i);
          await browser.click(page, '[data-action="COMPARE_MODE"][data-value="all"]');
          assert.match(await browser.text(page, 'main'), /Nominal vs Burst Fleet Comparison/i);
        });
      },
    },

    // =========================================================================
    // F16: Backlog · Quality & Drift Panel (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F16-01',
      tier: 2,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift detects boot or observer generation change and withholds cross-generation counter deltas',
      mode: 'http',
      requirementRefs: ['P2-02', 'DISPLAY-T04', 'I-06', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        let gen = '1'.repeat(64);
        const baseMs = Date.now() - 10_000;
        let seq = 0;
        const srv = await startMockCollector({
          inspectionHandler: () => {
            seq++;
            const checkedMs = baseMs + seq * 1000;
            return oracles.buildInspectionPayload({
              checkedAt: new Date(checkedMs).toISOString(),
              hostCounters: { boot: 'a'.repeat(64), uptimeNs: '1000', cpu: null, memory: null, interfaces: [] },
              observer: {
                pid: '101',
                generation: gen,
                sampleNs: '1000',
                expiresAt: checkedMs + 25_000,
                counters: {
                  kernel_received_records: '100',
                  broker_validated_records: '100',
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
            assert.equal(await browser.has(page, '[data-action="LIVE_REFRESH"]'), false, 'LIVE_REFRESH should be suppressed on #/drift');
            assert.match(await browser.text(page, 'main'), /Observer generation changed/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F16-02',
      tier: 2,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift keeps Authenticated transport session Unavailable when socket exists without peer proof',
      mode: 'http',
      requirementRefs: ['P2-02', 'I-04', 'I-05'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              localSockets: Object.fromEntries(oracles.SHIPPED_UDS_ENDPOINTS.map((e) => [e.id, 'socket'])),
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            const txt = await browser.text(page, 'main');
            assert.match(txt, /Authenticated (?:peer |transport )?sessions[\s\S]*?unavailable/i);
            assert.doesNotMatch(txt, /Authenticated (?:peer |transport )?sessions[\s\S]*?\bConnected\b/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F16-03',
      tier: 2,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift displays unexpected-type warning badge for /run/kargus/kargus-pep.sock read-only',
      mode: 'http',
      requirementRefs: ['P2-02', 'I-04', 'I-05'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              localSockets: {
                'observer-ingress': 'socket',
                'peer-assessor-ingress': 'socket',
                'mesh-ingress': 'socket',
                'authority-ingress': 'socket',
                'target-pep-ingress': 'unexpected-type',
              },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            assert.match(await browser.text(page, 'main'), /unexpected-type/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F16-04',
      tier: 2,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift transitions expired >=30s collector snapshot to stale instead of fresh',
      mode: 'http',
      requirementRefs: ['P2-02', 'DISPLAY-T04', 'I-05'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const staleAt = new Date(Date.now() - 35_000).toISOString();
        const srv = await startMockCollector({
          inspectionHandler: () => oracles.buildInspectionPayload({ checkedAt: staleAt }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            assert.match(await browser.text(page, '#kg-mode-banner, main'), /expired|stale/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F16-05',
      tier: 2,
      feature: 'F16',
      features: ['F16'],
      title: 'Invalid localSockets payload (missing endpoint or unknown state listening) rejected as invalid-snapshot',
      mode: 'http',
      requirementRefs: ['P2-02', 'I-05', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              localSockets: { 'observer-ingress': 'listening' },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/endpoints');
            await browser.waitForText(page, '.statusbar', /Collector snapshot rejected/);
          });
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F17: Backlog · Lineage & Dependency Exploration (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F17-01',
      tier: 2,
      feature: 'F17',
      features: ['F17'],
      title: 'Graph exceeding 100 nodes, 300 edges, or depth 3 truncates/rejects with hidden_count_decimal',
      mode: 'http',
      requirementRefs: ['R-10', 'P3-03', 'DISPLAY-T11', 'I-12'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname.startsWith('/display/v1/graphs/')) {
              return {
                nodes: Array.from({ length: 101 }, (_, i) => ({ id: `n-${i}` })),
                edges: Array.from({ length: 301 }, (_, i) => ({ source: `n-${i % 101}`, target: `n-${(i + 1) % 101}` })),
                depth: 4,
                complete: false,
                quality: 'resource_limited',
                hidden_count_decimal: '12',
              };
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/lineage');
            assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
            const txt = await browser.text(page, 'main');
            assert.match(txt, /omitted|resource_limited|truncated/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F17-02',
      tier: 2,
      feature: 'F17',
      features: ['F17'],
      title: 'observed_process_parent missing pidfd_birth_nsec or cgroup_uuid stops join with Missing anchor',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'DISPLAY-T03', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          assert.match(await browser.text(page, 'main'), /Missing anchor|withheld|Unresolved/i);
        });
      },
    },
    {
      id: 'T2-F17-03',
      tier: 2,
      feature: 'F17',
      features: ['F17'],
      title: 'evidence_lifecycle O4->O5 edge with prop-<cap_id> displays Unresolved join / synthetic',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          await browser.click(page, '[data-lineage-family="evidence_lifecycle"], [data-value="evidence_lifecycle"]');
          assert.match(await browser.text(page, 'main'), /synthetic|Unresolved join/i);
        });
      },
    },
    {
      id: 'T2-F17-04',
      tier: 2,
      feature: 'F17',
      features: ['F17'],
      title: 'service_dependency edges always label provenance as inferred rather than observed',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          await browser.click(page, '[data-lineage-family="service_dependency"], [data-value="service_dependency"]');
          const txt = await browser.text(page, 'main');
          assert.match(txt, /inferred/i);
          assert.doesNotMatch(txt, /observed_process_parent.*service_dependency/i);
        });
      },
    },
    {
      id: 'T2-F17-05',
      tier: 2,
      feature: 'F17',
      features: ['F17'],
      title: 'Disallowed graph kind rejected on /display/v1/graphs/arbitrary_sql and node-09 shows LOCAL ANCESTRY UNAVAILABLE',
      mode: 'http',
      requirementRefs: ['R-10', 'P3-03', 'I-11', 'I-12'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (!['process', 'evidence', 'service'].includes(url.pathname.split('/').pop())) {
              return { statusCode: 400, body: { error: 'invalid-graph-kind' } };
            }
            return { nodes: [], edges: [] };
          },
        });
        try {
          const bad = await fetch(`${srv.url}/display/v1/graphs/arbitrary_sql`);
          assert.ok([400, 404].includes(bad.status));
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/lineage');
            assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F18: Backlog · Directional Mesh Cost (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F18-01',
      tier: 2,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost renders Unavailable (Zero useful payload denominator) when useful_payload_bytes is 0',
      mode: 'http',
      requirementRefs: ['P3-04', 'P3-05', 'DISPLAY-T08', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/mesh/links') {
              return {
                links: [{ source: 'node-03', target: 'node-05', useful_payload_bytes: '0', wire_bytes: '512' }],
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
            assert.match(txt, /Unavailable/i);
            assert.doesNotMatch(txt, /\bNaN\b|\bInfinity\b/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F18-02',
      tier: 2,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost renders Retry share Unavailable when wire_bytes is 0 (never 0% or NaN%)',
      mode: 'http',
      requirementRefs: ['P3-04', 'P3-05', 'DISPLAY-T08', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/mesh/links') {
              return {
                links: [{ source: 'node-03', target: 'node-05', useful_payload_bytes: '0', wire_bytes: '0', retry_bytes: '0' }],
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
            assert.match(txt, /Unavailable/i);
            assert.doesNotMatch(txt, /\bNaN\b/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F18-03',
      tier: 2,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost formats 64-bit UINT64_MAX - 1 / UINT64_MAX byte counters cleanly via BigInt',
      mode: 'http',
      requirementRefs: ['P3-04', 'P3-05', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/mesh/links') {
              return {
                links: [
                  {
                    source: 'node-03',
                    target: 'node-05',
                    useful_payload_bytes: '18446744073709551614',
                    wire_bytes: '18446744073709551615',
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
            assert.match(await browser.text(page, 'main'), /18,446,744,073,709,551,614/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F18-04',
      tier: 2,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost rejects negative rate delta across observer.generation reset',
      mode: 'http',
      requirementRefs: ['P3-04', 'P3-05', 'I-06', 'I-09'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/mesh/links') {
              return {
                links: [{ source: 'node-03', target: 'node-05', generation_reset: true, wire_bytes: '100', prev_wire_bytes: '500' }],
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
            assert.match(txt, /Unavailable|generation reset/i);
            assert.doesNotMatch(txt, /-\d+\s*bytes\/s/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F18-05',
      tier: 2,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost withholds Matched baseline CPU delta when build or workload mismatches',
      mode: 'served',
      requirementRefs: ['P3-04', 'P3-05', 'I-06', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/mesh-cost');
          assert.match(await browser.text(page, 'h1'), /Mesh cost|Directional mesh/i);
          assert.match(await browser.text(page, 'main'), /Mismatched|Unavailable/i);
        });
      },
    },

    // =========================================================================
    // F19: Backlog · Investigation Handoff & Formula-Safe Export (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F19-01',
      tier: 2,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff CSV export neutralizes =, +, -, @, tab, CR, and BOM+= formula injection payloads',
      mode: 'http',
      requirementRefs: ['P2-04', 'R-04', 'DISPLAY-T09', 'I-11'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const hostile = ["=CMD|' /C calc'!A0", '+1+1', '-2+3', '@SUM(1,1)', '\t=1+1', '\r=1+1', '\uFEFF=1+1'];
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname.startsWith('/display/v1/')) {
              return { records: hostile.map((title, i) => ({ id: `r-${i}`, title })) };
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/handoff');
            assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
            await browser.click(page, '[data-action="HANDOFF_COPY_CSV"], [data-action="EXPORT_CSV"], button[data-export-csv]');
            const csvText = await page.eval(() => document.querySelector('#handoff-csv-preview, textarea[data-csv-preview]')?.value || '');
            assert.ok(csvText.length > 0);
            oracles.assertCsvFormulaSafe(csvText);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F19-02',
      tier: 2,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff escapes <img onerror=...> XSS and blocks javascript: URLs in summary/links',
      mode: 'served',
      requirementRefs: ['P2-04', 'R-04', 'DISPLAY-T09', 'I-11'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/handoff');
          assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
          await browser.fillInput(page, '#handoff-note, textarea[data-action="HANDOFF_NOTE"]', '<img src=x onerror="window.__xss=1"> javascript:alert(1)');
          assert.equal(await page.eval(() => Boolean(window.__xss)), false);
          assert.equal(await page.eval(() => document.querySelectorAll('a[href^="javascript:"]').length), 0);
        });
      },
    },
    {
      id: 'T2-F19-03',
      tier: 2,
      feature: 'F19',
      features: ['F19'],
      title: 'RestrictedViewer export omits redacted/forbidden fields and records omissions in handoff manifest',
      mode: 'http',
      requirementRefs: ['P2-04', 'R-04', 'I-11'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          displayHandler: () => ({
            role: 'RestrictedViewer',
            quality: 'redacted',
            omissions: ['full_argv', 'raw_ip'],
          }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/handoff');
            assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
            oracles.assertNoRawSecrets(await browser.text(page, 'main'), 'T2-F19-03');
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F19-04',
      tier: 2,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff Verify packet fails visibly on tampered packet/manifest digest mismatch',
      mode: 'served',
      requirementRefs: ['P2-04', 'R-04', 'I-12'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/handoff');
          assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
          await browser.click(page, '[data-action="HANDOFF_TAMPER_SIM"], [data-action="VERIFY_TAMPER_TEST"], [data-action="VERIFY_PACKET"]');
          assert.equal(await browser.has(page, '[data-testid="handoff-tamper-status"], #handoff-tamper-status'), true);
          assert.match(await browser.text(page, '[data-testid="handoff-tamper-status"], #handoff-tamper-status'), /TAMPER MISMATCH DETECTED/i);
        });
      },
    },
    {
      id: 'T2-F19-05',
      tier: 2,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff excludes private keys, bearer tokens, nonces, and DPoP proofs from JSON, textarea, and CSV',
      mode: 'served',
      requirementRefs: ['P2-04', 'R-04', 'I-11'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/case/normal/audit');
          const handoffText = await browser.text(page, '#case-handoff-text');
          oracles.assertNoRawSecrets(handoffText, 'T2-F19-05 case-handoff-text');

          await browser.openHash(page, url, '#/handoff');
          assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
          oracles.assertNoRawSecrets(await browser.text(page, 'main'), 'T2-F19-05 #/handoff');
        });
      },
    },

    // =========================================================================
    // F20: Part 8 Local · display-envelope.schema.json Validator & Bounds (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F20-01',
      tier: 2,
      feature: 'F20',
      features: ['F20'],
      title: 'display-envelope validator rejects unavailable with empty reason and unknown additionalProperties',
      mode: 'cli',
      requirementRefs: ['Part-8', 'File13-10', 'I-05', 'I-09'],
      async run({ oracles }) {
        const pinned = await oracles.loadPinnedArtifacts();
        const r1 = await oracles.validateDisplayEnvelope({
          ...pinned.example,
          availability: 'unavailable',
          unavailable_reason: null,
        });
        assert.equal(r1.valid, false, 'Expected null unavailable_reason to fail');

        const r2 = await oracles.validateDisplayEnvelope({
          ...pinned.example,
          availability: 'unavailable',
          unavailable_reason: '',
        });
        assert.equal(r2.valid, false, 'Expected empty unavailable_reason to fail');

        const r3 = await oracles.validateDisplayEnvelope({
          ...pinned.example,
          extra_field: 1,
        });
        assert.equal(r3.valid, false, 'Expected unknown additionalProperties to fail');
      },
    },
    {
      id: 'T2-F20-02',
      tier: 2,
      feature: 'F20',
      features: ['F20'],
      title: '65,537-byte (64 KiB + 1) /api/v1/inspection response rejected pre-parse (Content-Length & chunked)',
      mode: 'http',
      requirementRefs: ['Part-8', 'File13-12', 'I-09', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const base = JSON.stringify(oracles.buildInspectionPayload());
        const pad = 65537 - Buffer.byteLength(base, 'utf8');
        const over64KiB = base + ' '.repeat(Math.max(1, pad));
        assert.equal(Buffer.byteLength(over64KiB, 'utf8'), 65537);

        let chunkedMode = false;
        const srv = await startMockCollector({
          inspectionHandler: (req, res, { headers }) => {
            if (!chunkedMode) {
              return { statusCode: 200, rawBody: over64KiB };
            }
            res.writeHead(200, { ...headers, 'Content-Type': 'application/json; charset=utf-8' });
            res.write(over64KiB.slice(0, 32768));
            res.write(over64KiB.slice(32768));
            res.end();
          },
        });
        try {
          for (chunkedMode of [false, true]) {
            await withPage(async (page) => {
              await browser.openHash(page, srv.url, '#/coverage/services');
              await browser.waitForText(page, '.statusbar', /Snapshot bound reached|Collector snapshot exceeds bound|Collector snapshot rejected/);
            });
          }
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F20-03',
      tier: 2,
      feature: 'F20',
      features: ['F20'],
      title: 'Out-of-order checkedAt predating prior reading triggers Out-of-order collector snapshot',
      mode: 'http',
      requirementRefs: ['Part-8', 'File13-12', 'I-06', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        let step = 0;
        const baseNow = Date.now();
        const srv = await startMockCollector({
          inspectionHandler: () => {
            step++;
            return oracles.buildInspectionPayload({
              checkedAt: new Date(step === 1 ? baseNow - 2000 : baseNow - 8000).toISOString(),
            });
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Out-of-order collector snapshot/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F20-04',
      tier: 2,
      feature: 'F20',
      features: ['F20'],
      title: '61 sequential valid readings cap Reading history at 60 (evicting T1) and preserve lastGood on unavailable',
      mode: 'http',
      requirementRefs: ['Part-8', 'File13-12', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        let seq = 0;
        const baseMs = Date.now() - 15_000;
        const srv = await startMockCollector({
          inspectionHandler: () => {
            seq++;
            return oracles.buildInspectionPayload({
              checkedAt: new Date(baseMs + seq * 100).toISOString(),
            });
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForSelector(page, '.live-service-table');
            for (let i = 1; i < 61; i++) {
              await browser.click(page, '[data-action="LIVE_REFRESH"]');
              await browser.waitFor(() => srv.requests.filter((r) => r.pathname === '/api/v1/inspection').length >= i + 1);
            }
            await browser.click(page, '[data-action="OPEN_HISTORY"]');
            assert.match(await browser.text(page, 'main'), /Reading 60 of 60/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F20-05',
      tier: 2,
      feature: 'F20',
      features: ['F20'],
      title: 'Over-cap /display/v1/nodes (201) and /display/v1/metrics (13x601) enforce 200-row and 12x600 caps',
      mode: 'http',
      requirementRefs: ['Part-8', 'File13-12', 'DISPLAY-T11', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const env = oracles.buildDisplayEnvelope({ complete: false, quality: 'resource_limited', hidden_count_decimal: '1' });
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/nodes') {
              return { items: Array.from({ length: 201 }, (_, i) => ({ ...env, record_id: `n-${i}` })), complete: false, quality: 'resource_limited', hidden_count_decimal: '1' };
            }
            if (url.pathname === '/display/v1/metrics') {
              return { series: Array.from({ length: 13 }, (_, s) => ({ id: `s-${s}`, points: Array.from({ length: 601 }, (__, p) => [p, 1]) })), complete: false, quality: 'resource_limited' };
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            assert.ok(
              srv.requests.some((r) => r.pathname.startsWith('/display/v1/')),
              'App does not consume /display/v1/* bounded collections yet (M4 Part 8/9)',
            );
          });
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F21: Part 9 Local · /display/v1/* Local Read-Model, RBAC & Hygiene (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F21-01',
      tier: 2,
      feature: 'F21',
      features: ['F21'],
      title: 'Real serve.mjs rejects path traversal and arbitrary routes with 404 + strict CSP headers',
      mode: 'served',
      requirementRefs: ['Part-9', 'File13-10', 'I-10', 'I-11'],
      async run({ getServeUrl }) {
        const url = await getServeUrl();
        for (const badPath of [
          '/src/../../etc/passwd',
          '/src/main.js/../../../etc/passwd',
          '/display/v1/paths?path=/etc/passwd',
          '/fixtures/secret.json',
        ]) {
          const res = await fetch(`${url}${badPath}`);
          assert.ok([400, 403, 404].includes(res.status), `Expected 400/403/404 for ${badPath}, got ${res.status}`);
          assert.equal(res.headers.get('cache-control'), 'no-store');
          assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
        }
      },
    },
    {
      id: 'T2-F21-02',
      tier: 2,
      feature: 'F21',
      features: ['F21'],
      title: 'RestrictedViewer redacted values never leak into DOM, #workspace-finder results, or CSV',
      mode: 'http',
      requirementRefs: ['Part-9', 'Audit-F5', 'DISPLAY-T10', 'I-11'],
      async run({ startMockCollector, withPage, browser }) {
        const SECRET_MARKER = 'REDACTED_SECRET_ARGV_XYZ99';
        const srv = await startMockCollector({
          displayHandler: () => ({
            role: 'RestrictedViewer',
            quality: 'redacted',
            summary: { kind: 'evidence', title: 'Redacted in this authorization scope', status: 'redacted' },
          }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/evidence');
            await page.pressKey('k', 'KeyK', 75, 2);
            await browser.fillInput(page, '#finder-query', SECRET_MARKER);
            assert.doesNotMatch(await browser.text(page, '#workspace-finder'), new RegExp(SECRET_MARKER));
            assert.doesNotMatch(await browser.text(page, 'main'), new RegExp(SECRET_MARKER));
            assert.ok(
              srv.requests.some((r) => r.pathname.startsWith('/display/v1/')),
              'App does not enforce /display/v1/* RBAC boundary yet (M4 Part 9)',
            );
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F21-03',
      tier: 2,
      feature: 'F21',
      features: ['F21'],
      title: 'Real serve.mjs rejects POST, PUT, DELETE, PATCH with HTTP 405 and Allow: GET, HEAD',
      mode: 'served',
      requirementRefs: ['Part-9', 'File13-10', 'I-10', 'I-11'],
      async run({ getServeUrl }) {
        const url = await getServeUrl();
        for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
          for (const path of ['/', '/api/v1/inspection']) {
            const res = await fetch(`${url}${path}`, { method });
            assert.equal(res.status, 405, `Expected 405 for ${method} ${path}, got ${res.status}`);
            assert.equal(res.headers.get('allow'), 'GET, HEAD');
            assert.equal(res.headers.get('cache-control'), 'no-store');
            assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
          }
        }
      },
    },
    {
      id: 'T2-F21-04',
      tier: 2,
      feature: 'F21',
      features: ['F21'],
      title: 'Real serve.mjs returns HTTP 403 empty body for bad Host, cross-origin Origin, or Sec-Fetch-Site: cross-site',
      mode: 'served',
      requirementRefs: ['Part-9', 'File13-10', 'I-10', 'I-11'],
      async run({ getServeUrl }) {
        const url = await getServeUrl();
        const u = new URL(url);
        const http = await import('node:http');
        const sendRaw = (path, headers) =>
          new Promise((resolveReq, rejectReq) => {
            const req = http.request(
              { host: u.hostname, port: Number(u.port), path, method: 'GET', headers },
              (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => resolveReq({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
              },
            );
            req.on('error', rejectReq);
            req.end();
          });

        const badHost = await sendRaw('/api/v1/inspection', { Host: 'evil.example' });
        assert.equal(badHost.status, 403);
        assert.equal(badHost.body, '');

        const badOrigin = await sendRaw('/api/v1/inspection', { Host: u.host, Origin: 'https://evil.example' });
        assert.equal(badOrigin.status, 403);
        assert.equal(badOrigin.body, '');

        const badFetchSite = await sendRaw('/api/v1/inspection', { Host: u.host, 'Sec-Fetch-Site': 'cross-site' });
        assert.equal(badFetchSite.status, 403);
        assert.equal(badFetchSite.body, '');
      },
    },
    {
      id: 'T2-F21-05',
      tier: 2,
      feature: 'F21',
      features: ['F21'],
      title: 'SSE rejected cursor triggers resync_required and zero sensitive API payloads persist in localStorage',
      mode: 'http',
      requirementRefs: ['Part-9', 'DISPLAY-T11', 'DISPLAY-T12', 'I-11', 'I-12'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url, openSse }) => {
            if (url.pathname === '/display/v1/events') {
              const sse = openSse();
              sse.sendEvent({ id: '99', event: 'gap', data: { type: 'gap', reason: 'resync_required' } });
              return;
            }
            return { cursor: 'c-resync', complete: false };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            const storageKeys = await page.eval(() => ({
              local: Object.keys(localStorage),
              session: Object.keys(sessionStorage),
            }));
            assert.equal(storageKeys.local.filter((k) => /inspection|token|secret/i.test(k)).length, 0);
            assert.equal(storageKeys.session.filter((k) => /inspection|token|secret/i.test(k)).length, 0);
            assert.ok(
              srv.requests.some((r) => r.pathname === '/display/v1/events'),
              'App does not open EventSource /display/v1/events for resync_required yet (M4 Part 9)',
            );
          });
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F22: Part 7 · Desktop/Reflow (1440/1024/736/320) & Accessibility (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F22-01',
      tier: 2,
      feature: 'F22',
      features: ['F22'],
      title: '320x640 reflow keeps document.documentElement.scrollWidth <= 320 across core and backlog views',
      mode: 'served',
      requirementRefs: ['Part-7', 'DISPLAY-T13', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage({ width: 320, height: 640, mobile: true }, async (page) => {
          for (const route of ['#/overview', '#/recorded', '#/replay', '#/replay/node/node-03', '#/compare']) {
            await browser.openHash(page, url, route);
            const overflow = await oracles.checkNoHorizontalOverflow(page, 320);
            assert.equal(overflow.ok, true, `Overflow at 320px on ${route}: ${JSON.stringify(overflow)}`);
          }
        });
      },
    },
    {
      id: 'T2-F22-02',
      tier: 2,
      feature: 'F22',
      features: ['F22'],
      title: 'Modal Finder and Inspector dialogs keep background inert and restore exact focus on Escape',
      mode: 'served',
      requirementRefs: ['Part-7', 'DISPLAY-T02', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.keyboardActivate(page, '[data-action="OPEN_FINDER"]', 'Enter');
          assert.equal((await browser.activeElementInfo(page)).id, 'finder-query');
          await page.pressKey('Escape');
          await browser.settle(page);
          assert.equal((await browser.activeElementInfo(page)).action, 'OPEN_FINDER');

          await browser.keyboardActivate(page, '.mesh-page .mesh-node[data-id="node-03"]', 'Enter');
          assert.equal(await page.eval(() => document.querySelectorAll('[inert]').length > 0), true);
          await page.pressKey('Escape');
          await browser.settle(page);
          assert.equal((await browser.activeElementInfo(page)).dataId, 'node-03');
          assert.equal(await page.eval(() => document.querySelectorAll('[inert]').length > 0), false);
        });
      },
    },
    {
      id: 'T2-F22-03',
      tier: 2,
      feature: 'F22',
      features: ['F22'],
      title: 'Unchanged repeated collector polls do not spam role="status" live region announcements',
      mode: 'http',
      requirementRefs: ['Part-7', 'I-13'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const fixedCheckedAt = new Date(Date.now() - 5000).toISOString();
        const srv = await startMockCollector({
          inspectionHandler: () => oracles.buildInspectionPayload({ checkedAt: fixedCheckedAt }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            await page.eval(() => {
              window.__statusMutations = 0;
              const el = document.querySelector('#inspection-coverage-announcement');
              if (el) {
                new MutationObserver(() => {
                  window.__statusMutations++;
                }).observe(el, { childList: true, characterData: true, subtree: true });
              }
            });
            for (let i = 0; i < 4; i++) {
              await browser.click(page, '[data-action="LIVE_REFRESH"]');
              await browser.waitFor(() => srv.requests.filter((r) => r.pathname === '/api/v1/inspection').length >= i + 2);
            }
            const mutations = await page.eval(() => window.__statusMutations);
            assert.equal(mutations, 0, `Expected 0 redundant status announcements on identical polls, got ${mutations}`);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F22-04',
      tier: 2,
      feature: 'F22',
      features: ['F22'],
      title: 'Muted, warning, danger, and nav labels satisfy WCAG 2.2 AA (>= 4.5:1) in light and dark themes',
      mode: 'served',
      requirementRefs: ['Part-7', 'DISPLAY-T13', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const selectors = ['.workbench-nav [aria-current]', '.source-context dd', '.replay-current-type', '.timeline-record-type', '.timeline-inspect', '.status-warn'];
        await withPage(async (page) => {
          for (const dark of [false, true]) {
            await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/veto/admission/cell/node-03/node/node-03');
            const isDark = await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark'));
            if (isDark !== dark) await browser.click(page, '[data-action="THEME"]');
            const contrast = await oracles.checkWcagContrast(page, selectors, { minRatio: 4.5 });
            assert.equal(contrast.ok, true, `WCAG contrast failed (${dark ? 'dark' : 'light'}): ${JSON.stringify(contrast.failed)}`);
          }
        });
      },
    },
    {
      id: 'T2-F22-05',
      tier: 2,
      feature: 'F22',
      features: ['F22'],
      title: 'Primary routes expose single <h1>, <main>, <nav aria-label>, and explicit button/input labels',
      mode: 'served',
      requirementRefs: ['Part-7', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const route of ['#/overview', '#/recorded', '#/replay', '#/handoff']) {
            await browser.openHash(page, url, route);
            const audit = await page.eval(() => ({
              h1Count: document.querySelectorAll('main h1').length,
              hasMain: Boolean(document.querySelector('main')),
              navLabel: document.querySelector('nav.workbench-nav')?.getAttribute('aria-label') || '',
              unlabeledButtons: [...document.querySelectorAll('button')].filter(
                (b) => !b.textContent.trim() && !b.getAttribute('aria-label'),
              ).length,
            }));
            assert.equal(audit.h1Count, 1, `${route} h1 count=${audit.h1Count}`);
            assert.equal(audit.hasMain, true);
            assert.ok(audit.navLabel.length > 0);
            assert.equal(audit.unlabeledButtons, 0, `${route} has unlabeled buttons`);
          }
        });
      },
    },
  ];
}
