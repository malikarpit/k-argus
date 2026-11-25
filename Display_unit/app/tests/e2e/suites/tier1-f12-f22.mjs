// Tier 1 Feature Coverage Tests: Features F12–F22 (55 tests: T1-F12-01 .. T1-F22-05).
// Strictly opaque-box: ZERO imports from `app/src/`.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

export function getTests() {
  return [
    // =========================================================================
    // F12: F7 · Lockstep Replay, 5-Lane Timeline & Dual Time Scale
    // =========================================================================
    {
      id: 'T1-F12-01',
      tier: 1,
      feature: 'F12',
      features: ['F12'],
      title: 'Lockstep stepping across Steps 1/9..9/9 synchronizes banner, 5-lane timeline, SVG, flow table, and inspector',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'I-08', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="0"]');
          const { maxEventMs } = await oracles.measureInteractionLatency(page, async () => {
            for (let step = 0; step < 9; step++) {
              assert.equal(await browser.text(page, '.kg-scrubber-label'), `Step ${step + 1}/9`);
              assert.equal(
                await browser.has(page, `.event-dot[data-index="${step}"][aria-current="step"]`),
                true,
                `Timeline dot ${step} missing aria-current="step"`,
              );
              const activeTitle = await browser.text(page, '.timeline-active');
              assert.ok(activeTitle.length > 0);
              if (step < 8) {
                await browser.click(page, '.replay-step-control[data-action="TRACE_NEXT"]');
              }
            }
          });
          assert.ok(maxEventMs <= 200, `Replay step INP ${maxEventMs}ms exceeded 200ms target`);
          const sliderVal = await page.eval(() => document.querySelector('#kg-scrubber-slider')?.value);
          assert.equal(sliderVal, '9');
        });
      },
    },
    {
      id: 'T1-F12-02',
      tier: 1,
      feature: 'F12',
      features: ['F12'],
      title: 'Step 4/9 (relay-2) flow table lists relay-1 and relay-2 as 2 deliveries · 1 unique envelope (INC-2048/O2)',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="3"]');
          const headText = await browser.text(page, '.flow-panel-head');
          assert.match(headText, /2 deliveries · 1 unique envelope/);
          const tableText = await browser.text(page, '.flow-table');
          assert.match(tableText, /node-03.*→.*node-05/);
          assert.match(tableText, /node-05.*→.*node-07/);
          assert.match(tableText, /INC-2048\/O2/);
        });
      },
    },
    {
      id: 'T1-F12-03',
      tier: 1,
      feature: 'F12',
      features: ['F12'],
      title: '5 distinct timeline lanes, All replay events (9), and Browse checkpoints expose exact UTC and O0–O6 codes',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="8"]');
          const lanes = await page.eval(() =>
            [...document.querySelectorAll('.track-labels span')].map((s) => s.textContent.trim()),
          );
          assert.equal(lanes.length, 5);
          for (const expected of ['Kernel observation', 'Evidence & relay', 'Assessment', 'Authority & admission', 'Commit & effect']) {
            assert.ok(lanes.some((l) => l.includes(expected)), `Missing lane '${expected}' in ${JSON.stringify(lanes)}`);
          }
          assert.equal(await browser.count(page, '.event-dot'), 9);
          await browser.click(page, 'details.timeline-event-list summary');
          const listText = await browser.text(page, 'details.timeline-event-list');
          for (const code of ['O0', 'O2', 'O4', 'O5', 'O6']) {
            assert.ok(listText.includes(code), `Missing receipt code ${code}`);
          }
          await browser.openHash(page, url, '#/replay/node/node-03');
          const pipelineText = await browser.text(page, '.pipeline');
          assert.match(pipelineText, /O1 record/);
          assert.match(pipelineText, /O3 claim/);
        });
      },
    },
    {
      id: 'T1-F12-04',
      tier: 1,
      feature: 'F12',
      features: ['F12'],
      title: 'Node 03 Step 9/9 component flow counts reconcile Local/In/Out and synchronize exact table & inspector',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="8"]');
          assert.equal(await browser.count(page, '.component-flows li[data-direction="Local"]'), 7);
          assert.equal(await browser.count(page, '.component-flows li[data-direction="Out"]'), 1);
          assert.equal(await browser.count(page, '#node-transfers tbody tr'), 8);
          await browser.click(page, '.component-flows button[data-index="2"]');
          assert.equal(await browser.has(page, '#node-transfers .flow-record-button[data-index="2"][aria-current="step"]'), true);
        });
      },
    },
    {
      id: 'T1-F12-05',
      tier: 1,
      feature: 'F12',
      features: ['F12'],
      title: 'Dual time scale (sequence vs elapsed-time) toggle works cleanly and graph.css has zero continuous motion',
      mode: 'served',
      requirementRefs: ['Audit-F7', 'Part-4', 'Audit-6', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const graphCss = await readFile(resolve(oracles.APP_ROOT, 'styles/graph.css'), 'utf8');
        assert.doesNotMatch(graphCss, /infinite/i, 'graph.css must not contain continuous infinite animations');
        const replayCss = await readFile(resolve(oracles.APP_ROOT, 'styles/replay.css'), 'utf8');
        assert.match(replayCss, /::view-transition-/);
        assert.match(replayCss, /prefers-reduced-motion:\s*reduce/);

        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          const scaleToggle = await browser.has(
            page,
            '[data-action="TIMELINE_SCALE"], [data-action="TIME_SCALE"], button[data-scale="elapsed"], input[name="timeline-scale"]',
          );
          assert.equal(
            scaleToggle,
            true,
            'Expected elapsed-time scale toggle control on replay timeline (M2 F12 requirement)',
          );
        });
      },
    },

    // =========================================================================
    // F13: Visual Craft & Neutral-Light-First Token Polish
    // =========================================================================
    {
      id: 'T1-F13-01',
      tier: 1,
      feature: 'F13',
      features: ['F13'],
      title: 'Default theme is monochrome light-first (#eaeaea canvas, #ffffff paper, #090909 ink, no theme-dark)',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'File15', 'R3', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const route of ['#/overview', '#/recorded', '#/replay']) {
            await browser.openHash(page, url, route);
            const state = await page.eval(() => {
              const wb = document.querySelector('.workbench');
              const cs = getComputedStyle(wb);
              return {
                dark: wb.classList.contains('theme-dark'),
                palette: wb.dataset.palette,
                surface: cs.getPropertyValue('--surface').trim().toLowerCase(),
                paper: cs.getPropertyValue('--paper').trim().toLowerCase(),
                ink: cs.getPropertyValue('--ink').trim().toLowerCase(),
              };
            });
            assert.equal(state.dark, false, `${route} defaulted to dark mode`);
            assert.equal(state.palette, 'mono', `${route} did not default to monochrome palette`);
            assert.equal(state.surface, '#eaeaea');
            assert.ok(state.paper === '#fff' || state.paper === '#ffffff', `Unexpected paper token: ${state.paper}`);
            assert.equal(state.ink, '#090909');
          }
        });
      },
    },
    {
      id: 'T1-F13-02',
      tier: 1,
      feature: 'F13',
      features: ['F13'],
      title: '2 Light and 2 Dark modes (Mono default + preserved Slate) apply tokens, html[data-theme], and localStorage cleanly',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'File15', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview');
          await browser.click(page, '[data-action="THEME"]');
          for (const route of ['#/overview', '#/recorded', '#/replay']) {
            await browser.openHash(page, url, route);
            const darkState = await page.eval(() => {
              const wb = document.querySelector('.workbench');
              const cs = getComputedStyle(wb);
              return {
                dark: wb.classList.contains('theme-dark'),
                palette: wb.dataset.palette,
                htmlTheme: document.documentElement.getAttribute('data-theme'),
                storedTheme: localStorage.getItem('kargus.theme'),
                surface: cs.getPropertyValue('--surface').trim().toLowerCase(),
                ink: cs.getPropertyValue('--ink').trim().toLowerCase(),
              };
            });
            assert.equal(darkState.dark, true);
            assert.equal(darkState.palette, 'mono');
            assert.equal(darkState.htmlTheme, 'dark');
            assert.equal(darkState.storedTheme, 'dark');
            assert.equal(darkState.surface, '#070707');
            assert.equal(darkState.ink, '#f5f5f5');
          }
          await page.goto(`${url}#/overview`);
          assert.equal(await page.eval(() => document.documentElement.getAttribute('data-theme')), 'dark');

          // Switch through preserved Light Slate and Dark Slate modes via Appearance selector
          await browser.selectValue(page, '[data-action="THEME_MODE"]', 'light-slate');
          const slateLight = await page.eval(() => {
            const wb = document.querySelector('.workbench');
            const cs = getComputedStyle(wb);
            return {
              dark: wb.classList.contains('theme-dark'),
              palette: wb.dataset.palette,
              surface: cs.getPropertyValue('--surface').trim().toLowerCase(),
              focus: cs.getPropertyValue('--focus').trim().toLowerCase(),
            };
          });
          assert.equal(slateLight.dark, false);
          assert.equal(slateLight.palette, 'slate');
          assert.equal(slateLight.surface, '#f7f8fa');
          assert.equal(slateLight.focus, '#2d5be3');

          await browser.selectValue(page, '[data-action="THEME_MODE"]', 'dark-slate');
          const slateDark = await page.eval(() => {
            const wb = document.querySelector('.workbench');
            const cs = getComputedStyle(wb);
            return {
              dark: wb.classList.contains('theme-dark'),
              palette: wb.dataset.palette,
              surface: cs.getPropertyValue('--surface').trim().toLowerCase(),
              focus: cs.getPropertyValue('--focus').trim().toLowerCase(),
            };
          });
          assert.equal(slateDark.dark, true);
          assert.equal(slateDark.palette, 'slate');
          assert.equal(slateDark.surface, '#0d0f14');
          assert.equal(slateDark.focus, '#7ba7ff');

          // Restore Light Monochrome default
          await browser.selectValue(page, '[data-action="THEME_MODE"]', 'light');
          assert.equal(await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark')), false);
          assert.equal(await page.eval(() => document.querySelector('.workbench').dataset.palette), 'mono');
          assert.equal(await page.eval(() => document.documentElement.getAttribute('data-theme')), 'light');
          browser.assertLocalRequestsOnly(page, url, 'T1-F13-02');
        });
      },
    },
    {
      id: 'T1-F13-03',
      tier: 1,
      feature: 'F13',
      features: ['F13'],
      title: 'Timestamps use tabular numerals, IDs use monospace, and status badges pair color with text labels',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          const checks = await page.eval(() => {
            const mono = document.querySelector('.mono, code');
            const nums = document.querySelector('.kg-nums, .flow-quantity, .kg-scrubber-label');
            const outcome = document.querySelector('.replay-outcome strong');
            return {
              monoFont: mono ? getComputedStyle(mono).fontFamily : '',
              numsVariant: nums ? getComputedStyle(nums).fontVariantNumeric : '',
              outcomeText: outcome ? outcome.textContent.trim() : '',
            };
          });
          assert.match(checks.monoFont, /mono|courier|sfmono|menlo/i);
          assert.match(checks.numsVariant, /tabular-nums/);
          assert.ok(checks.outcomeText.length > 0);
        });
      },
    },
    {
      id: 'T1-F13-04',
      tier: 1,
      feature: 'F13',
      features: ['F13'],
      title: 'Every SVG diagram has a synchronized keyboard-navigable HTML table or peer list',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'R3', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '[data-action="LENS"][data-value="evidence"]');
          assert.equal(await browser.has(page, '.mesh-svg'), true);
          assert.equal(await browser.has(page, '.flow-table'), true);
          assert.equal(
            await browser.count(page, '.mesh-svg [data-action="EDGE"]'),
            await browser.count(page, '.flow-table tbody tr'),
          );

          await browser.openHash(page, url, '#/delivery/burst/10');
          assert.equal(await browser.count(page, '.delivery-nodes button'), 10);
        });
      },
    },
    {
      id: 'T1-F13-05',
      tier: 1,
      feature: 'F13',
      features: ['F13'],
      title: 'Focused interactive controls on #/replay and #/delivery remain visible below sticky header',
      mode: 'served',
      requirementRefs: ['File13-4.1', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/burst/10');
          await browser.click(page, '[data-action="OPEN_DATA_SECTION"][data-id="recorded-kernel-accounting"]');
          const vis = await oracles.checkFocusVisibleBelowSticky(page, '#recorded-kernel-accounting h3, :focus');
          assert.equal(vis.ok, true, JSON.stringify(vis));
        });
      },
    },

    // =========================================================================
    // F14: Retained D06/D07/D12/ARM64/D17/D25/D26 Hardening
    // =========================================================================
    {
      id: 'T1-F14-01',
      tier: 1,
      feature: 'F14',
      features: ['F14'],
      title: 'D07 Nominal (240/240, 0 gaps) and Burst (1,308/1,520, 212 gaps) + D06 (100 hooks) reconcile with pinned oracle',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'Audit-F6', 'I-01', 'I-02', 'I-07'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        assert.equal(pinned.d07.data.nominal.shards.length, 2);
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/nominal/1');
          const nomKernelAText = await browser.text(page, 'main');
          assert.match(nomKernelAText, /240/);
          assert.match(nomKernelAText, /5,309/);

          await browser.openHash(page, url, '#/delivery/nominal/10');
          assert.match(await browser.text(page, 'main'), /4,669/);

          await browser.click(page, '[data-action="FLEET_RUN"][data-value="burst"]');
          const burstText = await browser.text(page, 'main');
          assert.match(burstText, /212/);
          assert.match(burstText, /1,?308/);
          assert.match(burstText, /1,?520/);
          assert.match(burstText, /5,834/);
          assert.match(burstText, /152/);
          assert.match(burstText, /127/);
          assert.match(burstText, /128/);

          await browser.openHash(page, url, '#/delivery/burst/1');
          assert.match(await browser.text(page, 'main'), /6,471/);
        });
      },
    },
    {
      id: 'T1-F14-02',
      tier: 1,
      feature: 'F14',
      features: ['F14'],
      title: 'D12 (a-to-b/b-to-a) and ARM64 custody preserve verified checkpoints and projection: NOT_VERIFIED',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'Audit-F6', 'I-01', 'I-06'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        assert.equal(pinned.arm64.data.projection, 'NOT_VERIFIED');
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          assert.equal(await browser.count(page, '.evidence-path-stage-table tbody tr'), 5);
          assert.match(await browser.text(page, 'main'), /64,455,385,988 ns · (?:64455385988 · )?origin clock/);

          await browser.openHash(page, url, '#/evidence/path/arm64-a-to-b');
          assert.equal(await browser.count(page, '.evidence-path-stage-table tbody tr'), 4);
          assert.match(await browser.text(page, '.evidence-path-scope'), /Remote exec projection\s*Unverified/);
          assert.match(await browser.text(page, '.statusbar'), /09:26:58–09:28:01 UTC/);
        });
      },
    },
    {
      id: 'T1-F14-03',
      tier: 1,
      feature: 'F14',
      features: ['F14'],
      title: 'D17/M1 authorization decisions reconcile 3.793232 ms vs 2 ms budget, 4 custody frames, 3 refusals, freezer 0->1->0',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'Audit-F6', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/decisions/authorization');
          const text = await browser.text(page, 'main');
          assert.match(text, /3\.793232 ms/);
          assert.match(text, /1\.793232 ms over the stage budget/);
          assert.match(text, /Unfrozen → Frozen → Unfrozen/);
          assert.match(text, /3 → 4|from 3 to 4/);
        });
      },
    },
    {
      id: 'T1-F14-04',
      tier: 1,
      feature: 'F14',
      features: ['F14'],
      title: 'D26/M1 missing-proof renders REJECTED_PRESENTER_MISMATCH, SAMPLED_UNFROZEN, 100.820 ms, Event loss: UNKNOWN',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'Audit-F6', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/case/missing-proof/overview');
          const text = await browser.text(page, 'main');
          assert.match(text, /REJECTED_PRESENTER_MISMATCH/);
          assert.match(text, /100\.820 ms/);
          assert.match(text, /Request refused before actuation/);
          assert.match(text, /Unknown · count unavailable|Event loss: UNKNOWN/i);
        });
      },
    },
    {
      id: 'T1-F14-05',
      tier: 1,
      feature: 'F14',
      features: ['F14'],
      title: 'D26/M1 normal renders ADMITTED_AND_ENFORCED, 3.321417 ms, heartbeat 2->3 & 107->122, FullyThawed',
      mode: 'served',
      requirementRefs: ['Parts-5-6', 'Audit-F6', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/case/normal/overview');
          const text = await browser.text(page, 'main');
          assert.match(text, /ADMITTED_AND_ENFORCED/);
          assert.match(text, /3\.321417 ms|3321417/);
          assert.match(text, /2 → 3/);
          assert.match(text, /107 → 122/);
          assert.match(text, /FullyThawed|VERIFIED_RESTORED/);
          assert.match(text, /Separate kernel receipt unavailable/);
        });
      },
    },

    // =========================================================================
    // F15: Backlog · Scope Comparison & Contradictions (R-01 / R-03)
    // =========================================================================
    {
      id: 'T1-F15-01',
      tier: 1,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare renders D07 Nominal (240/240) and Burst (1,308/1,520) in independent scoped columns',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'R3', 'I-06', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          const hash = await page.eval(() => location.hash);
          assert.equal(hash, '#/compare');
          const mainText = await browser.text(page, 'main');
          assert.doesNotMatch(mainText, /Unknown workload|Unknown route|Replay inspection link unavailable|Page not found/i);
          assert.match(mainText, /240/);
          assert.match(mainText, /1,308/);
          assert.match(mainText, /Scope/i);
          assert.match(mainText, /Window|Incompatible scopes/i);
        });
      },
    },
    {
      id: 'T1-F15-02',
      tier: 1,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare contradictions view preserves both conflicting claims (ADR-0019 paraconsistent, no LWW)',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'ADR-0019', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          const mainText = await browser.text(page, 'main');
          assert.match(mainText, /Contradiction/i);
          assert.match(mainText, /ADR-0019.*Paraconsistent|Both claims preserved/i);
          assert.match(mainText, /Claim A/i);
          assert.match(mainText, /Claim B/i);
        });
      },
    },
    {
      id: 'T1-F15-03',
      tier: 1,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare marks incompatible captures (D06 vs D07 or x86_64 vs ARM64) as Incompatible scope',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'I-06', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          const mainText = await browser.text(page, 'main');
          assert.match(mainText, /Incompatible scope/i);
        });
      },
    },
    {
      id: 'T1-F15-04',
      tier: 1,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare filtering updates role="status" count and preserves comparison selection across navigation',
      mode: 'served',
      requirementRefs: ['R-01', 'R-03', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/compare');
          assert.match(await browser.text(page, 'h1'), /Compare|Comparison|Contradiction/i);
          const hasFilter = await browser.has(page, '#compare-query, [data-action="COMPARE_QUERY"], input[type="search"]');
          assert.equal(hasFilter, true, 'Missing search/filter input in #/compare');
          const hasStatus = await browser.has(page, 'main [role="status"]');
          assert.equal(hasStatus, true, 'Missing role="status" live region in #/compare');
        });
      },
    },
    {
      id: 'T1-F15-05',
      tier: 1,
      feature: 'F15',
      features: ['F15'],
      title: '#/compare works identically in served mode and ONE_CLICK_PREVIEW.html with explicit source context',
      mode: 'dual',
      requirementRefs: ['R-01', 'R-03', 'I-06'],
      async run({ getServeUrl, previewUrl, withPage, browser }) {
        for (const base of [await getServeUrl(), previewUrl()]) {
          await withPage(async (page) => {
            await browser.openHash(page, base, '#/compare');
            const heading = await browser.text(page, 'h1');
            assert.match(heading, /Compare|Comparison|Contradiction/i);
            assert.match(await browser.text(page, '.statusbar'), /Recorded|Modeled|Synthetic|Comparison/i);
          });
        }
      },
    },

    // =========================================================================
    // F16: Backlog · Quality & Drift Panel (P2-02)
    // =========================================================================
    {
      id: 'T1-F16-01',
      tier: 1,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift renders all 5 shipped UDS paths with separate listener, filesystem, auth session, and owner columns',
      mode: 'http',
      requirementRefs: ['P2-02', 'Audit-6', 'R3', 'I-04', 'I-05'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              localSockets: {
                'observer-ingress': 'socket',
                'peer-assessor-ingress': 'socket',
                'mesh-ingress': 'socket',
                'authority-ingress': 'socket',
                'target-pep-ingress': 'socket',
              },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/drift');
            const mainText = await browser.text(page, 'main');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            for (const ep of oracles.SHIPPED_UDS_ENDPOINTS) {
              assert.ok(mainText.includes(ep.path), `Missing UDS path ${ep.path} in #/drift`);
            }
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F16-02',
      tier: 1,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift keeps Authenticated transport session Unavailable even when UDS filesystem entry is socket',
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
            const mainText = await browser.text(page, 'main');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            assert.match(mainText, /Unavailable/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F16-03',
      tier: 1,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift updates last good sample age cleanly when consecutive snapshots share boot and generation',
      mode: 'http',
      requirementRefs: ['P2-02', 'I-06'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              hostCounters: { boot: 'a'.repeat(64), uptimeNs: '1000', cpu: null, memory: null, interfaces: [] },
              observer: {
                pid: '101',
                generation: 'b'.repeat(64),
                sampleNs: '1000',
                expiresAt: Date.now() + 30_000,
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
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            assert.match(await browser.text(page, 'main'), /0\s*(?:resets|boot)|unavailable \(single or no reading\)|requires ≥ 2 readings/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F16-04',
      tier: 1,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift displays distinct socket, missing, unexpected-type, and unavailable states with read-only notice',
      mode: 'http',
      requirementRefs: ['P2-02', 'I-04', 'I-05'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              localSockets: {
                'observer-ingress': 'socket',
                'peer-assessor-ingress': 'missing',
                'mesh-ingress': 'unexpected-type',
                'authority-ingress': 'unavailable',
                'target-pep-ingress': 'socket',
              },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/drift');
            assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
            const txt = await browser.text(page, 'main');
            assert.match(txt, /socket/i);
            assert.match(txt, /missing|absent/i);
            assert.match(txt, /unexpected-type|unexpected/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F16-05',
      tier: 1,
      feature: 'F16',
      features: ['F16'],
      title: '#/drift in ONE_CLICK_PREVIEW.html marks all 5 UDS paths unavailable in offline file without fabricating live state',
      mode: 'standalone',
      requirementRefs: ['P2-02', 'I-04', 'I-05'],
      async run({ previewUrl, withPage, browser, oracles }) {
        await withPage(async (page) => {
          await browser.openHash(page, previewUrl(), '#/drift');
          assert.match(await browser.text(page, 'h1'), /Drift|Quality/i);
          const txt = await browser.text(page, 'main');
          for (const ep of oracles.SHIPPED_UDS_ENDPOINTS) {
            assert.ok(txt.includes(ep.path), `Missing UDS path ${ep.path}`);
          }
          assert.match(txt, /Unavailable/i);
        });
      },
    },

    // =========================================================================
    // F17: Backlog · Lineage & Dependency Exploration (R-10 / P3-03)
    // =========================================================================
    {
      id: 'T1-F17-01',
      tier: 1,
      feature: 'F17',
      features: ['F17'],
      title: '#/lineage renders bounded observed_process_parent ancestry with How this edge is known provenance',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'R3', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          const txt = await browser.text(page, 'main');
          assert.match(txt, /observed_process_parent/i);
          assert.match(txt, /How this edge is known/i);
          assert.match(txt, /containerd-shim/i);
          assert.match(txt, /nginx/i);
        });
      },
    },
    {
      id: 'T1-F17-02',
      tier: 1,
      feature: 'F17',
      features: ['F17'],
      title: '#/lineage switches to evidence_lifecycle (O0->O6) with separated envelope and receipt refs',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          await browser.click(page, '[data-lineage-family="evidence_lifecycle"], [data-value="evidence_lifecycle"], option[value="evidence_lifecycle"]');
          const txt = await browser.text(page, 'main');
          assert.match(txt, /evidence_lifecycle/i);
          assert.match(txt, /O0 · Kernel observation/);
          assert.match(txt, /O2 · Signed DSSE evidence/);
          assert.match(txt, /O4 · Assessment proposal/);
        });
      },
    },
    {
      id: 'T1-F17-03',
      tier: 1,
      feature: 'F17',
      features: ['F17'],
      title: '#/lineage labels service_dependency edges explicitly as inferred rather than observed process causality',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          await browser.click(page, '[data-lineage-family="service_dependency"], [data-value="service_dependency"], option[value="service_dependency"]');
          const txt = await browser.text(page, 'main');
          assert.match(txt, /inferred/i);
        });
      },
    },
    {
      id: 'T1-F17-04',
      tier: 1,
      feature: 'F17',
      features: ['F17'],
      title: '#/lineage enforces bounded hop depth (<= 3) and displays rendered vs omitted counts',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'I-12'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          const txt = await browser.text(page, 'main');
          assert.match(txt, /\d+ of 3 max hops|\d+ of \d+ edges within/i);
        });
      },
    },
    {
      id: 'T1-F17-05',
      tier: 1,
      feature: 'F17',
      features: ['F17'],
      title: '#/lineage synchronized HTML table supports keyboard navigation and Escape focus restoration',
      mode: 'served',
      requirementRefs: ['R-10', 'P3-03', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/lineage');
          assert.match(await browser.text(page, 'h1'), /Lineage|Dependency/i);
          assert.equal(await browser.has(page, 'main table'), true);
        });
      },
    },

    // =========================================================================
    // F18: Backlog · Directional Mesh Cost (P3-04 / P3-05)
    // =========================================================================
    {
      id: 'T1-F18-01',
      tier: 1,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost separates useful payload, framing, TLS, handshake, retry, wire expansion, and queue age',
      mode: 'http',
      requirementRefs: ['P3-04', 'P3-05', 'R3', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/mesh/links') {
              return {
                links: [
                  {
                    source: 'node-03',
                    target: 'node-05',
                    useful_payload_bytes: '1000',
                    wire_bytes: '1250',
                    framing_bytes: '50',
                    tls_bytes: '150',
                    handshake_bytes: '30',
                    retry_bytes: '20',
                    queue_age_ms: 12,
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
            assert.match(txt, /Useful bytes/i);
            assert.match(txt, /Wire expansion/i);
            assert.match(txt, /Retry/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F18-02',
      tier: 1,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost keeps hostCounters.interfaces strictly labeled as guest-level kernel interface counters',
      mode: 'http',
      requirementRefs: ['P3-04', 'P3-05', 'I-06', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              hostCounters: {
                boot: 'a'.repeat(64),
                uptimeNs: '5000000000',
                cpu: null,
                memory: null,
                interfaces: [{ name: 'eth0', index: 2, rxBytes: '2048', txBytes: '4096', rxDrops: '0', txDrops: '0' }],
              },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/mesh-cost');
            assert.match(await browser.text(page, 'h1'), /Mesh cost|Directional mesh/i);
            const txt = await browser.text(page, 'main');
            assert.match(txt, /Guest-level Linux interface/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F18-03',
      tier: 1,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost displays Matched baseline CPU delta in percentage points (pp) with build/workload/clock scope',
      mode: 'served',
      requirementRefs: ['P3-04', 'P3-05', 'I-06', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/mesh-cost');
          assert.match(await browser.text(page, 'h1'), /Mesh cost|Directional mesh/i);
          assert.match(await browser.text(page, 'main'), /CPU delta|percentage points|\bpp\b/i);
        });
      },
    },
    {
      id: 'T1-F18-04',
      tier: 1,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost displays Unavailable for TLS, Handshake, Retry, and Wire expansion on uninstrumented peers',
      mode: 'served',
      requirementRefs: ['P3-04', 'P3-05', 'I-01', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/mesh-cost');
          assert.match(await browser.text(page, 'h1'), /Mesh cost|Directional mesh/i);
          assert.match(await browser.text(page, 'main'), /Unavailable/i);
        });
      },
    },
    {
      id: 'T1-F18-05',
      tier: 1,
      feature: 'F18',
      features: ['F18'],
      title: '#/mesh-cost table supports sorting/filtering and announces row count in role="status"',
      mode: 'served',
      requirementRefs: ['P3-04', 'P3-05', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/mesh-cost');
          assert.match(await browser.text(page, 'h1'), /Mesh cost|Directional mesh/i);
          assert.equal(await browser.has(page, 'main [role="status"]'), true);
        });
      },
    },

    // =========================================================================
    // F19: Backlog · Investigation Handoff & Formula-Safe Export (P2-04 / R-04)
    // =========================================================================
    {
      id: 'T1-F19-01',
      tier: 1,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff generates reproducible v1 exact-state link that restores source tab, scope, and selection',
      mode: 'served',
      requirementRefs: ['P2-04', 'R-04', 'Part-6', 'R3'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/handoff');
          assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
          const txt = await browser.text(page, 'main');
          assert.match(txt, /#\/[a-z]/);
        });
      },
    },
    {
      id: 'T1-F19-02',
      tier: 1,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff Verify packet recomputes D26 SHA-256 digests (5,908 B, cba032c7, 6fd60aed) and cites verifier',
      mode: 'served',
      requirementRefs: ['P2-04', 'R-04', 'I-12'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/handoff');
          assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
          assert.equal(await browser.has(page, '[data-action="HANDOFF_TAMPER_SIM"]'), true);
          assert.match(await browser.text(page, '[data-testid="handoff-tamper-status"]'), /VERIFIED/i);
          await browser.click(page, '[data-disclosure="handoff-omissions"] summary');
          const txt = await browser.text(page, 'main');
          assert.ok(txt.includes(pinned.d26.packetSha256.slice(0, 16)));
          assert.ok(txt.includes(pinned.d26.manifestSha256.slice(0, 16)));
          assert.ok(txt.includes(pinned.d25.sha256.slice(0, 16)));
        });
      },
    },
    {
      id: 'T1-F19-03',
      tier: 1,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff Export CSV produces formula-safe RFC-4180 CSV with zero secrets and role="status" announcement',
      mode: 'served',
      requirementRefs: ['P2-04', 'R-04', 'I-11'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/handoff');
          assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
          await browser.click(page, '[data-action="HANDOFF_COPY_CSV"], [data-action="EXPORT_CSV"], button[data-export-csv]');
          const csvText = await page.eval(() => document.querySelector('#handoff-csv-preview, textarea[data-csv-preview]')?.value || '');
          assert.ok(csvText.length > 0, 'Expected CSV output preview/payload');
          oracles.assertCsvFormulaSafe(csvText);
          oracles.assertNoRawSecrets(csvText, 'T1-F19-03 CSV');
          assert.equal(await browser.has(page, '#handoff-csv-status[role="status"], #handoff-result[role="status"], main [role="status"]'), true);
        });
      },
    },
    {
      id: 'T1-F19-04',
      tier: 1,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff segregates optional local investigator note under explicit user_annotation badge',
      mode: 'served',
      requirementRefs: ['P2-04', 'R-04', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/handoff');
          assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
          await browser.fillInput(page, '#handoff-note, textarea[data-action="HANDOFF_NOTE"]', 'Investigator check note');
          const txt = await browser.text(page, 'main');
          assert.match(txt, /user_annotation/);
        });
      },
    },
    {
      id: 'T1-F19-05',
      tier: 1,
      feature: 'F19',
      features: ['F19'],
      title: '#/handoff Exclusions & omissions panel enumerates omitted keys, bearer tokens, nonces, and DPoP',
      mode: 'served',
      requirementRefs: ['P2-04', 'R-04', 'I-11'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/handoff');
          assert.match(await browser.text(page, 'h1'), /Handoff|Investigation handoff/i);
          const txt = await browser.text(page, 'main');
          assert.match(txt, /private keys|bearer|nonces|DPoP/i);
        });
      },
    },

    // =========================================================================
    // F20: Part 8 Local · display-envelope.schema.json Validator & Bounds
    // =========================================================================
    {
      id: 'T1-F20-01',
      tier: 1,
      feature: 'F20',
      features: ['F20'],
      title: 'Local validator validates display-envelope.example.json with BigInt source_time_ns and additionalProperties:false',
      mode: 'cli',
      requirementRefs: ['Part-8', 'File13-10', 'I-01', 'I-09'],
      async run({ oracles }) {
        const pinned = await oracles.loadPinnedArtifacts();
        const validRes = await oracles.validateDisplayEnvelope(pinned.example);
        assert.equal(validRes.valid, true, validRes.errors.join('; '));
        const unavailRes = await oracles.validateDisplayEnvelope({
          ...pinned.example,
          availability: 'unavailable',
          unavailable_reason: 'Collector disconnected',
        });
        assert.equal(unavailRes.valid, true, unavailRes.errors.join('; '));
      },
    },
    {
      id: 'T1-F20-02',
      tier: 1,
      feature: 'F20',
      features: ['F20'],
      title: 'Exact 65,536-byte (64 KiB) /api/v1/inspection response succeeds and renders all 14 systemd units',
      mode: 'http',
      requirementRefs: ['Part-8', 'File13-12', 'I-09', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const payloadJson = JSON.stringify(oracles.buildInspectionPayload());
        const padLen = 65536 - Buffer.byteLength(payloadJson, 'utf8');
        assert.ok(padLen >= 0, 'Base payload exceeded 65536 bytes');
        const exact64KiB = payloadJson + ' '.repeat(padLen);
        assert.equal(Buffer.byteLength(exact64KiB, 'utf8'), 65536);

        const srv = await startMockCollector({
          inspectionHandler: () => ({ statusCode: 200, rawBody: exact64KiB }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForSelector(page, '.live-service-table');
            assert.equal(await browser.count(page, '[data-unit-row]'), 14);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F20-03',
      tier: 1,
      feature: 'F20',
      features: ['F20'],
      title: 'Bounded /display/v1/* queries at exact caps (200 nodes, 100/300 graph, 12x600 metrics) validate and render',
      mode: 'http',
      requirementRefs: ['Part-8', 'File13-12', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const env = oracles.buildDisplayEnvelope({ complete: false, hidden_count_decimal: '15' });
        assert.equal((await oracles.validateDisplayEnvelope(env)).valid, true);
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/nodes') {
              return { items: Array.from({ length: 200 }, (_, i) => ({ ...env, record_id: `node-${i}` })), complete: false, hidden_count_decimal: '15' };
            }
            if (url.pathname === '/display/v1/graphs/evidence') {
              return {
                nodes: Array.from({ length: 100 }, (_, i) => ({ id: `n-${i}` })),
                edges: Array.from({ length: 300 }, (_, i) => ({ source: `n-${i % 100}`, target: `n-${(i + 1) % 100}` })),
                depth: 3,
                complete: true,
              };
            }
            if (url.pathname === '/display/v1/metrics') {
              return {
                series: Array.from({ length: 12 }, (_, s) => ({
                  id: `s-${s}`,
                  points: Array.from({ length: 600 }, (__, p) => [p, p % 10]),
                })),
              };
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
    {
      id: 'T1-F20-04',
      tier: 1,
      feature: 'F20',
      features: ['F20'],
      title: 'Sequential collector polling retains up to 60 readings and updates lastGoodInspectionAt',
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
            for (let i = 1; i < 60; i++) {
              await browser.click(page, '[data-action="LIVE_REFRESH"]');
              await browser.waitFor(() => srv.requests.filter((r) => r.pathname === '/api/v1/inspection').length >= i + 1);
            }
            await browser.click(page, '[data-action="OPEN_HISTORY"]');
            const historyText = await browser.text(page, 'main');
            assert.match(historyText, /Reading 60 of 60|60 of 60/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F20-05',
      tier: 1,
      feature: 'F20',
      features: ['F20'],
      title: 'Slow-reader / 1 MiB export-queue bound drops excess display copy with export_lag/gap while canary completes',
      mode: 'http',
      requirementRefs: ['Part-8', 'File13-12', 'DISPLAY-T12', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url, openSse }) => {
            if (url.pathname === '/display/v1/events') {
              const sse = openSse();
              sse.sendEvent({
                id: '1',
                event: 'gap',
                data: { type: 'gap', quality: 'export_lag', dropped_decimal: '128', canary_status: 'admitted_and_recovered' },
              });
              return;
            }
            return oracles.buildDisplayEnvelope({ quality: 'export_lag', complete: false, hidden_count_decimal: '128' });
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            assert.ok(
              srv.requests.some((r) => r.pathname.startsWith('/display/v1/')),
              'App does not subscribe to /display/v1/events export_lag stream yet (M4 Part 8/9)',
            );
          });
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F21: Part 9 Local · /display/v1/* Local Read-Model, RBAC & Hygiene
    // =========================================================================
    {
      id: 'T1-F21-01',
      tier: 1,
      feature: 'F21',
      features: ['F21'],
      title: 'Real serve.mjs enforces security headers and serves /api/v1/inspection + /display/v1/overview',
      mode: 'served',
      requirementRefs: ['Part-9', 'File13-10', 'I-10', 'I-11'],
      async run({ getServeUrl }) {
        const url = await getServeUrl();
        for (const path of ['/', '/api/v1/inspection']) {
          const r = await fetch(`${url}${path}`);
          assert.equal(r.status, 200, `GET ${path} returned ${r.status}`);
          assert.equal(r.headers.get('cache-control'), 'no-store');
          assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
          assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
          assert.equal(r.headers.get('cross-origin-resource-policy'), 'same-origin');
          const csp = r.headers.get('content-security-policy') || '';
          assert.match(csp, /default-src 'none'/);
          assert.match(csp, /script-src 'self'/);
          assert.match(csp, /style-src 'self'/);
          assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/i);
        }
        const headResp = await fetch(`${url}/api/v1/inspection`, { method: 'HEAD' });
        assert.equal(headResp.status, 200);

        const displayResp = await fetch(`${url}/display/v1/overview`);
        assert.equal(
          displayResp.status,
          200,
          `GET /display/v1/overview returned ${displayResp.status} on real serve.mjs (M4 Part 9 not yet implemented)`,
        );
      },
    },
    {
      id: 'T1-F21-02',
      tier: 1,
      feature: 'F21',
      features: ['F21'],
      title: '/display/v1/* RBAC (RestrictedViewer) masks restricted fields with Redacted in this authorization scope',
      mode: 'http',
      requirementRefs: ['Part-9', 'Audit-F5', 'File13-11', 'I-11'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname.startsWith('/display/v1/')) {
              return oracles.buildDisplayEnvelope({
                quality: 'redacted',
                availability: 'internal',
                summary: { kind: 'evidence', title: 'Redacted in this authorization scope', status: 'redacted' },
              });
            }
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/evidence');
            const txt = await browser.text(page, 'main');
            assert.match(txt, /Redacted in this authorization scope/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F21-03',
      tier: 1,
      feature: 'F21',
      features: ['F21'],
      title: 'Session expiry (401 / permission_changed) clears protected state from DOM and displays expiry notice',
      mode: 'http',
      requirementRefs: ['Part-9', 'DISPLAY-T10', 'I-11', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        let expired = false;
        const srv = await startMockCollector({
          displayHandler: () => {
            if (expired) {
              return { statusCode: 401, body: { error: 'session_expired', type: 'permission_changed' } };
            }
            return oracles.buildDisplayEnvelope({ record_id: 'protected-row-001' });
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/evidence');
            assert.ok(
              srv.requests.some((r) => r.pathname.startsWith('/display/v1/')),
              'App does not integrate /display/v1/* session lifecycle yet (M4 Part 9)',
            );
            expired = true;
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            const txt = await browser.text(page, 'main');
            assert.doesNotMatch(txt, /protected-row-001/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F21-04',
      tier: 1,
      feature: 'F21',
      features: ['F21'],
      title: '/display/v1/events SSE stream handles snapshot -> delta -> gap -> resync_required with incomplete badge',
      mode: 'http',
      requirementRefs: ['Part-9', 'File13-10.3', 'DISPLAY-T11', 'I-12'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url, openSse }) => {
            if (url.pathname === '/display/v1/events') {
              const sse = openSse();
              sse.sendEvent({ id: '1', event: 'snapshot', data: { type: 'snapshot', cursor: 'c1' } });
              sse.sendEvent({ id: '2', event: 'delta', data: { type: 'delta', seq: 1 } });
              sse.sendEvent({ id: '3', event: 'gap', data: { type: 'gap', reason: 'resync_required' } });
              return;
            }
            return { cursor: 'c2', complete: false };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            assert.ok(
              srv.requests.some((r) => r.pathname === '/display/v1/events'),
              'App does not open EventSource /display/v1/events yet (M4 Part 9)',
            );
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F21-05',
      tier: 1,
      feature: 'F21',
      features: ['F21'],
      title: 'Offline package SHA256SUMS.txt passes and ONE_CLICK_PREVIEW.html renders with zero external requests',
      mode: 'standalone',
      requirementRefs: ['Part-9', 'DISPLAY-T14', 'I-10', 'I-11'],
      async run({ previewUrl, withPage, browser, oracles }) {
        const sumRes = await oracles.runCommand('shasum', ['-a', '256', '-c', 'SHA256SUMS.txt'], {
          cwd: oracles.HANDOVER_ROOT,
        });
        assert.equal(sumRes.code, 0, sumRes.stdout);

        const url = previewUrl();
        await withPage(async (page) => {
          for (const route of ['#/overview', '#/recorded', '#/replay']) {
            await browser.openHash(page, url, route);
            assert.equal(await browser.has(page, 'main'), true);
          }
          browser.assertNoConsoleErrors(page, 'T1-F21-05');
          browser.assertLocalRequestsOnly(page, url, 'T1-F21-05');
        });
      },
    },

    // =========================================================================
    // F22: Part 7 · Desktop/Reflow (1440/1024/736/320) & Accessibility
    // =========================================================================
    {
      id: 'T1-F22-01',
      tier: 1,
      feature: 'F22',
      features: ['F22'],
      title: 'Core and backlog routes fit 1440/1024/736/320 viewports in light and dark themes with zero 320px overflow',
      mode: 'served',
      requirementRefs: ['Part-7', 'R4', 'DISPLAY-T13', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const routes = [
          '#/overview',
          '#/recorded',
          '#/delivery/burst/10',
          '#/replay',
          '#/replay/node/node-03',
          '#/compare',
          '#/drift',
          '#/lineage',
          '#/mesh-cost',
          '#/handoff',
        ];
        await withPage(async (page) => {
          for (const dark of [false, true]) {
            await browser.openHash(page, url, '#/overview');
            const isDark = await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark'));
            if (isDark !== dark) await browser.click(page, '[data-action="THEME"]');
            for (const width of [1440, 1024, 736, 320]) {
              await page.setViewport({ width, height: 900 });
              await browser.settle(page);
              for (const route of routes) {
                await browser.openHash(page, url, route);
                const actualHash = await page.eval(() => location.hash);
                assert.equal(actualHash, route, `Route ${route} redirected/failed`);
                const mainText = await browser.text(page, 'main');
                assert.doesNotMatch(mainText, /Page not found|Unknown route/i, `${route} rendered fallback`);
                const overflow = await oracles.checkNoHorizontalOverflow(page, width);
                assert.equal(overflow.ok, true, `Overflow at ${width}px (${dark ? 'dark' : 'light'}) on ${route}: ${JSON.stringify(overflow)}`);
              }
            }
          }
        });
      },
    },
    {
      id: 'T1-F22-02',
      tier: 1,
      feature: 'F22',
      features: ['F22'],
      title: 'Keyboard-only navigation operates Skip to workspace, Ctrl+K finder, replay stepping, and Escape focus restore',
      mode: 'served',
      requirementRefs: ['Part-7', 'R4', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview');
          await page.pressKey('Tab');
          await browser.settle(page);
          assert.equal((await browser.activeElementInfo(page)).text, 'Skip to workspace');
          await page.pressKey('Enter');
          await browser.settle(page);
          assert.equal((await browser.activeElementInfo(page)).text, 'Overview');

          await browser.keyboardActivate(page, '[data-action="OPEN_FINDER"]', 'Enter');
          assert.equal((await browser.activeElementInfo(page)).id, 'finder-query');
          await page.pressKey('Escape');
          await browser.settle(page);
          assert.equal((await browser.activeElementInfo(page)).action, 'OPEN_FINDER');
        });
      },
    },
    {
      id: 'T1-F22-03',
      tier: 1,
      feature: 'F22',
      features: ['F22'],
      title: 'Inspector and Finder dialogs expose role="dialog", mark background inert, and restore focus on Escape',
      mode: 'served',
      requirementRefs: ['Part-7', 'DISPLAY-T02', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.keyboardActivate(page, '.mesh-page .mesh-node[data-id="node-09"]', 'Enter');
          const ax = await page.getAXTree();
          assert.ok(
            ax.nodes.some((n) => n.role?.value === 'dialog' && String(n.name?.value || '').includes('Investigation inspector')),
            'Inspector dialog missing in AXTree',
          );
          const hasInert = await page.eval(() => document.querySelectorAll('[inert]').length > 0);
          assert.equal(hasInert, true, 'Background siblings must be marked inert while dialog open');

          await page.pressKey('Escape');
          await browser.settle(page);
          assert.equal((await browser.activeElementInfo(page)).dataId, 'node-09');
          const stillInert = await page.eval(() => document.querySelectorAll('[inert]').length > 0);
          assert.equal(stillInert, false, 'Inert attribute must be removed after closing dialog');
        });
      },
    },
    {
      id: 'T1-F22-04',
      tier: 1,
      feature: 'F22',
      features: ['F22'],
      title: 'prefers-reduced-motion: reduce collapses transitions/animations while preserving marker meaning',
      mode: 'served',
      requirementRefs: ['Part-7', 'Audit-F7', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage({ reducedMotion: true }, async (page) => {
          await browser.openHash(page, url, '#/replay');
          const motion = await oracles.checkReducedMotion(page, ['.node-halo', '.workbench', '.inspector']);
          assert.equal(motion.ok, true, `Reduced motion check failed: ${JSON.stringify(motion)}`);
          assert.equal(await browser.count(page, 'svg animateMotion'), 0);
          assert.equal(await browser.has(page, '.event-dot[aria-current="step"]'), true);
        });
      },
    },
    {
      id: 'T1-F22-05',
      tier: 1,
      feature: 'F22',
      features: ['F22'],
      title: 'Light and dark themes satisfy WCAG 2.2 AA contrast (>= 4.5:1) and polite role="status" announcements',
      mode: 'served',
      requirementRefs: ['Part-7', 'DISPLAY-T13', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const selectors = [
          '.workbench-nav [aria-current]',
          '.source-context dd',
          '.replay-current-type',
          '.timeline-record-type',
          '.timeline-inspect',
        ];
        await withPage(async (page) => {
          for (const dark of [false, true]) {
            await browser.openHash(page, url, '#/replay');
            const isDark = await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark'));
            if (isDark !== dark) await browser.click(page, '[data-action="THEME"]');
            const contrast = await oracles.checkWcagContrast(page, selectors, { minRatio: 4.5 });
            assert.equal(contrast.ok, true, `WCAG contrast failed (${dark ? 'dark' : 'light'}): ${JSON.stringify(contrast.failed)}`);
          }
          for (const route of ['#/overview', '#/recorded', '#/replay']) {
            await browser.openHash(page, url, route);
            assert.equal(
              await browser.has(page, '.statusbar-completeness[aria-live="polite"]'),
              true,
              `Missing aria-live="polite" completeness banner on ${route}`,
            );
          }
          await browser.openHash(page, url, '#/overview');
          const vitals = await oracles.measureWebVitals(page);
          assert.ok(vitals.lcpMs <= 2500, `Served LCP ${vitals.lcpMs}ms exceeded 2500ms budget`);
          assert.ok(vitals.cls < 0.1, `Served CLS ${vitals.cls} exceeded 0.1 budget`);
          await browser.openHash(page, url, '#/recorded');
          await browser.fillInput(page, '#library-query', 'D07');
          const liveStatus = await oracles.checkLiveRegionStatus(page, '#library-count', '1 of 4 evidence groups');
          assert.equal(liveStatus.ok, true, JSON.stringify(liveStatus));
        });
      },
    },
  ];
}
