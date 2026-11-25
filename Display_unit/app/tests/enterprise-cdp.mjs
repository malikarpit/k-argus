import assert from 'node:assert/strict';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

export async function runA11yMatrix(cdp, baseUrl) {
  const viewports = [1440, 1024, 736, 320];
  const themes = ['light', 'dark'];
  const destinations = [
    '/',
    '/#/workloads',
    '/#/evidence',
    '/#/replay',
    '/#/coverage',
    '/#/analytics',
    '/#/compare',
    '/#/drift',
    '/#/lineage',
    '/#/mesh-cost',
    '/#/handoff',
  ];

  const send = (method, params = {}) => cdp.send(method, params);
  const evalExpr = async (expression) => {
    if (typeof cdp.eval === 'function') return cdp.eval(expression);
    const res = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
    }
    return res.result?.value;
  };

  await send('Page.enable').catch(() => {});
  await send('Runtime.enable').catch(() => {});
  await send('Emulation.setEmulatedMedia', {
    features: [{ name: 'prefers-reduced-motion', value: 'reduce' }],
  }).catch(() => {});

  const base = baseUrl.split('#')[0];
  let passed = 0;
  let failed = 0;
  const details = [];
  let loadedBase = false;

  for (const width of viewports) {
    await send('Emulation.setDeviceMetricsOverride', {
      width,
      height: 800,
      deviceScaleFactor: 1,
      mobile: width <= 390,
    });

    for (const theme of themes) {
      for (const route of destinations) {
        const targetUrl = route === '/'
          ? (base.endsWith('.html') ? base : base.replace(/\/$/, '') + '/')
          : (base.endsWith('.html') ? base + route.slice(1) : base.replace(/\/$/, '') + route);

        if (!loadedBase) {
          let off = () => {};
          const loadPromise = cdp.browser
            ? new Promise((res) => { off = cdp.browser.on(cdp.sessionId, 'Page.loadEventFired', res); })
            : delay(200);
          await send('Page.navigate', { url: targetUrl });
          await Promise.race([loadPromise, delay(5000)]);
          off();
          loadedBase = true;
          await delay(150);
        } else {
          await send('Page.navigate', { url: targetUrl });
          await delay(120);
        }

        // Synchronize requested theme ('light' | 'dark') and wait two animation frames
        await evalExpr(`(() => {
          const wb = document.querySelector('.workbench');
          const wantDark = ${JSON.stringify(theme === 'dark')};
          if (wb && wb.classList.contains('theme-dark') !== wantDark) {
            document.querySelector('[data-action="THEME"]')?.click();
          }
          return new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
        })()`);

        const check = await evalExpr(`(() => {
          const scrollWidth = document.documentElement.scrollWidth;
          const clientWidth = document.documentElement.clientWidth;
          const overflowOk = scrollWidth <= clientWidth;
          const hasStatusRole = Boolean(document.querySelector('[role="status"], [aria-live="polite"]'));
          const bodyAnim = window.getComputedStyle(document.body).animationName;
          const haloAnim = document.querySelector('.node-halo') ? window.getComputedStyle(document.querySelector('.node-halo')).animationName : 'none';
          const reducedMotionOk = bodyAnim === 'none' && haloAnim === 'none';
          const h1Count = document.querySelectorAll('h1').length;
          const singleH1 = h1Count <= 1;
          return { scrollWidth, clientWidth, overflowOk, hasStatusRole, bodyAnim, reducedMotionOk, h1Count, singleH1 };
        })()`);

        const ok = Boolean(check?.overflowOk && check?.hasStatusRole && check?.reducedMotionOk && check?.singleH1);
        if (ok) {
          passed++;
        } else {
          failed++;
          details.push({ width, theme, route, ...check });
        }
      }
    }
  }

  return { passed, failed, details };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
const driverPath = process.env.KARGUS_CDP_DRIVER || process.env.CDP_DRIVER || new URL('./lib/cdp.mjs', import.meta.url).href;
const { Browser } = await import(driverPath.startsWith('file://') ? driverPath : pathToFileURL(resolve(driverPath)).href);

const input = process.argv[2] || resolve(new URL('../../ONE_CLICK_PREVIEW.html', import.meta.url).pathname);
const previewUrl = input.startsWith('http') ? input : pathToFileURL(resolve(input)).href;

console.log('[CDP Verification] Starting Chrome CDP test on:', previewUrl);

const browser = await Browser.launch({ width: 1440, height: 900 });
let checks = 0;
const expect = (cond, msg) => {
  assert.ok(cond, msg);
  checks++;
  console.log(`  ✓ ${msg}`);
};
const equal = (actual, expected, msg) => {
  assert.equal(actual, expected, msg);
  checks++;
  console.log(`  ✓ ${msg} (actual: ${actual})`);
};

try {
  const page = await browser.newPage({ width: 1440, height: 900, reducedMotion: true });
  const consoleErrors = [];

  // Track all unhandled exceptions and runtime errors
  browser.on(page.sessionId, 'Runtime.exceptionThrown', (p) => {
    const err = (p.exceptionDetails?.exception?.description || p.exceptionDetails?.text || '');
    consoleErrors.push(err);
    console.error('  [Browser Exception]', err);
  });
  await page.send('Log.enable');
  browser.on(page.sessionId, 'Log.entryAdded', (p) => {
    if (p.entry.level === 'error') {
      consoleErrors.push(p.entry.url ? `${p.entry.text} (${p.entry.url})` : p.entry.text);
      console.error('  [Browser Log Error]', p.entry.text);
    }
  });

  const click = selector => page.eval(sel => {
    const el = document.querySelector(sel);
    if (!el || el.disabled) throw new Error('Unavailable element: ' + sel);
    el.focus({ preventScroll: true });
    el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
  }, selector);

  const text = selector => page.eval(sel => {
    const el = document.querySelector(sel);
    return el ? el.textContent.trim() : null;
  }, selector);

  const exists = selector => page.eval(sel => Boolean(document.querySelector(sel)), selector);
  const count = selector => page.eval(sel => document.querySelectorAll(sel).length, selector);

  const navigateHash = async (hash) => {
    await page.eval(h => {
      location.hash = h;
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    }, hash);
    await delay(150);
  };

  // 1. Initial Page Load
  console.log('\n--- 1. Page Load & Initial State ---');
  await page.goto(previewUrl, { settleMs: 300 });
  const title = await page.eval(() => document.title);
  expect(title.includes('K-ARGUS'), `Page title contains K-ARGUS: "${title}"`);

  // Retained analyst investigations and source-linked navigation
  equal(await text('.analyst-triage .dest-count'), '3 of 3 findings', 'Default Overview lists retained investigations');
  expect((await text('.analyst-snapshot')).includes('1,308 admitted / 1,520 signed'), 'Capture summary shows the actual burst denominator');
  expect(!(await text('.main-view')).includes('5,120'), 'Default Overview excludes the scenario fleet count');
  await click('.analyst-snapshot [data-action="SHOW_ACTUATION"]');
  equal(await page.eval(() => document.activeElement.id), 'ana-actuation-title', 'Actuation link focuses the retained trace panel');
  await page.eval(() => {
    const input=document.querySelector('#analyst-query');
    input.focus();
    input.value='Presenter mismatch';
    input.dispatchEvent(new Event('input',{bubbles:true}));
  });
  equal(await text('.analyst-triage .dest-count'), '1 of 3 findings', 'Filtering finds the presenter refusal');
  equal(await page.eval(() => document.activeElement.id), 'analyst-query', 'Typing preserves search focus');
  const mismatch='.analyst-triage [data-action="OPEN_NATIVE_CASE"]';
  await click(mismatch);
  equal(await page.eval(() => location.hash), '#/case/missing-proof/audit', 'Finding opens the refusal audit record');
  await click('.native-return');
  await delay(160);
  equal(await page.eval(() => document.querySelector('#analyst-query').value), 'Presenter mismatch', 'Returning restores the investigation query');
  expect(await page.eval(sel => document.activeElement.matches(sel),mismatch), 'Returning restores the exact finding control');
  await click('.analyst-triage [data-action="CLEAR_DESTINATION_QUERY"]');
  equal(await text('.analyst-triage .dest-count'), '3 of 3 findings', 'Clearing restores the queue');
  await click('.analyst-example-link');
  await delay(160);
  equal(await page.eval(() => location.hash), '#/overview/example', 'Scenario has a distinct shareable route');
  expect((await text('.main-view')).includes('SYNTHETIC SCENARIO'), 'Scenario declares synthetic provenance');
  await click('.overview-source-nav a');
  await delay(160);
  expect(await exists('.analyst-triage'), 'Scenario offers a direct return to retained investigations');
  await navigateHash('#/overview/example');
  await click('#kg-mode-live');
  equal(await page.eval(() => location.hash), '#/overview', 'Live inspection returns from the scenario to the collector Overview');

  // Retained evidence index and exact cross-kernel event joins
  await navigateHash('#/evidence');
  equal(await text('#destination-results .dest-count'), '7 of 7 records', 'Evidence opens on the retained index');
  expect(!await exists('.evidence-dest-section'), 'Synthetic ledger has its own route');
  const pathButton='#destination-results [data-action="OPEN_EVIDENCE_PATH"][data-value="b-to-a"]';
  const reference=await text('#destination-results tr:has([data-value="b-to-a"]) .evidence-reference');
  await page.eval(ref=>{
    const input=document.querySelector('#evidence-query');
    input.focus();
    input.value=ref;
    input.dispatchEvent(new Event('input',{bubbles:true}));
  },reference);
  equal(await text('#destination-results .dest-count'), '1 of 7 records', 'A displayed event reference selects its exact path');
  await click(pathButton);
  equal(await page.eval(()=>location.hash), '#/evidence/path/b-to-a', 'Path uses a shareable direction-scoped URL');
  equal(await text('#evidence-path-title'), 'Exec evidence · Kernel B → A', 'Path shows its actual kernel direction');
  equal(await count('.evidence-path-stages li'), 5, 'Signed observation, peer ACK, mesh custody, assessor receipt, and projection appear as independent handoffs');
  await click('.evidence-path-page .recorded-source summary');
  expect((await text('.evidence-path-references')).includes(reference), 'Source references match the selected index record');
  await click('.native-return');
  await delay(160);
  equal(await page.eval(()=>document.querySelector('#evidence-query').value), reference, 'Returning from the path restores the index filter');
  expect(await page.eval(sel=>document.activeElement.matches(sel),pathButton), 'Returning from the path restores row focus');
  await click('#destination-results [data-action="OPEN_EVIDENCE_PATH"]');
  await page.eval(()=>history.back());
  await delay(160);
  equal(await text('#destination-results .dest-count'), '1 of 7 records', 'Browser Back restores the exact index selection');
  await click('.evidence-index [data-action="CLEAR_DESTINATION_QUERY"]');
  equal(await text('#destination-results .dest-count'), '7 of 7 records', 'Clearing reveals all retained records');
  await click('.evidence-index a[href="#/evidence/example"]');
  await delay(160);
  equal(await text('.statusbar strong'), 'Synthetic evidence', 'Ledger example declares its source in the shell');
  await click('.overview-source-nav a');
  await delay(160);
  expect(await exists('.evidence-index'), 'Ledger links back to the retained index');
  await navigateHash('#/overview');

  // Endpoint inspection keeps path observations and peer outcomes distinct.
  await navigateHash('#/evidence');
  await click('a[href="#/coverage/endpoints"]');
  await delay(160);
  equal(await page.eval(()=>location.hash), '#/coverage/endpoints', 'Evidence links to the endpoint route');
  equal(await count('#endpoint-readings tr'), 5, 'Endpoint inventory contains the five shipped Unix paths');
  expect((await text('.endpoint-scope')).includes('Listening state, process ownership and client authentication require separate readings'), 'Path observations retain their source limits');
  expect((await text('.endpoint-peer')).includes('Live readings unavailable'), 'Mesh status requires a live peer source');
  await click('.endpoint-peer a');
  await delay(160);
  expect(await exists('.evidence-index'), 'Endpoint inspection links to retained peer and custody records');
  await navigateHash('#/overview');

  // 2. Dual Temporal Header
  console.log('\n--- 2. Dual Temporal Header ---');
  // Check live mode banner
  expect(await exists('#kg-mode-banner.live'), 'Live mode banner (#kg-mode-banner.live) is rendered');
  const banner = await text('#kg-mode-banner');
  expect(!/142\.5k|0 drops|4\.82 GB/.test(banner), 'Collector banner contains only source-backed status');
  if (previewUrl.startsWith('file:')) {
    expect(banner.includes('Offline preview'), 'Standalone preview declares that live samples are offline');
    expect(!await exists('#kg-mode-banner .kg-live-dot'), 'Offline preview has no live status indicator');
  }

  await click('#kg-mode-forensic');
  expect(await exists('#kg-mode-banner.forensic'), 'Replay banner is shown');
  expect(await exists('#kg-scrubber-slider'), 'Replay slider is available');
  equal(await count('.kg-milestone-btn'), 9, 'Each of the nine source trace steps has a checkpoint');
  expect(await page.eval(() => !document.querySelector('.kg-milestone-picker').open), 'Checkpoint list starts collapsed');
  await page.eval(() => document.querySelector('.kg-milestone-picker summary').click());
  await click('.kg-milestone-btn[data-step="4"]');
  expect((await text('.kg-checkpoint-label')).includes('Signed evidence relay'), 'Fourth replay step displays its actual trace event');
  equal(await page.eval(() => document.querySelector('#kg-scrubber-slider').value), '4', 'Checkpoint and slider share the source step');
  await page.eval(() => {
    const slider=document.querySelector('#kg-scrubber-slider');
    slider.focus();
    slider.value='1';
    slider.dispatchEvent(new Event('change',{bubbles:true}));
  });
  equal(await page.eval(() => document.querySelector('.kg-milestone-btn[aria-current="step"]').dataset.step), '1', 'Slider minimum selects the first step');
  expect((await text('.kg-checkpoint-label')).includes('Source-local observation'), 'Slider minimum displays the source-local observation');
  expect(await page.eval(() => document.querySelector('.kg-milestone-picker').open), 'Checkpoint disclosure survives playback changes');

  // Exit back to Live mode
  await click('#kg-exit-live');
  await delay(100);
  expect(await exists('#kg-mode-banner.live'), 'Returned to Live Streaming mode via Exit to Live button');

  // 3. Threat Reasoning Workspace (Kahn DAG & SCM Counterfactual Card)
  console.log('\n--- 3. Threat Reasoning Workspace ---');
  await navigateHash('#/analytics/assessment');
  equal(await text('#ana-lens-title'), 'Threat reasoning', 'Threat reasoning workspace is loaded');
  expect(await exists('svg.ana-dag'), 'Interactive SVG Kahn Process DAG (svg.ana-dag) is rendered');
  const dagNodes = await page.eval(() => [...document.querySelectorAll('.ana-dag-node')].map(n => n.textContent + ' ' + (n.getAttribute('aria-label') || '')));
  expect(dagNodes.some(n => n.includes('miner.elf')), 'Kahn DAG contains miner.elf process node');
  expect(dagNodes.some(n => n.includes('containerd-shim')), 'Kahn DAG contains containerd-shim process node');
  expect(dagNodes.some(n => n.includes('nginx')), 'Kahn DAG contains nginx process node');
  expect(dagNodes.some(n => n.includes('sh')), 'Kahn DAG contains sh process node');
  expect(await count('.ana-dag-edge') >= 3, `Kahn DAG renders directed lineage edges (count: ${await count('.ana-dag-edge')})`);

  // SCM Counterfactual Simulation Card
  expect(await exists('.ana-scm-card'), 'Interactive SCM Counterfactual Simulation card is rendered');
  const scmText = await text('.ana-scm-card');
  expect(scmText.includes('do(cgroup.freeze) on PID 4892'), 'SCM card details causal intervention do(cgroup.freeze) on PID 4892');
  expect(scmText.includes('0 PIDs affected') || scmText.includes('0 collateral'), 'SCM card confirms zero collateral impact');
  expect(scmText.includes('0.99'), 'SCM card displays mathematical confidence score');
  expect(scmText.includes('nginx-ingress') && scmText.includes('redis-cache'), 'SCM card displays co-located bystander impact table');

  // 4. In-Kernel Workspace (eBPF LSM Hooks, Ring Buffer, PMU, 5-Point Coordinate)
  console.log('\n--- 4. In-Kernel Analytics Workspace ---');
  await navigateHash('#/analytics/kernel');
  equal(await text('#ana-lens-title'), 'Kernel & ingestion', 'Kernel & ingestion workspace is loaded');

  // Active eBPF LSM Hooks Checklist
  expect(await exists('.ana-hook-checklist'), 'Active in-kernel eBPF LSM and XDP hook checklist is rendered');
  const hooksText = await text('.ana-hook-checklist');
  expect(hooksText.includes('bprm_check_security') && hooksText.includes('socket_connect') && hooksText.includes('file_open') && hooksText.includes('xdp_filter'),
    'Hook checklist details bprm_check_security, socket_connect, file_open, and xdp_filter');
  expect(hooksText.includes('insns') && hooksText.includes('ATTACHED'), 'Hook checklist confirms verifier instruction limits and attached status');

  // 4MB Ring Buffer Telemetry
  expect(await exists('.ana-ring-gauges'), '4MB lock-free ring buffer telemetry gauges are rendered');
  const ringText = await text('.ana-ring-gauges');
  expect(ringText.includes('14.2%') && ringText.includes('98.4%') && (/0\s*drops/i.test(ringText)),
    'Ring buffer telemetry confirms fill watermark (14.2%), zero-syscall drain (98.4%), and 0 drops proof');

  // Hardware PMU Counters
  const kernelText = await text('.ana-kernel-lens');
  expect(kernelText.includes('2.84 G') && kernelText.includes('0.82') && kernelText.includes('1.12%'),
    'PMU counters detail instructions retired (2.84 G/s), CPI (0.82), and L1D miss rate (1.12%)');

  // 5-Point Temporal Coordinate Table
  expect(await exists('.ana-temporal-intro'), '5-point temporal coordinate table intro is rendered');
  const temporalText = await text('.ana-kernel-lens');
  expect(temporalText.includes('t_e') && temporalText.includes('t_o') && temporalText.includes('t_r') && temporalText.includes('t_p') && temporalText.includes('t_v'),
    'Five-point nanosecond temporal coordinates T = <t_e, t_o, t_r, t_p, t_v> table is verified');

  // 5. Policy Workspace (YAML Diff & Drift Badges)
  console.log('\n--- 5. Policy Workspace ---');
  await navigateHash('#/coverage/policy');
  expect(await exists('.policy-dest-section'), 'Policy destination section (.policy-dest-section) is rendered');
  expect(await exists('.policy-diff-viewer'), 'Side-by-side declarative policy YAML diff viewer (.policy-diff-viewer) is rendered');
  expect(await exists('.drift-alert-badges'), 'Detected policy deviation badges (.drift-alert-badges) are rendered');
  const driftBadges = await text('.drift-alert-badges');
  expect(driftBadges.includes('CRITICAL') && driftBadges.includes('HIGH') && driftBadges.includes('Unapproved') && driftBadges.includes('Unauthorized'),
    'Drift badges detail CRITICAL and HIGH severity deviations (socket filter bypass, unapproved egress)');
  equal(await text('.reconcile-button'), 'Preview reconciliation', 'Policy preview uses a read-only control');
  await click('.reconcile-button');
  expect((await text('.policy-reconcile-status')).includes('Example outcome'), 'Reconciliation is explicitly modeled');
  equal(await text('.drift-alert-badges'), driftBadges, 'Policy preview preserves the source drift records');
  const vaultText = await text('.capability-vault-container');
  expect(vaultText.includes('100,000') && vaultText.includes('Ed25519') && vaultText.includes('SVID'),
    'Ephemeral Capability Vault metrics detail 100k capacity, active nonces, and Ed25519 DSSE keys');

  // 6. Decisions Workspace (5-Stage Phi_admit Checklist)
  console.log('\n--- 6. Decisions Workspace ---');
  await navigateHash('#/decisions/example');
  equal(await text('.statusbar strong'), 'Synthetic admission', 'The example has a synthetic source label');
  expect(await exists('.phi-admit-section'), 'Phi_admit section (.phi-admit-section) is rendered');
  const phiHeading = await text('#phi-admit-heading');
  expect(phiHeading.includes('5-Stage') && phiHeading.includes('Target Admission Checklist'),
    '5-Stage Phi_admit Target Admission Checklist heading is verified');
  const phiStages = await text('.phi-admit-stages-flow');
  expect(phiStages.includes('DSSE Envelope Signature') && phiStages.includes('Workload SVID') &&
         phiStages.includes('Capability Nonce Freshness') && phiStages.includes('Target-Side TOCTOU') &&
         phiStages.includes('Blast-Radius Boundary Guard'),
    'All 5 pre-actuation validation steps are explicitly rendered with latency measurements');
  const decisionsText = await text('.main-view');
  expect(decisionsText.includes('Example Containment Record') && decisionsText.includes('Example Bystander Heartbeats'),
    'Synthetic view displays illustrative containment and bystander heartbeats');

  await click('.overview-source-nav a');
  await delay(160);
  equal(await text('#destination-results .dest-count'), '2 of 2 records', 'Decisions opens on the two retained cases');
  expect(!await exists('.phi-admit-section'), 'Live-looking example metrics stay out of the retained view');
  await page.eval(()=>{
    const input=document.querySelector('#decision-query');
    input.focus();
    input.value='same process resumed';
    input.dispatchEvent(new Event('input',{bubbles:true}));
  });
  equal(await text('#destination-results .dest-count'), '1 of 2 records', 'Decision filters can target the recovery observation');
  const recovery='#destination-results [data-action="OPEN_NATIVE_CASE"][data-index="1"]';
  await click(recovery);
  equal(await page.eval(()=>location.hash), '#/case/normal/decision', 'Recovery record opens its actual target decision');
  const chain=await text('.case-chain');
  expect(chain.includes('Separate kernel receipt unavailable') && chain.includes('Same process resumed') &&
    chain.includes('Separate recovery grant unavailable'), 'Observed recovery and missing receipts are separate');
  expect(chain.includes('FullyThawed') && chain.includes('Target result verified in D25/M1'), 'Same-run verified target recovery is separate from the independent recovery observation');
  expect((await text('#case-perspective')).includes('3.321417 ms · D25/M1'), 'Target-reported latency belongs to the selected native run');
  await click('.native-return');
  await delay(160);
  equal(await page.eval(()=>document.querySelector('#decision-query').value), 'same process resumed', 'Case return restores the decisions filter');
  expect(await page.eval(sel=>document.activeElement.matches(sel),recovery), 'Case return focuses the exact decision record');
  await click('.decision-index [data-action="CLEAR_DESTINATION_QUERY"]');

  await click('a[href="#/decisions/authorization"]');
  await delay(160);
  equal(await page.eval(()=>location.hash), '#/decisions/authorization', 'The D17 run has its own shareable route');
  equal(await text('.statusbar strong'), 'Recorded native evidence', 'D17 declares its historical source');
  equal(await count('.authorization-trace .evidence-path-stages li'), 7, 'The D17 trace separates its six verified stages and unconfirmed kernel commit');
  expect((await text('.authorization-trace')).includes('Unfrozen → Frozen → Unfrozen'), 'The exact observed state transition is visible');
  expect(!(await text('.authorization-trace')).includes('3.321417 ms'), 'D25 observations are scoped to their own case');
  expect(!(await exists('[data-action=LIVE_REFRESH]')), 'Historical trace has no live refresh control');
  expect(await exists('#authorization-source .evidence-path-references'), 'The matched source references are visible');
  expect((await text('#authorization-source')).includes('Independent verifier SHA-256'), 'Source references include the independent verifier SHA-256');
  await click('.authorization-trace a[href="#/decisions"]');
  await delay(160);
  expect(await exists('.decision-index'), 'The historical trace returns to the retained index');

  // 7. Off-Canvas Inspector Drawer Interaction
  console.log('\n--- 7. Off-Canvas Inspector Drawer ---');
  await navigateHash('#/replay');
  expect(await exists('#record-inspector.kg-drawer'), 'Inspector drawer (#record-inspector.kg-drawer) exists in replay view');
  expect(await page.eval(() => document.querySelector('#kg-inspector-backdrop').hasAttribute('hidden')),
    'Backdrop is initially hidden');
  expect(await page.eval(() => !document.querySelector('#record-inspector').getClientRects().length), 'Closed drawer consumes no viewport area');

  // Click on a node to open inspector
  await click('.mesh-node');
  await delay(100);
  expect(await page.eval(() => document.querySelector('#record-inspector').classList.contains('open')),
    'Inspector drawer opens (.kg-drawer.open) upon selecting entity');
  expect(await page.eval(() => !document.querySelector('#kg-inspector-backdrop').hasAttribute('hidden')),
    'Inspector semi-translucent backdrop (#kg-inspector-backdrop) is visible');

  // Check drawer tabs
  const drawerNav = await text('.kg-drawer-section-nav');
  expect(drawerNav.includes('Details') && drawerNav.includes('Attributes') && drawerNav.includes('Provenance'),
    'Inspector drawer contains Details, Attributes, and Provenance section navigation');
  expect(await page.eval(() => document.querySelector('.main-view').inert && document.querySelector('.kg-scrubber-bar').inert), 'Modal drawer makes backdrop content inert');
  await click('#inspector-tab-attributes');
  expect(await page.eval(() => !document.querySelector('#tab-attributes').hidden), 'Attributes tab selects its panel');
  await page.send('Input.dispatchKeyEvent',{type:'keyDown',key:'ArrowRight',code:'ArrowRight',windowsVirtualKeyCode:39});
  await page.send('Input.dispatchKeyEvent',{type:'keyUp',key:'ArrowRight',code:'ArrowRight',windowsVirtualKeyCode:39});
  equal(await page.eval(() => document.activeElement.id), 'inspector-tab-provenance', 'Arrow key selects and focuses the next drawer tab');
  expect(await page.eval(() => !document.querySelector('#tab-provenance').hidden), 'Keyboard-selected provenance panel is visible');
  const provenanceText = await text('.kg-panel-provenance');
  expect(provenanceText.includes('BLAKE3 Payload Digest') && provenanceText.includes('Ed25519 Signer Key') && provenanceText.includes('SPIFFE SVID Validity'),
    'Provenance panel renders In-toto DSSE metadata, BLAKE3 digest, Ed25519 key, and SVID validity');

  // Dismiss via close button
  await click('.kg-drawer-close');
  await delay(100);
  expect(await page.eval(() => !document.querySelector('#record-inspector').classList.contains('open')),
    'Inspector drawer dismisses when close button (.kg-drawer-close) is clicked');
  expect(await page.eval(() => document.querySelector('#kg-inspector-backdrop').hasAttribute('hidden')),
    'Backdrop is hidden when drawer is dismissed via close button');
  expect(await page.eval(() => !document.querySelector('.main-view').inert && document.activeElement.matches('.mesh-node')), 'Close returns focus to the inspected node');

  // Open again and dismiss via backdrop click
  await click('.mesh-node');
  await delay(100);
  expect(await page.eval(() => document.querySelector('#record-inspector').classList.contains('open')),
    'Inspector drawer opens again');
  await click('#kg-inspector-backdrop');
  await delay(100);
  expect(await page.eval(() => !document.querySelector('#record-inspector').classList.contains('open')),
    'Inspector drawer dismisses when backdrop (#kg-inspector-backdrop) is clicked');

  await navigateHash('#/workloads');
  await page.eval(() => {
    const search=document.querySelector('[data-action=DESTINATION_QUERY]');
    search.focus();
    search.value='no-such-workload';
    search.dispatchEvent(new Event('input',{bubbles:true}));
  });
  expect((await text('.workload-inventory')).includes('No matching records'), 'Workload search filters the current inventory');
  equal(await page.eval(() => document.activeElement.dataset.action), 'DESTINATION_QUERY', 'Workload search preserves focus while updating results');
  await click('[data-action=CLEAR_DESTINATION_QUERY]');
  expect(await exists('.workload-inventory .dest-table tbody tr'), 'Clearing workload search restores inventory rows');
  await navigateHash('#/replay');

  // 8. Mobile Viewport Testing (390px and 320px)
  console.log('\n--- 8. Mobile Viewport Testing (390px and 320px) ---');
  // Test at 390px
  await page.setViewport({ width: 390, height: 844, mobile: true });
  await delay(100);
  expect(await page.eval(() => document.documentElement.scrollWidth <= 390),
    'No document horizontal overflow at mobile 390px viewport');
  expect(await exists('.app-header') && await exists('#kg-mode-banner'),
    'Header and banner render responsively at mobile 390px');

  // Test at 320px
  await page.setViewport({ width: 320, height: 568, mobile: true });
  await delay(100);
  expect(await page.eval(() => document.documentElement.scrollWidth <= 320),
    'No document horizontal overflow at mobile 320px viewport in replay');
  expect(await page.eval(() => {
    const header=document.querySelector('.app-header').getBoundingClientRect();
    const banner=document.querySelector('#kg-mode-banner').getBoundingClientRect();
    const nav=[...document.querySelectorAll('.workbench-nav button, .kg-temporal-toggle button')];
    return header.bottom<=banner.top && nav.every(el=>{
      const box=el.getBoundingClientRect();
      return box.bottom<=header.bottom && box.right<=innerWidth && box.width>=el.scrollWidth;
    });
  }), 'All mobile navigation controls fit within the header without overlapping the banner');
  await navigateHash('#/evidence/path/a-to-b');
  expect(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'Exact evidence path fits at 320px');
  await click('.evidence-path-page .recorded-source summary');
  expect(await page.eval(() => {
    const panel=document.querySelector('.evidence-path-page .recorded-source').getBoundingClientRect();
    return [...document.querySelectorAll('.evidence-path-references code')].every(code=>code.getBoundingClientRect().right<=panel.right+1);
  }), 'Trace source digests wrap at 320px');
  await navigateHash('#/evidence/path/arm64-a-to-b');
  equal(await text('#evidence-path-title'), 'ARM64 exec evidence · Kernel A → B', 'Fresh ARM64 capture opens on its own route');
  equal(await count('.evidence-path-stages li'), 4, 'ARM64 custody shows four independently verified handoffs');
  expect((await text('.evidence-path-scope')).includes('Remote exec projectionUnverified'), 'ARM64 custody keeps projection unverified');
  expect(await page.eval(() => document.documentElement.scrollWidth <= innerWidth), 'ARM64 evidence path fits at 320px');
  await navigateHash('#/evidence/example');
  expect(await page.eval(() => {
    const panel=document.querySelector('.envelope-meta-grid').getBoundingClientRect();
    const digest=document.querySelector('.envelope-meta-grid code').getBoundingClientRect();
    return digest.left>=panel.left && digest.right<=panel.right+1;
  }), 'Evidence digest wraps inside its own card at 320px');
  const dangerColor = () => page.eval(() => getComputedStyle(document.querySelector('.tag-failed')).color);
  await navigateHash('#/coverage/policy');
  const light = await dangerColor();
  await click('[data-action=THEME]');
  expect(await dangerColor()!==light, 'Critical policy color adapts to the dark theme');
  await click('[data-action=THEME]');


  // Test other workspaces at 320px
  await navigateHash('#/analytics/assessment');
  expect(await page.eval(() => document.documentElement.scrollWidth <= 320),
    'Threat reasoning fits mobile 320px without document horizontal overflow');

  await navigateHash('#/analytics/kernel');
  expect(await page.eval(() => document.documentElement.scrollWidth <= 320),
    'In-kernel analytics fits mobile 320px without document horizontal overflow');

  await navigateHash('#/coverage/policy');
  expect(await page.eval(() => document.documentElement.scrollWidth <= 320),
    'Policy diff fits mobile 320px without document horizontal overflow');

  await navigateHash('#/decisions');
  expect(await page.eval(() => document.documentElement.scrollWidth <= 320),
    'Retained decisions fit mobile 320px without document horizontal overflow');
  await navigateHash('#/decisions/example');
  expect(await page.eval(() => document.documentElement.scrollWidth <= 320),
    'Synthetic admission fits mobile 320px without document horizontal overflow');

  // Restore desktop viewport
  await page.setViewport({ width: 1440, height: 900, mobile: false });

  // 9. M4 Accessibility Matrix (4 viewports × 2 themes × 11 routes)
  console.log('\n--- 9. M4 Accessibility Matrix ---');
  const matrix = await runA11yMatrix(page, previewUrl);
  equal(matrix.failed, 0, `A11y matrix passed ${matrix.passed} checks with ${matrix.failed} failures (details: ${JSON.stringify(matrix.details)})`);
  await page.setViewport({ width: 1440, height: 900, mobile: false });

  // 10. Zero Console Errors Check
  console.log('\n--- 10. Zero Runtime Console Errors ---');
  equal(consoleErrors.length, 0, `Zero runtime console errors encountered across all interactions and viewports (errors: ${JSON.stringify(consoleErrors)})`);

  console.log(`\n========================================`);
  console.log(`ALL ${checks} CDP VERIFICATION CHECKS PASSED`);
  console.log(`========================================\n`);

} catch (err) {
  console.error('\n❌ CDP VERIFICATION FAILED:', err);
  process.exitCode = 1;
} finally {
  await browser.close();
  process.exit(process.exitCode || 0);
}
}
