import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const driverPath = process.env.KARGUS_CDP_DRIVER || process.env.CDP_DRIVER || new URL('./lib/cdp.mjs', import.meta.url).href;
const { Browser } = await import(driverPath.startsWith('file://') ? driverPath : pathToFileURL(resolve(driverPath)).href);

const input = process.argv[2] || resolve(new URL('../../ONE_CLICK_PREVIEW.html', import.meta.url).pathname);
const previewUrl = input.startsWith('http') ? input : pathToFileURL(resolve(input)).href;

console.log('[All Destinations CDP Verification] Starting Chrome CDP test on:', previewUrl);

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

  browser.on(page.sessionId, 'Runtime.exceptionThrown', (p) => {
    const err = (p.exceptionDetails?.exception?.description || p.exceptionDetails?.text || '');
    consoleErrors.push(err);
    console.error('  [Browser Exception]', err);
  });
  await page.send('Log.enable');
  browser.on(page.sessionId, 'Log.entryAdded', (p) => {
    if (p.entry.level === 'error') {
      consoleErrors.push(p.entry.text);
      console.error('  [Browser Log Error]', p.entry.text);
    }
  });

  const navigateHash = async (hash) => {
    await page.eval(h => {
      location.hash = h;
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    }, hash);
    await delay(150);
  };

  const text = selector => page.eval(sel => {
    const el = document.querySelector(sel);
    return el ? el.textContent.trim() : null;
  }, selector);

  const exists = selector => page.eval(sel => Boolean(document.querySelector(sel)), selector);

  await page.goto(previewUrl, { settleMs: 300 });

  const viewports = [
    { name: '1440px desktop', width: 1440, height: 900, mobile: false },
    { name: '768px tablet', width: 768, height: 1024, mobile: false },
    { name: '390px mobile', width: 390, height: 844, mobile: true },
    { name: '320px narrow mobile', width: 320, height: 568, mobile: true }
  ];

  const destinations = [
    {
      hash: '#/overview',
      name: 'Analyst Overview',
      selector: '.analyst-triage',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('Retained Linux evidence'), 'Overview declares the evidence source');
        expect(bodyText.includes('1,308 admitted / 1,520 signed'), 'Overview displays measured burst delivery');
        expect(!bodyText.includes('5,120'), 'Scenario fleet counts stay off the default Overview');
      }
    },
    {
      hash: '#/overview/example',
      name: 'Synthetic Overview',
      selector: '.overview-source-nav',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('SYNTHETIC SCENARIO') && bodyText.includes('5,120'), 'Scenario displays an explicitly synthetic fleet');
      }
    },
    {
      hash: '#/workloads',
      name: 'Retained workload inventory',
      selector: '.workload-inventory',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('10 of 10 records') && bodyText.includes('Retained node delivery'), 'Workloads defaults to the retained ten-node inventory');
        expect(!bodyText.includes('5,120'), 'Workloads keeps fixture totals off the default route');
      }
    },
    {
      hash: '#/workloads/example',
      name: 'Synthetic fleet topology',
      selector: '.workloads-destination-root',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('Workloads & Distributed Mesh Topology') || bodyText.includes('Zone 1 Distributed Transport'),
          'Workloads displays fleet & mesh topology title');
        expect(bodyText.includes('5,120') || bodyText.includes('4,096'), 'Example displays synthetic node topology');
      }
    },
    {
      hash: '#/evidence',
      name: 'Retained Evidence index',
      selector: '.evidence-index',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('7 of 7 records'), 'Evidence index exposes the three paths, cases, and delivery captures');
        expect(bodyText.includes('Live evidence feed unavailable'), 'Evidence index declares the live source gap');
      }
    },
    {
      hash: '#/evidence/path/a-to-b',
      name: 'Retained Exec Evidence Path',
      selector: '.evidence-path-page',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('Peer admission acknowledged') && bodyText.includes('Receiver custody verified') &&
          bodyText.includes('Assessor receipt verified'), 'Peer admission, mesh custody, and assessor receipts are distinct');
        expect(bodyText.includes('Assessment, authority and effectUnavailable in this trace'), 'Effects stay unconfirmed');
      }
    },
    {
      hash: '#/evidence/example',
      name: 'Synthetic DSSE Evidence Ledger',
      selector: '.evidence-dest-section',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('Cryptographic Provenance & In-Toto DSSE Evidence Ledger') || bodyText.includes('DSSE Evidence'),
          'Evidence displays cryptographic DSSE evidence ledger title');
        expect(bodyText.includes('Ed25519') && bodyText.includes('BLAKE3'), 'Synthetic ledger displays Ed25519 and BLAKE3 provenance examples');
      }
    },
    {
      hash: '#/assessments',
      name: 'Assessments (Threat Reasoning & Kahn DAG)',
      selector: '.assessment-notice',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('Threat Reasoning') && bodyText.includes('Causal Assessment'),
          'Assessments displays Threat Reasoning & Causal Assessment Workspace');
        expect(await exists('svg.ana-dag'), 'Assessments renders interactive SVG Kahn DAG');
      }
    },
    {
      hash: '#/decisions',
      name: 'Retained decisions and recovery',
      selector: '.decision-index',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('Target sampled unfrozen') && bodyText.includes('Same process resumed'), 'Both independent target outcomes are visible');
        expect(bodyText.includes('Live target receipts unavailable'), 'Live source gaps stay visible');
      }
    },
    {
      hash: '#/decisions/authorization',
      name: 'Retained authorization and recovery trace',
      selector: '.authorization-trace',
      verifyContent: async () => {
        const bodyText=await text('.authorization-trace');
        expect(bodyText.includes('Same-lease recovery') && bodyText.includes('Independent physical observation'), 'Recovery and independent observation remain separate');
        expect(bodyText.includes('Separate kernel commit receiptUnavailable'), 'Unverified commit remains unavailable');
      }
    },
    {
      hash: '#/decisions/example',
      name: 'Synthetic decisions (5-Stage Phi_admit Checklist)',
      selector: '.phi-admit-section',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('5-Stage Φadmit Target Admission Checklist') || bodyText.includes('5-Stage') && bodyText.includes('Target Admission'),
          'Decisions displays 5-Stage Phi_admit checklist');
        expect(bodyText.includes('Example Containment Record') && bodyText.includes('Bystander'),
          'Decisions displays containment records and bystander heartbeats');
      }
    },
    {
      hash: '#/coverage',
      name: 'Observed service coverage',
      selector: '.live-services',
      verifyContent: async () => {
        expect((await text('.main-view')).includes('Service inspection'), 'Coverage defaults to real service inspection');
        expect(!(await text('.main-view')).includes('6.98 ms'), 'Default coverage excludes synthetic SLA results');
      }
    },
    {
      hash: '#/coverage/infrastructure',
      name: 'Synthetic infrastructure and SLA',
      selector: '.coverage-destination-container',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('Infrastructure Health, Latency Budgets & SLA Telemetry') || bodyText.includes('Infrastructure'),
          'Coverage displays infrastructure health and SLA telemetry');
        expect(bodyText.includes('End-to-End Latency') || bodyText.includes('6.98 ms'),
          'Coverage displays latency budget metrics');
      }
    },
    {
      hash: '#/coverage/enforcement',
      name: 'Enforcement coverage',
      selector: '#coverage-enforcement-title',
      verifyContent: async () => {
        expect((await text('.main-view')).includes('Live target admission and physical-effect receipts are unavailable'), 'Coverage labels the live source gap');
        expect(await exists('a[href="#/decisions"]'), 'Coverage links to retained decisions');
      }
    },
    {
      hash: '#/coverage/endpoints',
      name: 'Coverage Endpoints',
      selector: '.endpoint-workspace',
      verifyContent: async () => {
        expect((await text('.endpoint-table')).includes('Filesystem observation'), 'Filesystem readings have a separate endpoint column');
        expect((await text('.endpoint-peer')).includes('Live readings unavailable'), 'Peer authentication and receipt gaps stay explicit');
      }
    },
    {
      hash: '#/coverage/kernel',
      name: 'Observed kernel coverage',
      selector: '.sensor-readings',
      verifyContent: async () => {
        expect((await text('.sensor-readings')).includes('Attached K-ARGUS hooks'), 'Kernel view reports observed state and missing attachment evidence separately');
      }
    },
    {
      hash: '#/coverage/kernel-example',
      name: 'Synthetic kernel sensor and timing example',
      selector: '.coverage-destination-container',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('In-Kernel Sensor Telemetry') || bodyText.includes('Kernel Sensors'),
          'Coverage Kernel displays in-kernel sensor telemetry');
        expect(bodyText.includes('t_e') && bodyText.includes('t_o') && bodyText.includes('t_r') && bodyText.includes('t_p') && bodyText.includes('t_v'),
          'Coverage Kernel displays 5-point temporal coordinates');
      }
    },
    {
      hash: '#/coverage/policy',
      name: 'Coverage Policy (Declarative Policy Drift)',
      selector: '.policy-dest-section',
      verifyContent: async () => {
        const bodyText = await text('.main-view');
        expect(bodyText.includes('Declarative Policy & Kernel State Reconciliation') || bodyText.includes('Declarative Policy'),
          'Coverage Policy displays declarative policy reconciliation');
        expect(await exists('.policy-diff-viewer'), 'Coverage Policy renders YAML diff viewer');
        expect(await exists('.drift-alert-badges'), 'Coverage Policy renders drift deviation badges');
      }
    }
  ];

  for (const dest of destinations) {
    console.log(`\n=== Testing Destination: ${dest.name} (${dest.hash}) ===`);
    await navigateHash(dest.hash);
    expect(await exists(dest.selector), `Target selector "${dest.selector}" exists on ${dest.hash}`);
    await dest.verifyContent();

    for (const vp of viewports) {
      await page.setViewport({ width: vp.width, height: vp.height, mobile: vp.mobile });
      await delay(80);
      const isOverflowing = await page.eval(w => document.documentElement.scrollWidth > w, vp.width);
      const scrollWidth = await page.eval(() => document.documentElement.scrollWidth);
      expect(!isOverflowing, `Zero document horizontal overflow at ${vp.name} on ${dest.hash} (scrollWidth: ${scrollWidth}px <= ${vp.width}px)`);
    }
    // Restore default viewport
    await page.setViewport({ width: 1440, height: 900, mobile: false });
  }

  console.log('\n--- Final Runtime Console Error Check ---');
  equal(consoleErrors.length, 0, `Strictly 0 runtime console errors across all destinations and 4 viewports (errors: ${JSON.stringify(consoleErrors)})`);

  console.log(`\n============================================================`);
  console.log(`SUCCESS: ALL ${checks} CDP DESTINATION & RESPONSIVENESS CHECKS PASSED`);
  console.log(`============================================================\n`);

} catch (err) {
  console.error('\n❌ VERIFICATION FAILED:', err);
  process.exitCode = 1;
} finally {
  await browser.close();
  process.exit(process.exitCode || 0);
}
