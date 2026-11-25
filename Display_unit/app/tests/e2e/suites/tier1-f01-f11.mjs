// Tier 1 Feature Coverage Tests: Features F01–F11 (55 tests: T1-F01-01 .. T1-F11-05).
// Strictly opaque-box: ZERO imports from `app/src/`.
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

export function getTests() {
  return [
    // =========================================================================
    // F01: Pre-change Baseline & Evidence Pinning
    // =========================================================================
    {
      id: 'T1-F01-01',
      tier: 1,
      feature: 'F01',
      features: ['F01'],
      title: 'npm run check and npm test pass with 0 failures',
      mode: 'cli',
      requirementRefs: ['R4', 'I-10', 'I-12'],
      async run({ oracles }) {
        const checkRes = await oracles.runCommand('npm', ['run', 'check'], { cwd: oracles.APP_ROOT });
        assert.equal(checkRes.code, 0, `npm run check failed:\n${checkRes.stderr}\n${checkRes.stdout}`);
        const testRes = await oracles.runCommand('npm', ['test'], { cwd: oracles.APP_ROOT });
        assert.equal(testRes.code, 0, `npm test failed:\n${testRes.stderr}\n${testRes.stdout}`);
        assert.doesNotMatch(testRes.stdout, /ℹ fail [1-9]/, 'Expected zero unit test failures');
      },
    },
    {
      id: 'T1-F01-02',
      tier: 1,
      feature: 'F01',
      features: ['F01'],
      title: 'SHA256SUMS.txt matches all handover artifacts including ONE_CLICK_PREVIEW.html',
      mode: 'cli',
      requirementRefs: ['R4', 'I-10', 'I-12'],
      async run({ oracles }) {
        const res = await oracles.runCommand('shasum', ['-a', '256', '-c', 'SHA256SUMS.txt'], {
          cwd: oracles.HANDOVER_ROOT,
        });
        assert.equal(res.code, 0, `SHA256SUMS.txt mismatch:\n${res.stdout}\n${res.stderr}`);
        const previewHtml = await readFile(resolve(oracles.HANDOVER_ROOT, 'ONE_CLICK_PREVIEW.html'), 'utf8');
        assert.match(previewHtml, /connect-src 'none'/, 'Standalone preview must enforce connect-src none');
      },
    },
    {
      id: 'T1-F01-03',
      tier: 1,
      feature: 'F01',
      features: ['F01'],
      title: 'ONE_CLICK_PREVIEW.html loads offline routes via file:// with zero errors or network leaks',
      mode: 'standalone',
      requirementRefs: ['R4', 'I-10', 'I-12'],
      async run({ previewUrl, withPage, browser, oracles }) {
        const url = previewUrl();
        await withPage(async (page) => {
          for (const route of ['#/overview', '#/recorded', '#/replay']) {
            await browser.openHash(page, url, route);
            const statusText = await browser.text(page, '.statusbar');
            assert.match(statusText, /Offline preview|Synthetic replay|Recorded native evidence/);
          }
          await browser.openHash(page, url, '#/overview');
          const banner = await browser.text(page, '#kg-mode-banner');
          assert.match(banner, /Offline preview/);
          assert.match(banner, /Read-only · offline file/);
          const vitals = await oracles.measureWebVitals(page);
          assert.ok(vitals.lcpMs <= 2500, `Standalone LCP ${vitals.lcpMs}ms exceeded 2500ms budget`);
          assert.ok(vitals.cls < 0.1, `Standalone CLS ${vitals.cls} exceeded 0.1 budget`);
          browser.assertNoConsoleErrors(page, 'T1-F01-03');
          browser.assertLocalRequestsOnly(page, url, 'T1-F01-03');
        });
      },
    },
    {
      id: 'T1-F01-04',
      tier: 1,
      feature: 'F01',
      features: ['F01'],
      title: 'Served console loads #/overview and fetches GET /api/v1/inspection with local collector label',
      mode: 'served',
      requirementRefs: ['R4', 'I-10', 'I-12'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        const resp = await fetch(`${url}/api/v1/inspection`);
        assert.equal(resp.status, 200);
        assert.match(resp.headers.get('content-type') || '', /^application\/json;\s*charset=utf-8/i);
        const body = await resp.json();
        assert.equal(body.version, 1);

        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview');
          await browser.waitForText(page, '#kg-mode-banner', /Read-only · local collector/);
          assert.match(await browser.text(page, '#kg-mode-banner'), /Read-only · local collector/);
          browser.assertNoConsoleErrors(page, 'T1-F01-04');
          browser.assertLocalRequestsOnly(page, url, 'T1-F01-04');
        });
      },
    },
    {
      id: 'T1-F01-05',
      tier: 1,
      feature: 'F01',
      features: ['F01'],
      title: 'p13_recorder, verify_artifacts.py, and pinned D06/D07/D12/D17/D25/D26/ARM64 digests verify cleanly',
      mode: 'cli',
      requirementRefs: ['R4', 'I-10', 'I-12'],
      async run({ oracles }) {
        const p13 = await oracles.runCommand('python3', ['-m', 'unittest', 'discover', 'tools/p13_recorder'], {
          cwd: oracles.REPO_ROOT,
        });
        assert.equal(p13.code, 0, `p13_recorder failed:\n${p13.stderr}\n${p13.stdout}`);

        const art = await oracles.runCommand(
          'python3',
          ['docs/architecture-gap-and-evolution/display-layer/verify_artifacts.py'],
          { cwd: oracles.REPO_ROOT },
        );
        assert.equal(art.code, 0, `verify_artifacts.py failed:\n${art.stderr}\n${art.stdout}`);

        const pinned = await oracles.loadPinnedArtifacts();
        assert.match(pinned.d06.sha256, /^06a31ce7/);
        assert.match(pinned.d07.sha256, /^57745945/);
        assert.match(pinned.d12.sha256, /^4a9fe8ee/);
        assert.match(pinned.d17.sha256, /^8303101d/);
        assert.match(pinned.d25.sha256, /^8a17982c/);
        assert.equal(pinned.d26.packetBytes, 5908);
        assert.match(pinned.d26.packetSha256, /^cba032c7/);
        assert.match(pinned.d26.manifestSha256, /^6fd60aed/);
        assert.match(pinned.arm64.sha256, /^16cbd261/);
      },
    },

    // =========================================================================
    // F02: F1 · Field-Level Inspector Attribution
    // =========================================================================
    {
      id: 'T1-F02-01',
      tier: 1,
      feature: 'F02',
      features: ['F02'],
      title: 'Node 03 inspector separates partial anchor from Unavailable in fixture fields',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-03', 'I-04', 'I-05'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.replay-step-control[data-action="TRACE_NEXT"]');
          await browser.click(page, '.event-dot[data-index="8"]');
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/effect/cell/node-03/node/node-03');
          const details = await browser.text(page, '#tab-details');
          assert.match(details, /SOURCE-LOCAL FIXTURE/);
          assert.match(details, /OPEN FULL NODE/);

          await browser.click(page, '#inspector-tab-attributes');
          const attrs = await browser.terms(page, '#tab-attributes');
          assert.match(attrs['Process Identity'], /miner\.elf · partial anchor \(pid=4892\)/);
          for (const field of ['Cgroup UUID', 'Mount Namespace', 'Boot UUID', 'Kernel Environment']) {
            if (field in attrs) assert.equal(attrs[field], 'Unavailable in fixture');
          }

          await browser.click(page, '#inspector-tab-provenance');
          const prov = await browser.text(page, '#tab-provenance');
          assert.match(prov, /No verifier result in fixture/);
          oracles.assertNoForbiddenPatterns(prov, undefined, 'T1-F02-01 provenance');
        });
      },
    },
    {
      id: 'T1-F02-02',
      tier: 1,
      feature: 'F02',
      features: ['F02'],
      title: 'Node 01 without local ancestry shows NO SOURCE-LOCAL FIXTURE and Unavailable process identity',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="0"]');
          await browser.click(page, '.mesh-page .mesh-node[data-id="node-01"]');
          const details = await browser.text(page, '#tab-details');
          assert.match(details, /NO SOURCE-LOCAL FIXTURE/);
          assert.match(details, /REPORTING FEED FRESH/);
          assert.match(details, /LOCAL EVIDENCE UNAVAILABLE/);

          await browser.click(page, '#inspector-tab-attributes');
          const attrs = await browser.terms(page, '#tab-attributes');
          assert.equal(attrs['Process Identity'], 'Unavailable in fixture');
        });
      },
    },
    {
      id: 'T1-F02-03',
      tier: 1,
      feature: 'F02',
      features: ['F02'],
      title: 'Observed (O0) receipt inspector supports keyboard tab switching, Raw JSON, and Copy JSON status',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-04', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/effect/cell/node-03/receipt/observed');
          const details = await browser.text(page, '#tab-details');
          assert.match(details, /O0/);
          assert.match(details, /bpf_lsm_socket_connect · attempt record/);

          await browser.focus(page, '#inspector-tab-details');
          await page.pressKey('ArrowRight');
          await browser.settle(page);
          await browser.keyboardActivate(page, '#inspector-tab-attributes', 'Enter');
          assert.equal(await page.eval(() => !document.getElementById('tab-attributes').hidden), true);

          await browser.keyboardActivate(page, '#inspector-tab-provenance', 'Enter');
          assert.equal(await page.eval(() => !document.getElementById('tab-provenance').hidden), true);

          await browser.keyboardActivate(page, '#inspector-tab-raw', 'Enter');
          const rawJson = JSON.parse(await browser.text(page, '#tab-raw code'));
          assert.equal(rawJson.id, 'observed');
          assert.equal(rawJson.receipt, 'O0');

          await browser.click(page, '#tab-raw [data-action="COPY_INSPECTOR_JSON"], #tab-raw [data-action="COPY_JSON"]');
          const liveRegion = await oracles.checkLiveRegionStatus(page, '.raw-json-status[role="status"]', 'JSON copied');
          assert.ok(liveRegion.domOk, `Expected Copy JSON role="status" announcement, got ${JSON.stringify(liveRegion)}`);
        });
      },
    },
    {
      id: 'T1-F02-04',
      tier: 1,
      feature: 'F02',
      features: ['F02'],
      title: 'Veto branch admission (O6) inspector states refusal with zero commit or effect lines',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-05', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/veto/admission/cell/node-03/receipt/admission');
          const details = await browser.text(page, '#tab-details');
          assert.match(details, /target refused the request/i);
          assert.match(details, /Commit and effect are absent/i);
          await browser.click(page, '[data-action="INSPECTOR"][data-value="audit"], #inspector-tab-audit');
          const pageText = await browser.text(page, 'main');
          assert.match(pageText, /INC-2048/);
          assert.match(pageText, /Target-local veto/i);
          assert.doesNotMatch(pageText, /Kernel policy commit|Enforcement effect observed/);
        });
      },
    },
    {
      id: 'T1-F02-05',
      tier: 1,
      feature: 'F02',
      features: ['F02'],
      title: 'Fixture-authenticated edge node-03:node-05 separates transport from workload session and bytes',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="8"]');
          await browser.click(page, '.mesh-page .mesh-link[data-id="node-03:node-05"]');
          const details = await browser.text(page, '#tab-details');
          assert.match(details, /LINK STATUS\s*authenticated-in-fixture/i);
          assert.match(details, /MODELED IN FIXTURE/i);
          assert.match(details, /WORKLOAD SESSION\s*UNCONFIRMED/i);
          assert.match(details, /DELIVERED BYTES\s*UNAVAILABLE/i);
          assert.match(details, /An authenticated peer link is not proof of process traffic, authority, or execution\./);
        });
      },
    },

    // =========================================================================
    // F03: F2 · Relay Receiver vs Signer Separation
    // =========================================================================
    {
      id: 'T1-F03-01',
      tier: 1,
      feature: 'F03',
      features: ['F03'],
      title: 'relay-1 Provenance separates Original observer, Sending peer, Receiving peer, and Unavailable Signer',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-03', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/relay-1/cell/node-03/receipt/relay-1');
          await browser.click(page, '#inspector-tab-provenance');
          const prov = await browser.terms(page, '#tab-provenance');
          assert.equal(prov['Original observer'], 'node-03');
          assert.equal(prov['Sending peer'], 'node-03');
          assert.equal(prov['Receiving peer'], 'node-05');
          assert.equal(prov['Transport peer identity'], 'Unavailable in fixture');
          assert.equal(prov['Ed25519 Signer Key'], 'Unavailable in fixture');
          assert.equal(prov['Cryptographic verification'], 'No verifier result in fixture');
        });
      },
    },
    {
      id: 'T1-F03-02',
      tier: 1,
      feature: 'F03',
      features: ['F03'],
      title: 'relay-2 Provenance distinguishes node-03 origin, node-05 sender, node-07 receiver, and unavailable signer',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-03', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/relay-2/cell/node-03/receipt/relay-2');
          await browser.click(page, '#inspector-tab-provenance');
          const prov = await browser.terms(page, '#tab-provenance');
          assert.equal(prov['Original observer'], 'node-03');
          assert.equal(prov['Sending peer'], 'node-05');
          assert.equal(prov['Receiving peer'], 'node-07');
          assert.equal(prov['Ed25519 Signer Key'], 'Unavailable in fixture');
        });
      },
    },
    {
      id: 'T1-F03-03',
      tier: 1,
      feature: 'F03',
      features: ['F03'],
      title: 'sealed (Step 2/9) Provenance cites INC-2048/O2 and node-03 without transport peer rows',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-03'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/sealed/cell/node-03/receipt/sealed');
          await browser.click(page, '#inspector-tab-provenance');
          const prov = await browser.terms(page, '#tab-provenance');
          assert.match(prov['Evidence envelope'], /INC-2048\/O2 · modeled DSSE/);
          assert.equal(prov['Original observer'], 'node-03');
          assert.equal('Sending peer' in prov, false);
          assert.equal('Receiving peer' in prov, false);
        });
      },
    },
    {
      id: 'T1-F03-04',
      tier: 1,
      feature: 'F03',
      features: ['F03'],
      title: 'Evidence lens edge node-05:node-07 links directly to relay-2 receipt with separated peer roles',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="3"]');
          await browser.click(page, '[data-action="LENS"][data-value="evidence"]');
          await browser.click(page, '.mesh-link.has-delivery[data-id="node-05:node-07"]');
          const content = await browser.text(page, '.inspector-content');
          assert.match(content, /SIGNED EVIDENCE\s*node-05\s*→\s*node-07/);
          assert.match(content, /1 delivery · INC-2048\/O2/);

          await browser.click(page, '#record-inspector [data-action="OPEN_TRACE_RECORD"]');
          const flowText = await browser.text(page, '.flow-table');
          assert.match(flowText, /node-05.*→.*node-07/);
          assert.match(flowText, /INC-2048\/O2/);
        });
      },
    },
    {
      id: 'T1-F03-05',
      tier: 1,
      feature: 'F03',
      features: ['F03'],
      title: 'Node 05 component transfers separate inbound relay-1 from outbound relay-2 citing INC-2048/O2',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-03', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-05');
          await browser.click(page, '.event-dot[data-index="3"]');
          const rows = await page.eval(() =>
            [...document.querySelectorAll('#node-transfers tbody tr')].map((tr) => tr.textContent.trim()),
          );
          assert.equal(rows.length, 2);
          assert.match(rows[0], /node-03 · Mesh sender\s*→\s*node-05 · Mesh receiver/);
          assert.match(rows[0], /INC-2048\/O2/);
          assert.match(rows[1], /node-05 · Mesh sender\s*→\s*node-07 · Mesh receiver/);
          assert.match(rows[1], /INC-2048\/O2/);
        });
      },
    },

    // =========================================================================
    // F04: F6 · 64-bit Decimal String / BigInt Precision
    // =========================================================================
    {
      id: 'T1-F04-01',
      tier: 1,
      feature: 'F04',
      features: ['F04'],
      title: 'Service detail renders 64-bit cpuNanoseconds 9007199254740993 (> MAX_SAFE_INTEGER) without rounding',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'Parts-5-6', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              serviceOverrides: {
                'kargus-obs.service': {
                  cpuNanoseconds: '9007199254740993',
                  memoryBytes: '1073741824',
                  pid: '1201',
                },
              },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForSelector(page, '.live-service-table');
            await browser.click(page, '[data-action="LIVE_UNIT"][data-id="kargus-obs.service"]');
            const detailText = await browser.text(page, '.live-service-table');
            assert.match(detailText, /9,007,199,254,740,993/);
            assert.doesNotMatch(detailText, /9,007,199,254,740,992/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F04-02',
      tier: 1,
      feature: 'F04',
      features: ['F04'],
      title: 'Live telemetry preserves UINT64_MAX - 1 (18446744073709551614) without low-bit loss',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'Parts-5-6', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const maxMinusOne = '18446744073709551614';
        const srv = await startMockCollector({
          inspectionHandler: () => {
            const now = Date.now();
            return oracles.buildInspectionPayload({
              hostCounters: {
                boot: 'a'.repeat(64),
                uptimeNs: maxMinusOne,
                cpu: { busyTicks: '10', totalTicks: '100', idleTicks: '85', iowaitTicks: '5' },
                memory: { totalKiB: '16384', availableKiB: '8192' },
                interfaces: [],
              },
              observer: {
                pid: '101',
                generation: 'b'.repeat(64),
                sampleNs: maxMinusOne,
                expiresAt: now + 30_000,
                counters: {
                  kernel_received_records: maxMinusOne,
                  broker_validated_records: '1000',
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
            await browser.openHash(page, srv.url, '#/analytics/live');
            await browser.waitForText(page, '#live-telemetry', /18,446,744,073,709,551,614/);
            const telText = await browser.text(page, '#live-telemetry');
            assert.match(telText, /18,446,744,073,709,551,614/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F04-03',
      tier: 1,
      feature: 'F04',
      features: ['F04'],
      title: 'D12/M2 evidence paths format 64,455,385,988 ns (a-to-b) and 56,765,769,401 ns (b-to-a)',
      mode: 'served',
      requirementRefs: ['Audit-F6', 'Parts-5-6', 'I-01'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          assert.match(await browser.text(page, 'main'), /64,455,385,988 ns · (?:64455385988 · )?origin clock/);
          await browser.openHash(page, url, '#/evidence/path/b-to-a');
          assert.match(await browser.text(page, 'main'), /56,765,769,401 ns · (?:56765769401 · )?origin clock/);
        });
      },
    },
    {
      id: 'T1-F04-04',
      tier: 1,
      feature: 'F04',
      features: ['F04'],
      title: 'display-envelope.example.json validates against display-envelope.schema.json with exact BigInt',
      mode: 'cli',
      requirementRefs: ['Audit-F6', 'I-01', 'I-09'],
      async run({ oracles }) {
        const pinned = await oracles.loadPinnedArtifacts();
        const check = await oracles.validateDisplayEnvelope(pinned.example);
        assert.equal(check.valid, true, `Schema errors: ${check.errors.join('; ')}`);
        const check2 = await oracles.validateDisplayEnvelope({
          ...pinned.example,
          source: { ...pinned.example.source, source_time_ns: '9007199254740993' },
          hidden_count_decimal: '0',
          summary: { ...pinned.example.summary, counter_decimal: '42' },
        });
        assert.equal(check2.valid, true, `Schema errors: ${check2.errors.join('; ')}`);
        assert.equal(BigInt('9007199254740993'), 9007199254740993n);
      },
    },
    {
      id: 'T1-F04-05',
      tier: 1,
      feature: 'F04',
      features: ['F04'],
      title: 'Service unit detail displays exact decimal-string Main PID (1,201) and memoryBytes (1,073,741,824)',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'I-01'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              serviceOverrides: {
                'kargus-obs.service': {
                  pid: '1201',
                  memoryBytes: '1073741824',
                },
              },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForSelector(page, '.live-service-table');
            await browser.click(page, '[data-action="LIVE_UNIT"][data-id="kargus-obs.service"]');
            const detail = await browser.text(page, '.live-service-table');
            assert.match(detail, /1,201/);
            assert.match(detail, /1,073,741,824/);
          });
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F05: F6 · Join Integrity & prop- Guard
    // =========================================================================
    {
      id: 'T1-F05-01',
      tier: 1,
      feature: 'F05',
      features: ['F05'],
      title: 'D26/M1 + D25/M1 case views preserve exact runId and targetReference SHA-256 across overview/handoff',
      mode: 'served',
      requirementRefs: ['Audit-F6', 'File14-B02', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        await withPage(async (page) => {
          for (const [scenario, idx] of [
            ['missing-proof', 0],
            ['normal', 1],
          ]) {
            const c = pinned.d26.packet.cases[idx];
            await browser.openHash(page, url, `#/case/${scenario}/overview`);
            const mainText = await browser.text(page, 'main');
            assert.ok(mainText.includes(c.run_id), `Missing run_id for ${scenario}`);
            const d25Case = pinned.d25.data[scenario];
            assert.ok(mainText.includes(d25Case.delivery.target_outcome), `Missing D25 verdict for ${scenario}`);
          }
        });
      },
    },
    {
      id: 'T1-F05-02',
      tier: 1,
      feature: 'F05',
      features: ['F05'],
      title: 'D12/M2 a-to-b Source references disclosure matches exact pinned SHA-256 and work IDs',
      mode: 'served',
      requirementRefs: ['Audit-F6', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        const join = pinned.d12.data.checks.a_to_b.join;
        const graph = pinned.d12.data.checks.a_to_b.graph;
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          await browser.click(page, '[data-id="evidence-path-source"]');
          const srcText = await browser.text(page, '#evidence-path-source');
          assert.ok(srcText.includes(oracles.sha256Hex(join.event_id)), 'Missing hashed eventReference');
          assert.ok(srcText.includes(oracles.sha256Hex(graph.process_id)), 'Missing hashed processReference');
          assert.ok(srcText.includes(join.archive_request_sha256), 'Missing requestSha256');
          assert.ok(srcText.includes(join.receiver_work_id), 'Missing workId');
          assert.ok(srcText.includes(pinned.d12.sha256.slice(0, 16)), 'Missing verificationSha256');
        });
      },
    },
    {
      id: 'T1-F05-03',
      tier: 1,
      feature: 'F05',
      features: ['F05'],
      title: 'D06/M3 and D07/M3 node delivery matrix keeps separate run columns and explicit cross-run footnote',
      mode: 'served',
      requirementRefs: ['Audit-F6', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/burst/10');
          const matrix = await browser.text(page, '#recorded-fleet-matrix');
          assert.match(matrix, /Rows align logical node labels across captures\. Counts and event references stay within their own run\./);
          const row10 = await page.eval(() =>
            [...document.querySelectorAll('#recorded-fleet-matrix tr[data-node="10"] td')].map((td) => td.textContent.trim()),
          );
          assert.deepEqual(row10, ['B', '152', '127', '25', '10']);
        });
      },
    },
    {
      id: 'T1-F05-04',
      tier: 1,
      feature: 'F05',
      features: ['F05'],
      title: 'Authoritative correlation envelope validates and /display/v1/evidence renders authoritative linkage',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'File14-B02', 'I-07', 'I-08'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const env = oracles.buildDisplayEnvelope({
          record_id: 'ev-auth-001',
          availability: 'wire',
          origin: 'observed',
          quality: 'fresh',
          correlation: {
            event_ref: 'sha256:' + 'a'.repeat(64),
            evidence_ref: 'sha256:' + 'b'.repeat(64),
            proposal_ref: 'sha256:' + 'c'.repeat(64),
            capability_ref: 'sha256:' + 'd'.repeat(64),
            audit_ref: 'sha256:' + 'e'.repeat(64),
            linkage_status: 'authoritative',
          },
        });
        const check = await oracles.validateDisplayEnvelope(env);
        assert.equal(check.valid, true, check.errors.join('; '));

        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname === '/display/v1/evidence/ev-auth-001') return env;
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          const resp = await fetch(`${srv.url}/display/v1/evidence/ev-auth-001`);
          assert.equal(resp.status, 200);
          const body = await resp.json();
          assert.equal(body.correlation.linkage_status, 'authoritative');
          // Verify real app integration against `/display/v1/*` if implemented (M4 requirement).
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/evidence');
            const hitDisplayApi = srv.requests.some((r) => r.pathname.startsWith('/display/v1/'));
            assert.ok(
              hitDisplayApi,
              'App did not query /display/v1/* read-model endpoint (M4 Part 9 / F21 not yet wired)',
            );
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F05-05',
      tier: 1,
      feature: 'F05',
      features: ['F05'],
      title: 'D17/M1 authorization decisions view reconciles exact run, proposalSha256, and verificationSha256',
      mode: 'served',
      requirementRefs: ['Audit-F6', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        const pinned = await oracles.loadPinnedArtifacts();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/decisions/authorization');
          const mainText = await browser.text(page, 'main');
          assert.ok(mainText.includes(pinned.d17.data.run), 'Missing D17 run');
          assert.ok(mainText.includes('38627a41'), 'Missing proposalSha256 prefix');
          assert.ok(mainText.includes(pinned.d17.sha256.slice(0, 16)), 'Missing D17 verificationSha256');
        });
      },
    },

    // =========================================================================
    // F06: F3 · Replay Inspection Link Lens Preservation
    // =========================================================================
    {
      id: 'T1-F06-01',
      tier: 1,
      feature: 'F06',
      features: ['F06'],
      title: 'Inspection link from veto Step 1/7 with evidence lens preserves lens in fresh tab',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        let inspectHref = '';
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.replay-branch');
          await browser.click(page, '.event-dot[data-index="0"]');
          await browser.click(page, '[data-action="LENS"][data-value="evidence"]');
          await browser.click(page, '.timeline-inspect');
          inspectHref = await browser.attr(page, '#record-inspector a[href^="#/replay/inspect/"]', 'href');
          assert.ok(inspectHref, 'Missing inspection link in inspector');
        });

        await withPage(async (fresh) => {
          await browser.openHash(fresh, url, inspectHref);
          assert.equal(await browser.text(fresh, '.replay-branch'), 'Veto path ⇄');
          assert.equal(await browser.text(fresh, '.kg-scrubber-label'), 'Step 1/7');
          assert.equal(await browser.has(fresh, '#record-inspector.open'), true);
          const evidencePressed = await fresh.eval(() => {
            const btn = document.querySelector('[data-action="LENS"][data-value="evidence"]');
            return btn?.getAttribute('aria-pressed') === 'true' || btn?.classList.contains('active');
          });
          assert.equal(
            evidencePressed,
            true,
            `Expected evidence lens preserved via inspection link '${inspectHref}', but lens reset to default (F3 bug)`,
          );
        });
      },
    },
    {
      id: 'T1-F06-02',
      tier: 1,
      feature: 'F06',
      features: ['F06'],
      title: 'Inspection link from admitted Step 8/9 commit with authority lens preserves authority lens',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        let inspectHref = '';
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="7"]');
          await browser.click(page, '[data-action="LENS"][data-value="authority"]');
          await browser.click(page, '.timeline-inspect');
          inspectHref = await browser.attr(page, '#record-inspector a[href^="#/replay/inspect/"]', 'href');
          assert.ok(inspectHref, 'Missing inspection link');
        });

        await withPage(async (fresh) => {
          await browser.openHash(fresh, url, inspectHref);
          assert.equal(await browser.text(fresh, '.replay-branch'), 'Admitted path ⇄');
          assert.equal(await browser.text(fresh, '.kg-scrubber-label'), 'Step 8/9');
          assert.equal(await browser.has(fresh, '#record-inspector.open'), true);
          const authorityActive = await fresh.eval(() => {
            const btn = document.querySelector('[data-action="LENS"][data-value="authority"]');
            return btn?.getAttribute('aria-pressed') === 'true' || btn?.classList.contains('active');
          });
          assert.equal(
            authorityActive,
            true,
            `Expected authority lens preserved via inspection link '${inspectHref}' (F3 bug)`,
          );
        });
      },
    },
    {
      id: 'T1-F06-03',
      tier: 1,
      feature: 'F06',
      features: ['F06'],
      title: 'Node inspection link preserves node screen, Step 4/9, workload lens, and Back restores prior route',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="3"]');
          await browser.click(page, '[data-action="LENS"][data-value="workload"]');
          await browser.click(page, '.mesh-page .mesh-node[data-id="node-05"]');
          await browser.click(page, '#record-inspector [data-action="EXPANSION"][data-value="deep"]');
          const priorHash = await page.eval(() => location.hash);
          const href = await browser.attr(page, '#kg-mode-banner a[href^="#/replay/inspect/"]', 'href');
          assert.ok(href, 'Missing banner inspection link');
          await browser.click(page, '#kg-mode-banner a[href^="#/replay/inspect/"]');
          assert.equal(await browser.text(page, '.kg-scrubber-label'), 'Step 4/9');
          assert.match(href, /\?lens=workload/, `Expected workload lens in inspection link '${href}'`);
          await page.eval(() => history.back());
          await browser.settle(page);
          assert.equal(await page.eval(() => location.hash), priorHash);
        });
      },
    },
    {
      id: 'T1-F06-04',
      tier: 1,
      feature: 'F06',
      features: ['F06'],
      title: 'Legacy workspace routes #/replay and #/replay/node/node-05 remain functional',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          assert.equal(await browser.text(page, '.replay-branch'), 'Admitted path ⇄');
          assert.match(await browser.text(page, '.statusbar'), /Synthetic replay/);

          await browser.openHash(page, url, '#/replay/node/node-05');
          assert.match(await browser.text(page, '#node-title'), /node-05/);
          assert.equal(await browser.has(page, '.workbench[data-selection="node-05"]'), true);
        });
      },
    },
    {
      id: 'T1-F06-05',
      tier: 1,
      feature: 'F06',
      features: ['F06'],
      title: 'Served and ONE_CLICK_PREVIEW.html both restore relay-1 edge inspection link and lens consistently',
      mode: 'dual',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06'],
      async run({ getServeUrl, previewUrl, withPage, browser }) {
        const targets = [await getServeUrl(), previewUrl()];
        const snapshots = [];
        for (const base of targets) {
          await withPage(async (page) => {
            await browser.openHash(page, base, '#/replay');
            await browser.click(page, '.event-dot[data-index="2"]');
            await browser.click(page, '[data-action="LENS"][data-value="evidence"]');
            await browser.click(page, '.mesh-link.has-delivery[data-id="node-03:node-05"]');
            const href = await browser.attr(page, '#record-inspector a[href^="#/replay/inspect/"]', 'href');
            assert.ok(href, 'Missing inspection link');
            await browser.openHash(page, base, href);
            const branch = await browser.text(page, '.replay-branch');
            const step = await browser.text(page, '.kg-scrubber-label');
            const heading = await browser.text(page, '#record-inspector h2');
            const evidenceActive = await page.eval(() => {
              const btn = document.querySelector('[data-action="LENS"][data-value="evidence"]');
              return btn?.getAttribute('aria-pressed') === 'true' || btn?.classList.contains('active');
            });
            assert.equal(evidenceActive, true, `Expected preserved evidence lens on ${base} for '${href}' (F3 bug)`);
            snapshots.push({ branch, step, heading, evidenceActive });
          });
        }
        assert.deepEqual(snapshots[0], snapshots[1]);
        assert.equal(snapshots[0].step, 'Step 3/9');
        assert.match(snapshots[0].heading, /node-03 ↔ node-05/);
      },
    },

    // =========================================================================
    // F07: F4 · Example View Live-Copy & UTC Cleanup
    // =========================================================================
    {
      id: 'T1-F07-01',
      tier: 1,
      feature: 'F07',
      features: ['F07'],
      title: '#/overview/example shows Synthetic overview statusbar with zero unverified live claims',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Audit-F4', 'Parts-1-3', 'I-04', 'I-05'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview/example');
          const sb = await browser.text(page, '.statusbar');
          assert.match(sb, /Synthetic overview/);
          assert.match(sb, /Embedded example/);
          assert.match(sb, /Illustrative/);
          assert.match(sb, /Modeled only/);
          const bodyText = await browser.text(page, 'main');
          oracles.assertNoForbiddenPatterns(bodyText, undefined, 'T1-F07-01');
        });
      },
    },
    {
      id: 'T1-F07-02',
      tier: 1,
      feature: 'F07',
      features: ['F07'],
      title: '#/evidence/example renders Synthetic evidence distinct from #/evidence and #/evidence/receipts',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'I-04', 'I-05'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/evidence/example');
          const sb = await browser.text(page, '.statusbar');
          assert.match(sb, /Synthetic evidence/);
          assert.match(sb, /Embedded example/);
          assert.match(sb, /Modeled only/);

          await browser.openHash(page, url, '#/evidence');
          assert.doesNotMatch(await browser.text(page, '.statusbar'), /Synthetic evidence/);
        });
      },
    },
    {
      id: 'T1-F07-03',
      tier: 1,
      feature: 'F07',
      features: ['F07'],
      title: '#/workloads/example and #/decisions/example show Synthetic topology / admission distinct from recorded',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'I-04', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/workloads/example');
          assert.match(await browser.text(page, '.statusbar'), /Synthetic topology/);
          await browser.openHash(page, url, '#/decisions/example');
          assert.match(await browser.text(page, '.statusbar'), /Synthetic admission/);
          await browser.openHash(page, url, '#/workloads');
          assert.doesNotMatch(await browser.text(page, '.statusbar'), /Synthetic topology/);
        });
      },
    },
    {
      id: 'T1-F07-04',
      tier: 1,
      feature: 'F07',
      features: ['F07'],
      title: '#/coverage/kernel-example shows Synthetic coverage (Modeled only) distinct from #/coverage/kernel',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'I-05', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/coverage/kernel-example');
          const sbEx = await browser.text(page, '.statusbar');
          assert.match(sbEx, /Synthetic coverage/);
          assert.match(sbEx, /Modeled only/);
          await browser.openHash(page, url, '#/coverage/kernel');
          assert.doesNotMatch(await browser.text(page, '.statusbar'), /Synthetic coverage/);
        });
      },
    },
    {
      id: 'T1-F07-05',
      tier: 1,
      feature: 'F07',
      features: ['F07'],
      title: 'D07 and D26 show Capture UTC unavailable while ARM64 shows exact 09:26:58–09:28:01 UTC window',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'I-05', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/burst/10');
          assert.match(await browser.text(page, '.statusbar'), /Capture window unavailable · receipt 18:53:00 UTC · 2026-11-17/);
          await browser.openHash(page, url, '#/case/normal/overview');
          assert.match(await browser.text(page, '.statusbar'), /18:13:44–18:14:12 UTC · 2026-11-15/);
          await browser.openHash(page, url, '#/evidence/path/arm64-a-to-b');
          assert.match(await browser.text(page, '.statusbar'), /09:26:58–09:28:01 UTC · 2026-11-22/);
        });
      },
    },

    // =========================================================================
    // F08: Complete Check & Local Browser Harness
    // =========================================================================
    {
      id: 'T1-F08-01',
      tier: 1,
      feature: 'F08',
      features: ['F08'],
      title: 'npm run check covers and syntax-checks every app/src/*.js and app/scripts/*.mjs file',
      mode: 'cli',
      requirementRefs: ['Explorer-1.5', 'I-10', 'I-12'],
      async run({ oracles }) {
        const pkg = JSON.parse(await readFile(resolve(oracles.APP_ROOT, 'package.json'), 'utf8'));
        const checkCmd = pkg.scripts?.check || '';
        const srcFiles = (await readdir(resolve(oracles.APP_ROOT, 'src'))).filter((f) => f.endsWith('.js')).sort();
        const scriptFiles = (await readdir(resolve(oracles.APP_ROOT, 'scripts'))).filter((f) => f.endsWith('.mjs')).sort();
        const usesCheckRunner = /\bscripts\/check\.mjs\b/.test(checkCmd);
        let checkRunnerSrc = '';
        if (usesCheckRunner) {
          checkRunnerSrc = await readFile(resolve(oracles.APP_ROOT, 'scripts/check.mjs'), 'utf8');
        }

        for (const f of srcFiles) {
          const res = await oracles.runCommand(process.execPath, ['--check', `src/${f}`], { cwd: oracles.APP_ROOT });
          assert.equal(res.code, 0, `Syntax check failed for src/${f}: ${res.stderr}`);
          if (!usesCheckRunner) {
            assert.ok(
              checkCmd.includes(`src/${f}`),
              `package.json scripts.check omits src/${f} (M1 F08 gap)`,
            );
          }
        }
        for (const f of scriptFiles) {
          const res = await oracles.runCommand(process.execPath, ['--check', `scripts/${f}`], { cwd: oracles.APP_ROOT });
          assert.equal(res.code, 0, `Syntax check failed for scripts/${f}: ${res.stderr}`);
          if (!usesCheckRunner) {
            assert.ok(
              checkCmd.includes(`scripts/${f}`),
              `package.json scripts.check omits scripts/${f} (M1 F08 gap)`,
            );
          }
        }
        if (usesCheckRunner) {
          assert.match(checkRunnerSrc, /src/, 'scripts/check.mjs must cover src/');
          assert.match(checkRunnerSrc, /scripts/, 'scripts/check.mjs must cover scripts/');
          assert.match(checkRunnerSrc, /tests/, 'scripts/check.mjs must cover tests/');
        }
        const runRes = await oracles.runCommand('npm', ['run', 'check'], { cwd: oracles.APP_ROOT });
        assert.equal(runRes.code, 0, `npm run check failed:\n${runRes.stderr}`);
      },
    },
    {
      id: 'T1-F08-02',
      tier: 1,
      feature: 'F08',
      features: ['F08'],
      title: 'Self-contained local CDP harness connects to Chromium against ephemeral serve.mjs PORT=0',
      mode: 'served',
      requirementRefs: ['Explorer-1.5', 'I-10'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
        assert.notEqual(new URL(url).port, '4173');
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview');
          const ver = await page.browser.send('Browser.getVersion');
          assert.ok(ver.product, 'Expected Chrome Browser.getVersion product string');
          assert.equal(await browser.has(page, '.workbench'), true);
          browser.assertNoConsoleErrors(page, 'T1-F08-02');
        });
      },
    },
    {
      id: 'T1-F08-03',
      tier: 1,
      feature: 'F08',
      features: ['F08'],
      title: 'Served navigation across #/overview, #/recorded, #/replay yields zero console errors and zero failed requests',
      mode: 'served',
      requirementRefs: ['Explorer-1.5', 'I-10', 'I-12'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const route of ['#/overview', '#/recorded', '#/replay']) {
            await browser.openHash(page, url, route);
            assert.equal(await browser.has(page, 'main'), true);
          }
          browser.assertNoConsoleErrors(page, 'T1-F08-03');
          browser.assertLocalRequestsOnly(page, url, 'T1-F08-03');
          const nonCanceledFails = page.failedRequests.filter((r) => !r.canceled);
          assert.equal(nonCanceledFails.length, 0, `Failed requests: ${JSON.stringify(nonCanceledFails)}`);
        });
      },
    },
    {
      id: 'T1-F08-04',
      tier: 1,
      feature: 'F08',
      features: ['F08'],
      title: 'ONE_CLICK_PREVIEW.html matches served mode across #/overview, #/recorded, #/replay smoke checks',
      mode: 'standalone',
      requirementRefs: ['Explorer-1.5', 'I-10', 'I-12'],
      async run({ previewUrl, withPage, browser }) {
        const url = previewUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview');
          assert.equal(await browser.text(page, 'h1'), 'Overview');
          await browser.openHash(page, url, '#/recorded');
          assert.equal(await browser.text(page, 'h1'), 'Recorded evidence library');
          await browser.openHash(page, url, '#/replay');
          assert.equal(await browser.count(page, '.event-dot'), 9);
          browser.assertNoConsoleErrors(page, 'T1-F08-04');
          browser.assertLocalRequestsOnly(page, url, 'T1-F08-04');
        });
      },
    },
    {
      id: 'T1-F08-05',
      tier: 1,
      feature: 'F08',
      features: ['F08'],
      title: 'python3 tools/verify_project.py passes with exit code 0',
      mode: 'cli',
      requirementRefs: ['R4', 'AGENTS.md', 'I-10'],
      async run({ oracles }) {
        const res = await oracles.runCommand('python3', ['tools/verify_project.py'], { cwd: oracles.REPO_ROOT });
        assert.equal(res.code, 0, `verify_project.py failed:\n${res.stdout}\n${res.stderr}`);
      },
    },

    // =========================================================================
    // F09: F4 · Cross-Tab Context Strip & Direct Access
    // =========================================================================
    {
      id: 'T1-F09-01',
      tier: 1,
      feature: 'F09',
      features: ['F09'],
      title: 'Persistent source-context strip renders Scope, Time, and Coverage across all 3 source tabs',
      mode: 'http',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-05', 'I-06', 'I-13'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () => oracles.buildInspectionPayload(),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.source-context', /14 service readings/);
            for (const [route, expectedLabel] of [
              ['#/overview', 'Live inspection'],
              ['#/recorded', 'Recorded native evidence'],
              ['#/replay', 'Synthetic replay'],
            ]) {
              await browser.openHash(page, srv.url, route);
              assert.match(await browser.text(page, '.statusbar'), new RegExp(expectedLabel));
              const ctx = await browser.terms(page, '.source-context');
              assert.ok('Scope' in ctx && 'Time' in ctx && 'Coverage' in ctx, `Missing fields in ${route}: ${JSON.stringify(ctx)}`);
            }
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T1-F09-02',
      tier: 1,
      feature: 'F09',
      features: ['F09'],
      title: 'Direct access links on #/overview land directly on node, transfers, path, decisions, and coverage',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-06', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const [key, expectedPrefix] of [
            ['node', '#/delivery/'],
            ['transfers', '#/delivery/'],
            ['path', '#/evidence/path/'],
            ['decisions', '#/decisions'],
            ['coverage', '#/coverage/kernel'],
          ]) {
            await browser.openHash(page, url, '#/overview');
            await browser.keyboardActivate(page, `.data-access a[data-direct-access="${key}"]`, 'Enter');
            const hash = await page.eval(() => location.hash);
            assert.ok(hash.startsWith(expectedPrefix), `Direct link ${key} went to ${hash}`);
            const currentTab = await browser.text(page, '.workbench-nav [aria-current]');
            assert.ok(currentTab.length > 0);
          }
        });
      },
    },
    {
      id: 'T1-F09-03',
      tier: 1,
      feature: 'F09',
      features: ['F09'],
      title: 'Activating Recorded node transfers then browser Back returns to #/overview and restores focus',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview');
          await browser.keyboardActivate(page, '.data-access a[data-direct-access="transfers"]', 'Enter');
          assert.equal(await page.eval(() => location.hash), '#/delivery/burst/1/transfers');
          await page.eval(() => history.back());
          await browser.settle(page);
          assert.equal(await page.eval(() => location.hash), '#/overview');
          const active = await browser.activeElementInfo(page);
          assert.equal(active.text, 'Recorded node transfers');
        });
      },
    },
    {
      id: 'T1-F09-04',
      tier: 1,
      feature: 'F09',
      features: ['F09'],
      title: '#/recorded library filter announces filtered count in role="status" and Clear filter restores 4 groups',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/recorded');
          await browser.fillInput(page, '#library-query', 'D07');
          const status = await oracles.checkLiveRegionStatus(page, '#library-count', '1 of 4 evidence groups');
          assert.equal(status.ok, true, JSON.stringify(status));
          await browser.click(page, '[data-action="CLEAR_LIBRARY_FILTER"]');
          assert.match(await browser.text(page, '#library-count'), /4 of 4 evidence groups/);
        });
      },
    },
    {
      id: 'T1-F09-05',
      tier: 1,
      feature: 'F09',
      features: ['F09'],
      title: 'Standalone preview labels Offline preview while served connected labels Local collector connected',
      mode: 'dual',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-05', 'I-06'],
      async run({ previewUrl, startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () => oracles.buildInspectionPayload(),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, previewUrl(), '#/overview');
            assert.match(await browser.text(page, '#kg-mode-banner'), /Offline preview/);
            assert.match(await browser.text(page, '#kg-mode-banner'), /Read-only · offline file/);
            assert.match(await browser.text(page, '.statusbar'), /Collector unavailable in offline file/);
          });
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '.statusbar', /14 service readings · event coverage unknown/);
            assert.match(await browser.text(page, '#kg-mode-banner'), /Local collector connected/);
            assert.match(await browser.text(page, '#kg-mode-banner'), /Read-only · local collector/);
          });
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F10: Companion 5-Panel Selected-Node Composition
    // =========================================================================
    {
      id: 'T1-F10-01',
      tier: 1,
      feature: 'F10',
      features: ['F10'],
      title: 'Node 03 Panel 1 (Identity and coverage) shows role, cell, freshness, coverage link, and Why unavailable',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="8"]');
          const mainText = await browser.text(page, 'main');
          assert.match(mainText, /node-03/);
          assert.match(mainText, /auth-service/);
          assert.match(mainText, /us-east/i);
          assert.match(mainText, /cell-07/i);
          assert.match(mainText, /fresh/i);
          assert.match(mainText, /SOURCE-LOCAL FIXTURE/);
          assert.ok(
            /Why unavailable/i.test(mainText) || /LOCAL ANCESTRY/i.test(mainText),
            'Expected Why unavailable disclosure or explicit local ancestry limits',
          );
          assert.equal(await browser.has(page, 'a[href="#/coverage/kernel"], [data-action="WORKSPACE"][data-value="kernel"], .node-page a[href*="coverage"]'), true);
        });
      },
    },
    {
      id: 'T1-F10-02',
      tier: 1,
      feature: 'F10',
      features: ['F10'],
      title: 'Node 03 Panel 2 (Mesh relationships) shows focused neighbors and exact omitted count (11 of 16)',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          const peerSection = await browser.text(page, '#node-peer-context, .node-relationships, main');
          for (const peer of ['node-01', 'node-02', 'node-05', 'node-06', 'node-07']) {
            assert.ok(peerSection.includes(peer), `Missing neighbor ${peer}`);
          }
          assert.match(peerSection, /11\s*(?:non-adjacent\s+(?:peer\s+)?)?(?:links?\s+)?(?:omitted|other|excluded)|of 16/i);
        });
      },
    },
    {
      id: 'T1-F10-03',
      tier: 1,
      feature: 'F10',
      features: ['F10'],
      title: 'Node 03 Panel 3 (Component transfers) & Panel 4 (Exact records) reconcile and synchronize selection',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="8"]');
          const counts = await browser.text(page, '#node-transfers .flow-panel-head');
          assert.match(counts, /7 local · 0 in · 1 out/);
          assert.equal(await browser.count(page, '#node-transfers tbody tr'), 8);

          await browser.click(page, '.component-flows button[data-index="2"]');
          assert.equal(await browser.has(page, '#node-transfers .flow-record-button[data-index="2"][aria-current="step"]'), true);
        });
      },
    },
    {
      id: 'T1-F10-04',
      tier: 1,
      feature: 'F10',
      features: ['F10'],
      title: 'Node 03 observed (O0) & lineage display 5-tuple fields with partial anchor pid=4892 and Unavailable',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-03', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          const lineageText = await browser.text(page, '.node-process-lineage, main');
          assert.match(lineageText, /pid=4892|4892/);
          assert.match(lineageText, /hostboot=9a4f|9a4f/i);
          assert.match(lineageText, /auth-service-prod-8f2/);

          await browser.click(page, '#node-transfers .flow-record-button[data-index="0"]');
          await browser.click(page, '#inspector-tab-attributes');
          const attrs = await browser.text(page, '#tab-attributes');
          assert.match(attrs, /Unavailable in fixture/);
        });
      },
    },
    {
      id: 'T1-F10-05',
      tier: 1,
      feature: 'F10',
      features: ['F10'],
      title: 'Recorded Node 10 burst composition displays 152 signed, 127 receipts, 25 gaps, Degraded, 128 burst ops',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/burst/10');
          const detail = await browser.terms(page, '.delivery-detail');
          assert.equal(detail['Signed records'], '152');
          assert.equal(detail['Assessor receipts'], '127');
          assert.equal(detail['Missing receipts'], '25');
          assert.equal(detail['Recorded source health'], 'Degraded');
          assert.equal(detail['Bounded burst operations'], '128');
          assert.equal(await browser.has(page, '[data-action="OPEN_DATA_SECTION"][data-id="recorded-node-observations"]'), true);
          assert.equal(await browser.has(page, '[data-action="OPEN_DATA_SECTION"][data-id="recorded-kernel-accounting"]'), true);
        });
      },
    },

    // =========================================================================
    // F11: Companion 5-Boundary Transfer & 3-Lens Semantics
    // =========================================================================
    {
      id: 'T1-F11-01',
      tier: 1,
      feature: 'F11',
      features: ['F11'],
      title: 'Replay lenses (peering, evidence, workload, authority) maintain strictly distinct edge semantics',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'ARCH-DISPLAY-013-8.2', 'I-08', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="8"]');

          await browser.click(page, '[data-action="LENS"][data-value="peering"]');
          assert.equal(await browser.count(page, '.mesh-svg [data-action="EDGE"]'), 16);

          await browser.click(page, '[data-action="LENS"][data-value="evidence"]');
          assert.equal(await browser.count(page, '.mesh-svg [data-action="EDGE"]'), 2);

          await browser.click(page, '[data-action="LENS"][data-value="workload"]');
          assert.equal(await browser.count(page, '.mesh-svg [data-action="EDGE"]'), 0);
          assert.equal(await browser.has(page, '.mesh-svg .local-event'), true);

          await browser.click(page, '[data-action="LENS"][data-value="authority"]');
          assert.equal(await browser.count(page, '.mesh-svg [data-action="EDGE"]'), 0);
          assert.equal(await browser.has(page, '.mesh-svg .local-event'), true);
        });
      },
    },
    {
      id: 'T1-F11-02',
      tier: 1,
      feature: 'F11',
      features: ['F11'],
      title: 'Boundary 1 (observed Step 1/9) distinguishes attempt record from established session or wire bytes',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="0"]');
          const activeCard = await browser.text(page, '.timeline-active');
          assert.match(activeCard, /Kernel LSM\s*→\s*Observation broker/);
          assert.match(activeCard, /bpf_lsm_socket_connect · attempt record/);
          assert.match(await browser.text(page, '.replay-flows'), /Wire bytes and throughput are unavailable/);

          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="0"]');
          assert.match(await browser.text(page, '.pipeline'), /ZONE 0 \/ O0/i);
          assert.match(await browser.text(page, '#node-transfers .flow-table'), /Zone 0\s*→\s*Zone 1/i);
        });
      },
    },
    {
      id: 'T1-F11-03',
      tier: 1,
      feature: 'F11',
      features: ['F11'],
      title: 'Boundary 2 (sealed Step 2/9) and Boundary 3 (relay-1 Step 3/9) show distinct zone crossings',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="1"]');
          const step2 = await browser.text(page, '.timeline-active');
          assert.match(step2, /Observation broker\s*→\s*Assessment engine/);
          assert.match(step2, /Normalized observation · DSSE envelope/);

          await browser.click(page, '.event-dot[data-index="2"]');
          const step3 = await browser.text(page, '.timeline-active');
          assert.match(step3, /node-03 · Mesh sender\s*→\s*node-05 · Mesh receiver/);
          assert.match(step3, /Envelope delivery/);
          assert.match(await browser.text(page, '.flow-table'), /Zone 1\s*→\s*Zone 1/i);

          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="1"]');
          assert.match(await browser.text(page, '#node-transfers .flow-table'), /Zone 1\s*→\s*Zone 2/i);
        });
      },
    },
    {
      id: 'T1-F11-04',
      tier: 1,
      feature: 'F11',
      features: ['F11'],
      title: 'Boundary 4 (proposal Step 5/9, capability Step 6/9, admission Step 7/9) keeps each stage distinct',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="4"]');
          assert.match(await browser.text(page, '#node-transfers .flow-table'), /Zone 2\s*→\s*Zone 3A/);

          await browser.click(page, '.event-dot[data-index="5"]');
          const capText = await browser.text(page, '.timeline-active');
          assert.match(capText, /30 s lease/);
          assert.match(await browser.text(page, '#node-transfers .flow-table'), /Zone 3A\s*→\s*Zone 3E/);

          await browser.click(page, '.event-dot[data-index="6"]');
          const admText = await browser.text(page, '.timeline-active');
          assert.match(admText, /Target-local verdict/);
          assert.match(await browser.text(page, '#node-transfers .flow-table'), /Zone 3E/);
        });
      },
    },
    {
      id: 'T1-F11-05',
      tier: 1,
      feature: 'F11',
      features: ['F11'],
      title: 'Boundary 5 separates commit (Target PEP -> Kernel policy map) from independent effect witness',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="7"]');
          const commitText = await browser.text(page, '.timeline-active');
          assert.match(commitText, /Target PEP\s*→\s*Kernel policy map/);
          assert.match(await browser.text(page, '#node-transfers .flow-table'), /Zone 3E\s*→\s*Zone 0/);

          await browser.click(page, '.event-dot[data-index="8"]');
          const effectText = await browser.text(page, '.timeline-active');
          assert.match(effectText, /Independent effect observer/);
          assert.notEqual(commitText, effectText);
        });
      },
    },
  ];
}
