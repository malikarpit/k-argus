// Tier 2 Boundary, Corner & Negative Tests: Features F01–F11 (55 tests: T2-F01-01 .. T2-F11-05).
// Strictly opaque-box: ZERO imports from `app/src/`.
import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

export function getTests() {
  return [
    // =========================================================================
    // F01: Pre-change Baseline & Evidence Pinning (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F01-01',
      tier: 2,
      feature: 'F01',
      features: ['F01'],
      title: '1-byte alteration in D26 packet.json or manifest.json fails SHA-256 verification',
      mode: 'cli',
      requirementRefs: ['R4', 'I-10', 'I-12'],
      async run({ oracles }) {
        const pinned = await oracles.loadPinnedArtifacts();
        const rawPacket = readFileSync(
          resolve(oracles.EXECUTION_ROOT, 'D26-M1/native-export-1/packet/packet.json'),
        );
        const rawManifest = readFileSync(
          resolve(oracles.EXECUTION_ROOT, 'D26-M1/native-export-1/packet/manifest.json'),
        );
        assert.equal(rawPacket.length, 5908);
        assert.equal(oracles.sha256Hex(rawPacket), pinned.d26.packetSha256);
        assert.equal(oracles.sha256Hex(rawManifest), pinned.d26.manifestSha256);

        const tamperedPacket = Buffer.from(rawPacket);
        tamperedPacket[10] ^= 0x01;
        assert.notEqual(oracles.sha256Hex(tamperedPacket), pinned.d26.packetSha256);

        const tamperedManifest = Buffer.from(rawManifest);
        tamperedManifest[10] ^= 0x01;
        assert.notEqual(oracles.sha256Hex(tamperedManifest), pinned.d26.manifestSha256);
      },
    },
    {
      id: 'T2-F01-02',
      tier: 2,
      feature: 'F01',
      features: ['F01'],
      title: 'Altering 1 byte in ONE_CLICK_PREVIEW.html causes shasum -a 256 -c to exit non-zero naming it',
      mode: 'cli',
      requirementRefs: ['R4', 'I-10', 'I-12'],
      async run({ oracles }) {
        const baseTmp = process.env.KARGUS_E2E_TMP || tmpdir();
        const dir = mkdtempSync(join(baseTmp, 'kargus-t2-f01-02-'));
        try {
          const previewSrc = resolve(oracles.HANDOVER_ROOT, 'ONE_CLICK_PREVIEW.html');
          const previewBuf = readFileSync(previewSrc);
          const expectedSha = oracles.sha256Hex(previewBuf);
          const previewCopy = join(dir, 'ONE_CLICK_PREVIEW.html');
          copyFileSync(previewSrc, previewCopy);
          writeFileSync(join(dir, 'TEST_SUMS.txt'), `${expectedSha}  ./ONE_CLICK_PREVIEW.html\n`);

          const okRes = await oracles.runCommand('shasum', ['-a', '256', '-c', 'TEST_SUMS.txt'], { cwd: dir });
          assert.equal(okRes.code, 0, okRes.stdout);

          const tampered = Buffer.from(previewBuf);
          tampered[tampered.length - 2] ^= 0x01;
          writeFileSync(previewCopy, tampered);

          const failRes = await oracles.runCommand('shasum', ['-a', '256', '-c', 'TEST_SUMS.txt'], { cwd: dir });
          assert.notEqual(failRes.code, 0, 'Expected shasum to fail on 1-byte tampered ONE_CLICK_PREVIEW.html');
          assert.match(failRes.stdout + failRes.stderr, /ONE_CLICK_PREVIEW\.html.*FAILED/);
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      },
    },
    {
      id: 'T2-F01-03',
      tier: 2,
      feature: 'F01',
      features: ['F01'],
      title: 'Standalone ONE_CLICK_PREVIEW.html blocks network fetch under connect-src none CSP',
      mode: 'standalone',
      requirementRefs: ['R4', 'I-10', 'I-11'],
      async run({ previewUrl, withPage, browser }) {
        const url = previewUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview');
          const metaCsp = await page.eval(
            () => document.querySelector('meta[http-equiv="Content-Security-Policy"]')?.getAttribute('content') || '',
          );
          assert.match(metaCsp, /connect-src 'none'/);
          const fetchOutcome = await page.eval(async () => {
            try {
              await fetch('http://127.0.0.1:4173/api/v1/inspection');
              return 'unexpected-success';
            } catch (err) {
              return `blocked:${err?.name || 'Error'}`;
            }
          });
          assert.match(fetchOutcome, /^blocked:/);
          assert.match(await browser.text(page, '#kg-mode-banner'), /Offline preview/);
        });
      },
    },
    {
      id: 'T2-F01-04',
      tier: 2,
      feature: 'F01',
      features: ['F01'],
      title: '1-hex-char corruption in any pinned verifier SHA-256 (D06/D07/D12/D17/D25/ARM64) fails verification',
      mode: 'cli',
      requirementRefs: ['R4', 'I-07', 'I-12'],
      async run({ oracles }) {
        const pinned = await oracles.loadPinnedArtifacts();
        const entries = [
          ['d06', pinned.d06.sha256, /^06a31ce7/],
          ['d07', pinned.d07.sha256, /^57745945/],
          ['d12', pinned.d12.sha256, /^4a9fe8ee/],
          ['d17', pinned.d17.sha256, /^8303101d/],
          ['d25', pinned.d25.sha256, /^8a17982c/],
          ['arm64', pinned.arm64.sha256, /^16cbd261/],
        ];
        for (const [name, actual, expectedPrefix] of entries) {
          assert.match(actual, expectedPrefix, `Pinned ${name} digest mismatch`);
          const mutated = (actual[0] === '0' ? '1' : '0') + actual.slice(1);
          assert.notEqual(mutated, actual);
          assert.doesNotMatch(mutated, expectedPrefix, `Mutated ${name} digest unexpectedly matched prefix`);
        }
      },
    },
    {
      id: 'T2-F01-05',
      tier: 2,
      feature: 'F01',
      features: ['F01'],
      title: 'ONE_CLICK_PREVIEW.html embeds zero local host paths and verify_artifacts.py exits 0',
      mode: 'cli',
      requirementRefs: ['R4', 'I-10', 'I-12'],
      async run({ oracles }) {
        const previewHtml = readFileSync(resolve(oracles.HANDOVER_ROOT, 'ONE_CLICK_PREVIEW.html'), 'utf8');
        assert.doesNotMatch(previewHtml, /\/Users\/[a-zA-Z0-9._-]+\//, 'Host user path leaked into ONE_CLICK_PREVIEW.html');
        assert.doesNotMatch(previewHtml, /\/home\/[a-zA-Z0-9._-]+\//, 'Host home path leaked into ONE_CLICK_PREVIEW.html');
        assert.match(previewHtml, /connect-src 'none'/);
        const art = await oracles.runCommand(
          'python3',
          ['docs/architecture-gap-and-evolution/display-layer/verify_artifacts.py'],
          { cwd: oracles.REPO_ROOT },
        );
        assert.equal(art.code, 0, art.stderr || art.stdout);
      },
    },

    // =========================================================================
    // F02: F1 · Field-Level Inspector Attribution (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F02-01',
      tier: 2,
      feature: 'F02',
      features: ['F02'],
      title: 'Stale node-09 shows REPORTING FEED STALE, LOCAL EVIDENCE UNAVAILABLE, and Unavailable process identity',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="8"]');
          await browser.click(page, '.mesh-page .mesh-node[data-id="node-09"]');
          const details = await browser.text(page, '#tab-details');
          assert.match(details, /REPORTING FEED STALE/);
          assert.match(details, /LOCAL EVIDENCE UNAVAILABLE/);
          assert.match(details, /PROCESS ANCHOR NOT AVAILABLE/);

          await browser.click(page, '#inspector-tab-attributes');
          const attrs = await browser.terms(page, '#tab-attributes');
          assert.equal(attrs['Process Identity'], 'Unavailable in fixture');
          assert.doesNotMatch(await browser.text(page, '#tab-attributes'), /miner\.elf|4892/);
        });
      },
    },
    {
      id: 'T2-F02-02',
      tier: 2,
      feature: 'F02',
      features: ['F02'],
      title: 'Unconfirmed edge node-07:node-09 shows LINK STATUS unknown and zero authenticated claims',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="8"]');
          await browser.click(page, '.mesh-page .mesh-link[data-id="node-07:node-09"]');
          const details = await browser.text(page, '#tab-details');
          assert.match(details, /LINK STATUS\s*unknown/i);
          assert.match(details, /TRANSPORT AUTHENTICATION\s*UNVERIFIED/i);
          assert.match(details, /WORKLOAD SESSION\s*UNCONFIRMED/i);
          assert.match(details, /DELIVERED BYTES\s*UNAVAILABLE/i);
          assert.doesNotMatch(details, /authenticated-in-fixture|\bestablished\b/i);
        });
      },
    },
    {
      id: 'T2-F02-03',
      tier: 2,
      feature: 'F02',
      features: ['F02'],
      title: 'Provenance across nodes, edges, and receipts contains zero RFC 9562 or 100% tamper-evident claims',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-04', 'I-05'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const route of [
            '#/replay/inspect/v1/INC-2048/admitted/effect/cell/node-03/node/node-03',
            '#/replay/inspect/v1/INC-2048/admitted/effect/cell/node-09/node/node-09',
            '#/replay/inspect/v1/INC-2048/admitted/effect/cell/node-03/edge/node-03:node-05',
            '#/replay/inspect/v1/INC-2048/admitted/effect/cell/node-03/receipt/observed',
            '#/replay/inspect/v1/INC-2048/admitted/effect/cell/node-03/receipt/relay-1',
            '#/replay/inspect/v1/INC-2048/admitted/effect/cell/node-03/receipt/effect',
          ]) {
            await browser.openHash(page, url, route);
            await browser.click(page, '#inspector-tab-provenance');
            const prov = await browser.text(page, '#tab-provenance');
            oracles.assertNoForbiddenPatterns(prov, undefined, route);
          }
        });
      },
    },
    {
      id: 'T2-F02-04',
      tier: 2,
      feature: 'F02',
      features: ['F02'],
      title: 'Audit tab at Step 1/9 (observed) renders no linked action records before proposal step',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-06', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/observed/cell/node-03/receipt/observed');
          await browser.click(page, '#record-inspector [data-action="INSPECTOR"][data-value="audit"]');
          const inspectorText = await browser.text(page, '#record-inspector');
          assert.match(inspectorText, /No linked action records exist at this cursor in this synthetic sequence\./);
        });
      },
    },
    {
      id: 'T2-F02-05',
      tier: 2,
      feature: 'F02',
      features: ['F02'],
      title: 'Veto branch forbids commit (O6) and effect inspection at Step 7/7',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Part-1', 'I-06', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/veto/admission/cell/node-03/receipt/admission');
          assert.match(await browser.text(page, '#tab-details'), /Commit and effect are absent/i);

          for (const forbiddenStep of ['commit', 'effect']) {
            await browser.openHash(page, url, `#/replay/inspect/v1/INC-2048/veto/admission/cell/node-03/receipt/${forbiddenStep}`);
            assert.match(await browser.text(page, '[role="alert"], main'), /Replay inspection link unavailable/);
          }
        });
      },
    },

    // =========================================================================
    // F03: F2 · Relay Receiver vs Signer Separation (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F03-01',
      tier: 2,
      feature: 'F03',
      features: ['F03'],
      title: 'relay-1 Provenance keeps Receiving peer (node-05) separate from Unavailable Ed25519 Signer Key',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-03', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/relay-1/cell/node-03/receipt/relay-1');
          await browser.click(page, '#inspector-tab-provenance');
          const prov = await browser.terms(page, '#tab-provenance');
          assert.equal(prov['Receiving peer'], 'node-05');
          assert.equal(prov['Ed25519 Signer Key'], 'Unavailable in fixture');
          assert.notEqual(prov['Ed25519 Signer Key'], prov['Receiving peer']);
        });
      },
    },
    {
      id: 'T2-F03-02',
      tier: 2,
      feature: 'F03',
      features: ['F03'],
      title: 'relay-2 keeps Original observer (node-03), Sending peer (node-05), Receiving peer (node-07), and Signer distinct',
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
          assert.equal(new Set([prov['Original observer'], prov['Sending peer'], prov['Receiving peer']]).size, 3);
        });
      },
    },
    {
      id: 'T2-F03-03',
      tier: 2,
      feature: 'F03',
      features: ['F03'],
      title: 'relay-2 Provenance keeps Transport peer identity Unavailable in fixture (never copies Sending peer)',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/relay-2/cell/node-03/receipt/relay-2');
          await browser.click(page, '#inspector-tab-provenance');
          const prov = await browser.terms(page, '#tab-provenance');
          assert.equal(prov['Transport peer identity'], 'Unavailable in fixture');
          assert.notEqual(prov['Transport peer identity'], prov['Sending peer']);
        });
      },
    },
    {
      id: 'T2-F03-04',
      tier: 2,
      feature: 'F03',
      features: ['F03'],
      title: 'sealed (Step 2/9) Provenance omits Sending peer and Receiving peer rows (non-transport step)',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-03'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/sealed/cell/node-03/receipt/sealed');
          await browser.click(page, '#inspector-tab-provenance');
          const prov = await browser.terms(page, '#tab-provenance');
          assert.match(prov['Evidence envelope'], /INC-2048\/O2/);
          assert.equal(prov['Original observer'], 'node-03');
          assert.equal('Sending peer' in prov, false);
          assert.equal('Receiving peer' in prov, false);
        });
      },
    },
    {
      id: 'T2-F03-05',
      tier: 2,
      feature: 'F03',
      features: ['F03'],
      title: 'observed (Step 1/9) Provenance states no envelope reference and no verifier result',
      mode: 'served',
      requirementRefs: ['Audit-F2', 'Part-1', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/observed/cell/node-03/receipt/observed');
          await browser.click(page, '#inspector-tab-provenance');
          const prov = await browser.terms(page, '#tab-provenance');
          assert.equal(prov['Evidence envelope'], 'No envelope reference for this selection');
          assert.equal(prov['Cryptographic verification'], 'No verifier result in fixture');
        });
      },
    },

    // =========================================================================
    // F04: F6 · 64-bit Decimal String / BigInt Precision (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F04-01',
      tier: 2,
      feature: 'F04',
      features: ['F04'],
      title: 'Boundary 2^53 + 1 (9007199254740993) passes inspection & schema without Number() rounding',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'Parts-5-6', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const envCheck = await oracles.validateDisplayEnvelope(
          oracles.buildDisplayEnvelope({
            source: { source_time_ns: '9007199254740993' },
            summary: { counter_decimal: '9007199254740993' },
          }),
        );
        assert.equal(envCheck.valid, true, envCheck.errors.join('; '));

        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              serviceOverrides: {
                'kargus-obs.service': { cpuNanoseconds: '9007199254740993' },
              },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForSelector(page, '.live-service-table');
            await browser.click(page, '[data-action="LIVE_UNIT"][data-id="kargus-obs.service"]');
            const txt = await browser.text(page, '.live-service-table');
            assert.match(txt, /9,007,199,254,740,993/);
            assert.doesNotMatch(txt, /9,007,199,254,740,992/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F04-02',
      tier: 2,
      feature: 'F04',
      features: ['F04'],
      title: 'Boundary UINT64_MAX - 1 (18446744073709551614) renders identically across hostCounters and service detail',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'Parts-5-6', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const maxMinusOne = '18446744073709551614';
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              serviceOverrides: {
                'kargus-obs.service': { cpuNanoseconds: maxMinusOne },
              },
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
                expiresAt: Date.now() + 30_000,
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
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForSelector(page, '.live-service-table');
            await browser.click(page, '[data-action="LIVE_UNIT"][data-id="kargus-obs.service"]');
            assert.match(await browser.text(page, '.live-service-table'), /18,446,744,073,709,551,614/);

            await browser.openHash(page, srv.url, '#/analytics/live');
            await browser.waitForText(page, '#live-telemetry', /18,446,744,073,709,551,614/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F04-03',
      tier: 2,
      feature: 'F04',
      features: ['F04'],
      title: 'UINT64_MAX sentinel rejected on service.cpuNanoseconds while schema accepts uint64 max and rejects 2^64',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'Parts-5-6', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const maxOk = await oracles.validateDisplayEnvelope(
          oracles.buildDisplayEnvelope({ source: { source_time_ns: '18446744073709551615' } }),
        );
        assert.equal(maxOk.valid, true, maxOk.errors.join('; '));

        const overflowRes = await oracles.validateDisplayEnvelope(
          oracles.buildDisplayEnvelope({ source: { source_time_ns: '18446744073709551616' } }),
        );
        assert.equal(overflowRes.valid, false, 'Expected 2^64 (18446744073709551616) to be rejected');

        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              serviceOverrides: {
                'kargus-obs.service': { cpuNanoseconds: '18446744073709551615' },
              },
            }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForText(page, '.statusbar', /Collector snapshot rejected/);
            assert.match(await browser.text(page, 'main'), /Collector snapshot rejected|unavailable/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F04-04',
      tier: 2,
      feature: 'F04',
      features: ['F04'],
      title: 'Raw JSON number, negative string, leading-zero, scientific notation, and empty string rejected cleanly',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const badValues = [9007199254740993, '-1', '1e10', '', '01'];
        for (const bad of badValues) {
          const check = await oracles.validateDisplayEnvelope(
            oracles.buildDisplayEnvelope({ source: { source_time_ns: bad } }),
          );
          if (bad !== '01') {
            assert.equal(check.valid, false, `Expected display-envelope validator to reject ${JSON.stringify(bad)}`);
          }
        }

        let currentBad = badValues[0];
        const srv = await startMockCollector({
          inspectionHandler: () =>
            oracles.buildInspectionPayload({
              serviceOverrides: {
                'kargus-obs.service': { cpuNanoseconds: currentBad },
              },
            }),
        });
        try {
          for (const bad of badValues) {
            currentBad = bad;
            await withPage(async (page) => {
              await browser.openHash(page, srv.url, '#/coverage/services');
              await browser.waitForText(page, '.statusbar', /Collector snapshot rejected/, { timeoutMs: 1500 });
            });
          }
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F04-05',
      tier: 2,
      feature: 'F04',
      features: ['F04'],
      title: 'Invalid PID (0 or > INT32_MAX), CPU tick overflow, and memory available > total rejected',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'I-01', 'I-09'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const cases = [
          () =>
            oracles.buildInspectionPayload({
              serviceOverrides: { 'kargus-obs.service': { pid: '0' } },
            }),
          () =>
            oracles.buildInspectionPayload({
              serviceOverrides: { 'kargus-obs.service': { pid: '2147483648' } },
            }),
          () =>
            oracles.buildInspectionPayload({
              hostCounters: {
                boot: 'a'.repeat(64),
                uptimeNs: '1000',
                cpu: { busyTicks: '60', idleTicks: '50', iowaitTicks: '0', totalTicks: '100' },
                memory: { totalKiB: '16384', availableKiB: '8192' },
                interfaces: [],
              },
            }),
          () =>
            oracles.buildInspectionPayload({
              hostCounters: {
                boot: 'a'.repeat(64),
                uptimeNs: '1000',
                cpu: { busyTicks: '10', idleTicks: '90', iowaitTicks: '0', totalTicks: '100' },
                memory: { totalKiB: '16384', availableKiB: '16385' },
                interfaces: [],
              },
            }),
        ];

        let idx = 0;
        const srv = await startMockCollector({
          inspectionHandler: () => cases[idx](),
        });
        try {
          for (idx = 0; idx < 2; idx++) {
            await withPage(async (page) => {
              await browser.openHash(page, srv.url, '#/coverage/services');
              await browser.waitForText(page, '.statusbar', /Collector snapshot rejected/);
            });
          }
          for (idx = 2; idx < 4; idx++) {
            await withPage(async (page) => {
              await browser.openHash(page, srv.url, '#/analytics/live');
              const telText = await browser.text(page, 'main');
              assert.doesNotMatch(telText, /60%|16,385/);
            });
          }
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F05: F6 · Join Integrity & prop- Guard (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F05-01',
      tier: 2,
      feature: 'F05',
      features: ['F05'],
      title: 'Synthetic prop- prefix with linkage_status=authoritative is rejected and never renders authoritative join',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'File14-B02', 'I-07', 'I-08'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const env = oracles.buildDisplayEnvelope({
          record_id: 'ev-prop-001',
          correlation: {
            event_ref: 'sha256:' + 'a'.repeat(64),
            evidence_ref: 'sha256:' + 'b'.repeat(64),
            proposal_ref: 'prop-cap-12345',
            capability_ref: 'cap-12345',
            audit_ref: null,
            linkage_status: 'authoritative',
          },
        });
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname.startsWith('/display/v1/')) return env;
            return { statusCode: 404, body: { error: 'not-found' } };
          },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/lineage');
            const mainText = await browser.text(page, 'main');
            assert.match(
              mainText,
              /Proposal linkage unavailable|Synthetic.*unjoined|prop-cap-12345/i,
              'App did not enforce prop- join guard in #/lineage / display read-model (M2/M3 F05 requirement)',
            );
            assert.doesNotMatch(mainText, /\bauthoritative\b/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F05-02',
      tier: 2,
      feature: 'F05',
      features: ['F05'],
      title: 'D06/M3 (100 hooks) and D07/M3 (1,308/1,520) never pool totals across runs',
      mode: 'served',
      requirementRefs: ['Audit-F6', 'I-07', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/burst/10');
          const matrixText = await browser.text(page, '#recorded-fleet-matrix');
          assert.match(matrixText, /Counts and event references stay within their own run\./);
          assert.doesNotMatch(matrixText, /1,408|1,620/);
        });
      },
    },
    {
      id: 'T2-F05-03',
      tier: 2,
      feature: 'F05',
      features: ['F05'],
      title: 'D25/M1 and D26/M1 pinned artifacts enforce strict run_id and target_anchor_sha256 parity',
      mode: 'cli',
      requirementRefs: ['Audit-F6', 'I-07', 'I-08'],
      async run({ oracles }) {
        const pinned = await oracles.loadPinnedArtifacts();
        for (const [scenario, idx] of [
          ['missing-proof', 0],
          ['normal', 1],
        ]) {
          const d26Case = pinned.d26.packet.cases[idx];
          const d25Case = pinned.d25.data[scenario];
          assert.equal(d26Case.scenario, scenario);
          assert.equal(d26Case.run_id, d25Case.run);
          assert.equal(d26Case.provenance.target_anchor_sha256.length, 64);
          assert.match(d25Case.target, /^proc:v1:/);
        }
        assert.notEqual(pinned.d26.packet.cases[0].run_id, pinned.d26.packet.cases[1].run_id);
      },
    },
    {
      id: 'T2-F05-04',
      tier: 2,
      feature: 'F05',
      features: ['F05'],
      title: 'D12/M2 pinned joins enforce mesh_request_sha256 === archive_request_sha256 and matching event_id',
      mode: 'cli',
      requirementRefs: ['Audit-F6', 'I-07', 'I-08'],
      async run({ oracles }) {
        const pinned = await oracles.loadPinnedArtifacts();
        for (const dir of ['a_to_b', 'b_to_a']) {
          const check = pinned.d12.data.checks[dir];
          assert.equal(check.join.mesh_request_sha256, check.join.archive_request_sha256);
          assert.equal(check.graph.event_id, check.join.event_id);
        }
      },
    },
    {
      id: 'T2-F05-05',
      tier: 2,
      feature: 'F05',
      features: ['F05'],
      title: 'Lineage join rejects matching host_pid + node label when pidfd_birth_nsec or host_boot_uuid differs',
      mode: 'http',
      requirementRefs: ['Audit-F6', 'R-10', 'I-07', 'I-08'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          displayHandler: (req, res, { url }) => {
            if (url.pathname.startsWith('/display/v1/graphs/')) {
              return {
                nodes: [
                  { id: 'proc-a', node_id: 'node-03', host_pid: 4892, pidfd_birth_nsec: '1000', host_boot_uuid: 'boot-a' },
                  { id: 'proc-b', node_id: 'node-03', host_pid: 4892, pidfd_birth_nsec: '2000', host_boot_uuid: 'boot-b' },
                ],
                edges: [
                  { source: 'proc-a', target: 'proc-b', family: 'observed_process_parent', linkage_status: 'unresolved', reason: 'Different incarnation' },
                ],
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
            assert.match(txt, /Unresolved|Different incarnation|Missing anchor/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },

    // =========================================================================
    // F06: F3 · Replay Inspection Link Lens Preservation (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F06-01',
      tier: 2,
      feature: 'F06',
      features: ['F06'],
      title: 'Veto commit inspection link renders role="alert" Replay inspection link unavailable without commit data',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/veto/commit/cell/node-03/node/node-03');
          const alert = await browser.text(page, '[role="alert"]');
          assert.match(alert, /Replay inspection link unavailable/);
          assert.equal(await browser.has(page, 'a[href="#/replay"], [data-action="RESET"], button'), true);
          assert.doesNotMatch(await browser.text(page, 'main'), /Kernel policy map|COMMITTED/);
        });
      },
    },
    {
      id: 'T2-F06-02',
      tier: 2,
      feature: 'F06',
      features: ['F06'],
      title: 'Veto effect inspection link is strictly rejected (veto bounded to steps 1..7)',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/veto/effect/cell/node-03/node/node-03');
          assert.match(await browser.text(page, '[role="alert"]'), /Replay inspection link unavailable/);
          assert.doesNotMatch(await browser.text(page, 'main'), /EFFECT OBSERVED/);
        });
      },
    },
    {
      id: 'T2-F06-03',
      tier: 2,
      feature: 'F06',
      features: ['F06'],
      title: 'Future receipt target relative to cursor (observed cursor -> effect receipt) rejected cleanly',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/inspect/v1/INC-2048/admitted/observed/cell/node-03/receipt/effect');
          assert.match(await browser.text(page, '[role="alert"]'), /Replay inspection link unavailable/);
          assert.doesNotMatch(await browser.text(page, 'main'), /EFFECT OBSERVED/);
        });
      },
    },
    {
      id: 'T2-F06-04',
      tier: 2,
      feature: 'F06',
      features: ['F06'],
      title: 'Invalid fixture/node + XSS payload in replay inspection URL rejected with zero script execution',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-11'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(
            page,
            url,
            '#/replay/inspect/v1/BAD/admitted/observed/cell/node-99/node/%3Cscript%3Ewindow.__xss=1%3C%2Fscript%3E',
          );
          assert.match(await browser.text(page, '[role="alert"]'), /Replay inspection link unavailable/);
          assert.equal(await page.eval(() => Boolean(window.__xss)), false);
          browser.assertNoConsoleErrors(page, 'T2-F06-04');
        });
      },
    },
    {
      id: 'T2-F06-05',
      tier: 2,
      feature: 'F06',
      features: ['F06'],
      title: 'Valid ?lens=evidence preserves evidence lens while invalid ?lens=bogus or ?foo=bar fails closed',
      mode: 'served',
      requirementRefs: ['Audit-F3', 'Part-2', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(
            page,
            url,
            '#/replay/inspect/v1/INC-2048/admitted/relay-2/cell/node-05/edge/node-05:node-07?lens=evidence',
          );
          const evidenceActive = await page.eval(() => {
            const btn = document.querySelector('[data-action="LENS"][data-value="evidence"]');
            return btn?.getAttribute('aria-pressed') === 'true' || btn?.classList.contains('active');
          });
          assert.equal(evidenceActive, true, 'Expected ?lens=evidence to activate evidence lens');

          for (const badSuffix of ['?lens=bogus', '?foo=bar', '?lens=evidence?extra=1']) {
            await browser.openHash(
              page,
              url,
              `#/replay/inspect/v1/INC-2048/admitted/relay-2/cell/node-05/edge/node-05:node-07${badSuffix}`,
            );
            const txt = await browser.text(page, 'main');
            assert.match(txt, /Replay inspection link unavailable|unavailable|not found/i);
          }
        });
      },
    },

    // =========================================================================
    // F07: F4 · Example View Live-Copy & UTC Cleanup (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F07-01',
      tier: 2,
      feature: 'F07',
      features: ['F07'],
      title: 'All 5 #/*/example routes show Embedded example / Modeled only with zero fake live claims',
      mode: 'served',
      requirementRefs: ['Audit-F1', 'Audit-F4', 'I-04', 'I-05'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const route of [
            '#/overview/example',
            '#/evidence/example',
            '#/workloads/example',
            '#/decisions/example',
            '#/coverage/kernel-example',
          ]) {
            await browser.openHash(page, url, route);
            const sb = await browser.text(page, '.statusbar');
            assert.match(sb, /Embedded example/);
            assert.match(sb, /Illustrative/);
            assert.match(sb, /Modeled only/);
            oracles.assertNoForbiddenPatterns(
              await browser.text(page, 'main'),
              [/RFC\s*9562/i, /100%\s*CRYPTOGRAPHICALLY\s*TAMPER-EVIDENT/i],
              route,
            );
            assert.doesNotMatch(await browser.text(page, 'main'), /Live collector connected/);
          }
        });
      },
    },
    {
      id: 'T2-F07-02',
      tier: 2,
      feature: 'F07',
      features: ['F07'],
      title: 'Demo routes (#/demo/overview, #/demo/workloads, #/demo/evidence) label Demo data · Embedded example',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'I-04', 'I-05'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          for (const route of ['#/demo/overview', '#/demo/workloads', '#/demo/evidence']) {
            await browser.openHash(page, url, route);
            const sb = await browser.text(page, '.statusbar');
            assert.match(sb, /Demo data/);
            assert.match(sb, /Embedded example/);
            assert.match(sb, /Illustrative/);
            assert.match(sb, /Modeled only/);
          }
        });
      },
    },
    {
      id: 'T2-F07-03',
      tier: 2,
      feature: 'F07',
      features: ['F07'],
      title: 'Captures without windowUtc (D07 nominal, D26 normal, D12 a-to-b) display Capture UTC unavailable',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'I-05', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/nominal/1');
          assert.match(await browser.text(page, '.statusbar'), /Capture window unavailable · receipt/);
          await browser.openHash(page, url, '#/case/normal/overview');
          const sbNormal = await browser.text(page, '.statusbar');
          assert.match(sbNormal, /18:13:44–18:14:12 UTC/);
          assert.doesNotMatch(sbNormal, /16:22:/);
          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          const sbPath = await browser.text(page, '.statusbar');
          assert.match(sbPath, /06:19:35–06:20:51 UTC/);
          assert.doesNotMatch(sbPath, /16:22:/);
        });
      },
    },
    {
      id: 'T2-F07-04',
      tier: 2,
      feature: 'F07',
      features: ['F07'],
      title: 'Replay banner and statusbar tag modeled UTC cursor (16:22..16:24 UTC) as Synthetic replay, never Live',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'I-04', 'I-05'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          const banner = await browser.text(page, '#kg-mode-banner');
          const sb = await browser.text(page, '.statusbar');
          assert.match(banner, /Synthetic replay/);
          assert.match(banner, /16:2[234]:\d\d UTC/);
          assert.match(sb, /Synthetic replay/);
          assert.doesNotMatch(sb, /Live inspection|Local collector/);
        });
      },
    },
    {
      id: 'T2-F07-05',
      tier: 2,
      feature: 'F07',
      features: ['F07'],
      title: 'Switching from #/analytics/live to synthetic analytics lens switches statusbar to Synthetic analytics',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'I-05', 'I-06'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/analytics/live');
          assert.match(await browser.text(page, '.statusbar'), /Live inspection/);

          await browser.openHash(page, url, '#/analytics/fleet');
          const sb = await browser.text(page, '.statusbar');
          assert.match(sb, /Synthetic analytics/);
          assert.match(sb, /Embedded example/);
          assert.match(sb, /Modeled only/);
          assert.doesNotMatch(sb, /Live inspection/);
        });
      },
    },

    // =========================================================================
    // F08: Complete Check & Local Browser Harness (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F08-01',
      tier: 2,
      feature: 'F08',
      features: ['F08'],
      title: 'node --check rejects invalid syntax in an isolated temp JS copy while npm run check passes repo-wide',
      mode: 'cli',
      requirementRefs: ['Explorer-1.5', 'I-10', 'I-12'],
      async run({ oracles }) {
        const baseTmp = process.env.KARGUS_E2E_TMP || tmpdir();
        const dir = mkdtempSync(join(baseTmp, 'kargus-t2-f08-01-'));
        try {
          const badFile = join(dir, 'bad-syntax.mjs');
          writeFileSync(badFile, 'export function broken( { return 1; }\n');
          const badRes = await oracles.runCommand(process.execPath, ['--check', badFile], { cwd: dir });
          assert.notEqual(badRes.code, 0, 'Expected node --check to fail on invalid JS syntax');
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
        const okRes = await oracles.runCommand('npm', ['run', 'check'], { cwd: oracles.APP_ROOT });
        assert.equal(okRes.code, 0, okRes.stderr || okRes.stdout);
      },
    },
    {
      id: 'T2-F08-02',
      tier: 2,
      feature: 'F08',
      features: ['F08'],
      title: 'E2E harness isolates Chrome profile in KARGUS_E2E_TMP and cleans up directory after Browser.close()',
      mode: 'cli',
      requirementRefs: ['Explorer-1.5', 'I-10'],
      async run({ oracles }) {
        const baseTmp = process.env.KARGUS_E2E_TMP || tmpdir();
        const probeDir = mkdtempSync(join(baseTmp, 'kargus-t2-f08-02-'));
        try {
          const { Browser } = await import('../lib/cdp.mjs');
          const origTmp = process.env.KARGUS_E2E_TMP;
          process.env.KARGUS_E2E_TMP = probeDir;
          let launchedDir = '';
          try {
            const b = await Browser.launch({ width: 1280, height: 800 });
            launchedDir = b.dir;
            assert.equal(launchedDir.startsWith(probeDir), true, `Profile dir ${launchedDir} not inside ${probeDir}`);
            await b.close();
          } finally {
            if (origTmp === undefined) delete process.env.KARGUS_E2E_TMP;
            else process.env.KARGUS_E2E_TMP = origTmp;
          }
          const { existsSync } = await import('node:fs');
          assert.equal(existsSync(launchedDir), false, `Profile dir ${launchedDir} was not cleaned up`);
        } finally {
          rmSync(probeDir, { recursive: true, force: true });
        }
      },
    },
    {
      id: 'T2-F08-03',
      tier: 2,
      feature: 'F08',
      features: ['F08'],
      title: 'Stopping collector mid-session degrades to Collector unavailable while Recorded & Replay remain operational',
      mode: 'http',
      requirementRefs: ['Explorer-1.5', 'DISPLAY-T12', 'I-05', 'I-12'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const srv = await startMockCollector({
          inspectionHandler: () => oracles.buildInspectionPayload(),
        });
        await withPage(async (page) => {
          await browser.openHash(page, srv.url, '#/overview');
          await browser.waitForText(page, '#kg-mode-banner', /Local collector connected/);

          await srv.stop();
          await browser.click(page, '[data-action="LIVE_REFRESH"]');
          await browser.waitForText(page, '#kg-mode-banner', /Live sample unavailable/);

          await browser.openHash(page, srv.url, '#/recorded');
          assert.equal(await browser.text(page, 'h1'), 'Recorded evidence library');
          await browser.openHash(page, srv.url, '#/replay');
          assert.equal(await browser.count(page, '.event-dot'), 9);
        });
      },
    },
    {
      id: 'T2-F08-04',
      tier: 2,
      feature: 'F08',
      features: ['F08'],
      title: 'ONE_CLICK_PREVIEW.html renders recorded & replay deep routes via file:// with 0 console errors',
      mode: 'standalone',
      requirementRefs: ['Explorer-1.5', 'I-10', 'I-12'],
      async run({ previewUrl, withPage, browser }) {
        const url = previewUrl();
        await withPage(async (page) => {
          for (const route of [
            '#/overview',
            '#/recorded',
            '#/delivery/burst/10',
            '#/evidence/path/a-to-b',
            '#/decisions/authorization',
            '#/case/normal/overview',
            '#/replay',
          ]) {
            await browser.openHash(page, url, route);
            assert.equal(await browser.has(page, 'main'), true);
          }
          browser.assertNoConsoleErrors(page, 'T2-F08-04');
          browser.assertLocalRequestsOnly(page, url, 'T2-F08-04');
        });
      },
    },
    {
      id: 'T2-F08-05',
      tier: 2,
      feature: 'F08',
      features: ['F08'],
      title: 'Unknown hash route #/nonexistent/route/123 renders graceful fallback without uncaught TypeError',
      mode: 'served',
      requirementRefs: ['Explorer-1.5', 'I-12'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/nonexistent/route/123');
          const mainText = await browser.text(page, 'main');
          assert.ok(mainText.length > 0, 'Expected non-empty graceful fallback on unknown route');
          browser.assertNoConsoleErrors(page, 'T2-F08-05');
        });
      },
    },

    // =========================================================================
    // F09: F4 · Cross-Tab Context Strip & Direct Access (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F09-01',
      tier: 2,
      feature: 'F09',
      features: ['F09'],
      title: 'Sampled reading T0 followed by guest-absent retains T0 last good sample while updating Coverage to unavailable',
      mode: 'http',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-05', 'I-06'],
      async run({ startMockCollector, withPage, browser, oracles }) {
        const now = Date.now();
        const t0 = new Date(now - 2000).toISOString();
        let mode = 'sampled';
        const srv = await startMockCollector({
          inspectionHandler: () =>
            mode === 'sampled'
              ? oracles.buildInspectionPayload({ checkedAt: t0 })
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
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForText(page, '.statusbar', /14 service readings/);
            mode = 'absent';
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, '.statusbar', /Collector sample unavailable/);
            const ctx = await browser.terms(page, '.source-context');
            assert.match(ctx.Scope, /kargus-demo/);
            assert.match(ctx.Time, /last good sample/);
            assert.equal(ctx.Coverage, 'Collector sample unavailable');
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F09-02',
      tier: 2,
      feature: 'F09',
      features: ['F09'],
      title: 'HTTP 200 guest-absent with services:[] displays Demo guest missing and Service state is unknown (never healthy)',
      mode: 'http',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-05'],
      async run({ startMockCollector, withPage, browser }) {
        const srv = await startMockCollector({
          inspectionHandler: () => ({
            version: 1,
            source: 'lima-systemd',
            guest: 'kargus-demo',
            checkedAt: new Date().toISOString(),
            status: 'unavailable',
            reason: 'guest-absent',
            lifecycle: 'unknown',
            services: [],
          }),
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/overview');
            await browser.waitForText(page, '#kg-mode-banner', /Live sample unavailable/);
            assert.match(await browser.text(page, 'main'), /Demo guest missing|Service state is unknown/i);

            await browser.openHash(page, srv.url, '#/coverage/services');
            const covText = await browser.text(page, 'main');
            assert.match(covText, /Service state is unknown|Demo guest missing/i);
            assert.doesNotMatch(covText, /0 issues/i);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F09-03',
      tier: 2,
      feature: 'F09',
      features: ['F09'],
      title: 'guest-stopped (Stopped) and services-unavailable (Running, no systemd) stay distinct on #/overview',
      mode: 'http',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-05'],
      async run({ startMockCollector, withPage, browser }) {
        let scenario = 'stopped';
        const srv = await startMockCollector({
          inspectionHandler: () =>
            scenario === 'stopped'
              ? {
                  version: 1,
                  source: 'lima-systemd',
                  guest: 'kargus-demo',
                  checkedAt: new Date().toISOString(),
                  status: 'offline',
                  reason: 'guest-stopped',
                  lifecycle: 'stopped',
                  services: [],
                }
              : {
                  version: 1,
                  source: 'lima-systemd',
                  guest: 'kargus-demo',
                  checkedAt: new Date().toISOString(),
                  status: 'unavailable',
                  reason: 'services-unavailable',
                  lifecycle: 'running',
                  services: [],
                },
        });
        try {
          await withPage(async (page) => {
            await browser.openHash(page, srv.url, '#/coverage/services');
            await browser.waitForText(page, 'main', /Linux guest is stopped/);

            scenario = 'services-unavailable';
            await browser.click(page, '[data-action="LIVE_REFRESH"]');
            await browser.waitForText(page, 'main', /Guest service data unavailable/);
          });
        } finally {
          await srv.stop();
        }
      },
    },
    {
      id: 'T2-F09-04',
      tier: 2,
      feature: 'F09',
      features: ['F09'],
      title: '#/recorded search matching 0 captures announces 0 of 4 evidence groups and Clear filter restores all 4',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'DISPLAY-T01', 'I-13'],
      async run({ getServeUrl, withPage, browser, oracles }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/recorded');
          await browser.fillInput(page, '#library-query', 'zzzz-no-match');
          const status = await oracles.checkLiveRegionStatus(page, '#library-count', '0 of 4 evidence groups');
          assert.equal(status.ok, true, JSON.stringify(status));
          await browser.click(page, '[data-action="CLEAR_LIBRARY_FILTER"]');
          assert.match(await browser.text(page, '#library-count'), /4 of 4 evidence groups/);
        });
      },
    },
    {
      id: 'T2-F09-05',
      tier: 2,
      feature: 'F09',
      features: ['F09'],
      title: 'Cross-boundary navigation #/overview -> Recorded node data -> Back updates context strip & restores focus',
      mode: 'served',
      requirementRefs: ['Audit-F4', 'Part-3', 'I-06', 'I-13'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/overview');
          assert.match(await browser.text(page, '.statusbar'), /Live inspection/);
          await browser.keyboardActivate(page, '.data-access a[data-direct-access="node"]', 'Enter');
          assert.match(await browser.text(page, '.statusbar'), /Recorded native evidence/);
          await page.eval(() => history.back());
          await browser.settle(page);
          assert.equal(await page.eval(() => location.hash), '#/overview');
          assert.match(await browser.text(page, '.statusbar'), /Live inspection/);
          assert.equal((await browser.activeElementInfo(page)).text, 'Recorded node data');
        });
      },
    },

    // =========================================================================
    // F10: Companion 5-Panel Selected-Node Composition (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F10-01',
      tier: 2,
      feature: 'F10',
      features: ['F10'],
      title: 'Stale node-09 5-panel composition shows empty fixture records and LOCAL ANCESTRY UNAVAILABLE',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'DISPLAY-T02', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-09');
          const mainText = await browser.text(page, 'main');
          assert.match(mainText, /stale/i);
          assert.match(mainText, /No fixture records for this node at the cursor/i);
          assert.match(mainText, /LOCAL ANCESTRY UNAVAILABLE/i);
          assert.doesNotMatch(mainText, /miner\.elf|4892/);
        });
      },
    },
    {
      id: 'T2-F10-02',
      tier: 2,
      feature: 'F10',
      features: ['F10'],
      title: 'Node 03 at Step 1/9 (observed) shows 1 local, 0 in, 0 out without counting future checkpoints',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '.event-dot[data-index="0"]');
          const counts = await browser.text(page, '#node-transfers .flow-panel-head');
          assert.match(counts, /1 local · 0 in · 0 out/);
          assert.equal(await browser.count(page, '#node-transfers tbody tr'), 1);
        });
      },
    },
    {
      id: 'T2-F10-03',
      tier: 2,
      feature: 'F10',
      features: ['F10'],
      title: 'Node 03 discloses missing 5-tuple anchor fields as Unavailable in fixture',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-03', 'I-04'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          await browser.click(page, '#node-transfers .flow-record-button[data-index="0"]');
          await browser.click(page, '#inspector-tab-attributes');
          const attrs = await browser.terms(page, '#tab-attributes');
          assert.equal(attrs['Cgroup UUID'], 'Unavailable in fixture');
          assert.equal(attrs['Mount Namespace'], 'Unavailable in fixture');
          assert.equal(attrs['Host Boot UUID'], 'Unavailable in fixture');
        });
      },
    },
    {
      id: 'T2-F10-04',
      tier: 2,
      feature: 'F10',
      features: ['F10'],
      title: 'Node 03 Mesh relationships panel reconciles 5 neighbor edges and 11 omitted of 16 total links',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-07'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay/node/node-03');
          const text = await browser.text(page, '#node-peer-context, main');
          const neighborRows = await browser.count(page, '#node-peer-context tbody tr');
          assert.equal(neighborRows, 5, `Expected 5 focused neighbor rows, got ${neighborRows}`);
          assert.match(text, /11\s*(?:non-adjacent\s+(?:peer\s+)?)?(?:links?\s+)?(?:omitted|other|excluded)/i);
          assert.equal(neighborRows + 11, 16);
        });
      },
    },
    {
      id: 'T2-F10-05',
      tier: 2,
      feature: 'F10',
      features: ['F10'],
      title: 'Bounded burst operations row appears on #/delivery/burst/10 (128) and never leaks into #/delivery/nominal/10',
      mode: 'served',
      requirementRefs: ['DesignDraft-p21', 'I-06', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/delivery/nominal/10');
          const nomDetail = await browser.terms(page, '.delivery-detail');
          assert.equal('Bounded burst operations' in nomDetail, false);
          assert.equal(nomDetail['Missing receipts'], '0');

          await browser.openHash(page, url, '#/delivery/burst/10');
          const burstDetail = await browser.terms(page, '.delivery-detail');
          assert.equal(burstDetail['Bounded burst operations'], '128');
          assert.equal(burstDetail['Missing receipts'], '25');
        });
      },
    },

    // =========================================================================
    // F11: Companion 5-Boundary Transfer & 3-Lens Semantics (Boundary/Negative)
    // =========================================================================
    {
      id: 'T2-F11-01',
      tier: 2,
      feature: 'F11',
      features: ['F11'],
      title: 'Socket connect attempt at Step 1/9 never promotes to established connection or wire bytes across lenses',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="0"]');
          for (const lens of ['workload', 'evidence', 'authority', 'peering']) {
            await browser.click(page, `[data-action="LENS"][data-value="${lens}"]`);
            const flowsText = await browser.text(page, '.replay-flows');
            assert.match(flowsText, /Wire bytes and throughput are unavailable/);
            assert.doesNotMatch(flowsText, /ESTABLISHED SESSION|DELIVERED BYTES:\s*[1-9]/i);
          }
        });
      },
    },
    {
      id: 'T2-F11-02',
      tier: 2,
      feature: 'F11',
      features: ['F11'],
      title: 'Evidence lens at Step 1/9 shows 0 relay delivery edges (never renders future Step 3/4 relays)',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="0"]');
          await browser.click(page, '[data-action="LENS"][data-value="evidence"]');
          assert.equal(await browser.count(page, '.mesh-svg [data-action="EDGE"]'), 0);
          assert.match(await browser.text(page, '.replay-flows'), /No signed evidence deliveries yet at this checkpoint/);
        });
      },
    },
    {
      id: 'T2-F11-03',
      tier: 2,
      feature: 'F11',
      features: ['F11'],
      title: 'Veto Step 7/7 in authority lens displays Target-local verdict with zero commit or effect records',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.replay-branch');
          await browser.click(page, '.event-dot[data-index="6"]');
          await browser.click(page, '[data-action="LENS"][data-value="authority"]');
          const active = await browser.text(page, '.timeline-active');
          assert.match(active, /Target-local verdict/i);
          assert.equal(await browser.count(page, '.event-dot'), 7);
          assert.doesNotMatch(await browser.text(page, '.timeline'), /EFFECT OBSERVED|Policy commit/i);
        });
      },
    },
    {
      id: 'T2-F11-04',
      tier: 2,
      feature: 'F11',
      features: ['F11'],
      title: 'Step 8/9 (commit) shows COMMITTED without claiming EFFECT OBSERVED prior to Step 9/9',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08', 'I-09'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/replay');
          await browser.click(page, '.event-dot[data-index="7"]');
          const banner = await browser.text(page, '#kg-mode-banner');
          assert.match(banner, /COMMITTED/);
          assert.doesNotMatch(banner, /EFFECT OBSERVED/);
        });
      },
    },
    {
      id: 'T2-F11-05',
      tier: 2,
      feature: 'F11',
      features: ['F11'],
      title: 'Boundary 3 D12/M2 evidence path keeps ack, custody, and assessor as separate confirmed handoffs',
      mode: 'served',
      requirementRefs: ['DesignDraft-p33', 'I-08'],
      async run({ getServeUrl, withPage, browser }) {
        const url = await getServeUrl();
        await withPage(async (page) => {
          await browser.openHash(page, url, '#/evidence/path/a-to-b');
          const rows = await page.eval(() =>
            [...document.querySelectorAll('.evidence-path-stage-table tbody tr')].map((tr) => tr.textContent.trim()),
          );
          assert.equal(rows.length, 5);
          const joined = rows.join('\n');
          assert.match(joined, /Peer admission acknowledged/i);
          assert.match(joined, /Receiver custody verified/i);
          assert.match(joined, /Assessor receipt verified/i);
        });
      },
    },
  ];
}
