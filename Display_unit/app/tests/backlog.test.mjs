import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { compareView } from '../src/compare-destination.js';
import { driftView } from '../src/drift-destination.js';
import { lineageView } from '../src/lineage-destination.js';
import { meshCostView } from '../src/mesh-cost-destination.js';
import {
  handoffView,
  sanitizeCsvCell,
  exportSanitizedCsv,
  computePacketManifest,
} from '../src/handoff-destination.js';
import { initialState } from '../src/state.js';
import { RECORDED_EVIDENCE, FLEET_CAPTURE } from '../src/recorded-evidence.js';
import { inspectionEndpoints } from '../src/inspection-contract.js';

const BOOT_A = 'a'.repeat(64);
const BOOT_B = 'b'.repeat(64);
const GEN_1 = '1'.repeat(64);
const GEN_2 = '2'.repeat(64);

function makeSampledSurvey({
  checkedAt = '2026-11-25T18:00:00.000Z',
  boot = BOOT_A,
  generation = GEN_1,
  localSockets = {
    'observer-ingress': 'socket',
    'peer-assessor-ingress': 'socket',
    'observer-mesh-ingress': 'missing',
    'authority-ingress': 'unexpected-type',
    'target-ingress': 'unavailable',
  },
  interfaces = [
    {
      name: 'eth0',
      index: 2,
      rxBytes: '18446744073709551000',
      txBytes: '9876543210987654321',
      rxDrops: '0',
      txDrops: '1',
    },
  ],
} = {}) {
  return {
    version: 1,
    source: 'lima-systemd',
    guest: 'kargus-demo',
    checkedAt,
    status: 'sampled',
    lifecycle: 'running',
    reason: null,
    localSockets,
    services: [
      { id: 'kargus-assess.service', load: 'loaded', active: 'active', sub: 'running', result: 'success', pid: '101', restarts: '0', memoryBytes: '1024', cpuNanoseconds: '5000' },
      { id: 'kargus-mesh.service', load: 'loaded', active: 'active', sub: 'running', result: 'success', pid: '102', restarts: '1', memoryBytes: '2048', cpuNanoseconds: '6000' },
      { id: 'kargus-obs.service', load: 'loaded', active: 'active', sub: 'running', result: 'success', pid: '103', restarts: '0', memoryBytes: '4096', cpuNanoseconds: '7000' },
      { id: 'kargus-auth.service', load: 'not-found', active: null, sub: null, result: null, pid: null, restarts: null, memoryBytes: null, cpuNanoseconds: null },
      { id: 'kargus-pep.service', load: 'loaded', active: 'failed', sub: 'failed', result: 'exit-code', pid: null, restarts: '2', memoryBytes: null, cpuNanoseconds: null },
    ],
    hostCounters: {
      boot,
      uptimeNs: '50000000000',
      cpu: null,
      memory: null,
      interfaces,
    },
    observer: {
      pid: '103',
      generation,
      sampleNs: '49000000000',
      expiresAt: Date.parse(checkedAt) + 25_000,
      counters: {
        kernel_received_records: '42',
        broker_validated_records: '40',
        broker_rejected_records: '2',
        broker_queue_drops: '0',
        local_egress_failures: '1',
        mesh_egress_drops: '3',
        kernel_drops_lower_bound: '0',
      },
    },
    meshReceipts: {
      pid: '102',
      sampleNs: '49000000000',
      expiresAt: Date.parse(checkedAt) + 25_000,
      rows: [{ stage: 'peer_ack', frame: 'f'.repeat(64), expiresAt: Date.parse(checkedAt) + 20_000 }],
    },
  };
}

test('all 5 backlog destination views render valid offline-safe HTML without undefined or external URLs', () => {
  const state = initialState();
  const views = [
    ['compare', compareView(state)],
    ['drift', driftView(state)],
    ['lineage', lineageView(state)],
    ['mesh-cost', meshCostView(state)],
    ['handoff', handoffView(state)],
  ];
  for (const [name, markup] of views) {
    assert.ok(markup.length > 200, `${name} rendered empty`);
    assert.ok(!markup.includes('undefined'), `${name} contains literal undefined`);
    assert.doesNotMatch(markup, /https?:\/\//i, `${name} must contain zero external URLs`);
    assert.doesNotMatch(markup, /<h1\b/i, `${name} must not emit nested <h1> inside liveView`);
    assert.doesNotMatch(markup, /\b(?:boot_sha256|target_anchor_sha256|workload_ack_sha256|raw_manifest_sha256|evidence_sha256)\b/, `${name} must not leak raw non-public field identifiers`);
    assert.match(markup, /<th scope="(?:col|row)"/, `${name} must use scoped table headers`);
    assert.match(markup, /aria-label|aria-labelledby/, `${name} must expose accessible labels`);
  }
});

test('all 5 backlog modules conform to build-standalone.mjs import/export bundle rules', async () => {
  const files = [
    'compare-destination.js',
    'drift-destination.js',
    'lineage-destination.js',
    'mesh-cost-destination.js',
    'handoff-destination.js',
  ];
  for (const file of files) {
    const src = await readFile(new URL(`../src/${file}`, import.meta.url), 'utf8');
    const transformed = src
      .replace(/^import (\{[^}]*\}) from '\.\/([a-z-]+)\.js';$/gm, (_, names, dep) => `const ${names} = offlineModules['${dep}'];`)
      .replace(/^export \{ (\w+) \};$/gm, '')
      .replace(/^export (const|function|class|let) (\w+)/gm, (_, kind, member) => `${kind} ${member}`);
    assert.doesNotMatch(transformed, /^\s*(?:import|export)\b/m, `${file} has import/export incompatible with build-standalone.mjs`);
    assert.doesNotMatch(src, /from\s+['"]node:/, `${file} must not import node:* modules`);
  }
});

test('Feature 15 (compareView): preserves Nominal vs Burst, D12 vs ARM64, D26 refusal vs thaw, and ADR-0019 paraconsistent contradictions', () => {
  const html = compareView({ compareMode: 'all' });
  assert.match(html, /Nominal vs Burst Fleet Comparison \(D07\/M3\)/);
  assert.match(html, /240 \/ 240 admitted/);
  assert.match(html, /1,308 \/ 1,520 admitted/);
  assert.match(html, /212 gaps across 8 \/ 10 nodes/);
  assert.match(html, /1,280 burst ops/);
  assert.match(html, new RegExp(FLEET_CAPTURE.runs.nominal.runId));
  assert.match(html, new RegExp(FLEET_CAPTURE.runs.burst.runId));

  // All 5 scope axes
  for (const axis of ['Window', 'Population', 'Identity', 'Verification method', 'Generation / boot']) {
    assert.ok(html.includes(axis), `Missing scope axis ${axis}`);
  }

  // D12 vs ARM64 custody
  assert.match(html, /D12\/M2 vs ARM64 Custody/);
  assert.match(html, /64,455,385,988 ns/);
  assert.match(html, /projection: NOT_VERIFIED/);

  // D26 refusal vs freeze/thaw
  assert.match(html, /D26 Refusal vs Freeze\/Thaw/);
  assert.match(html, /REJECTED_PRESENTER_MISMATCH/);
  assert.match(html, /SAMPLED_UNFROZEN/);
  assert.match(html, /FREEZE_AND_SAME_INCARNATION_THAW/);

  // ADR-0019 paraconsistent contradictions (both sides preserved, never LWW)
  assert.match(html, /Paraconsistent Contradiction Ledger \(ADR-0019\)/);
  assert.match(html, /never LWW/i);
  assert.match(html, /Unresolved/);
  assert.match(html, /ADMITTED_AND_ENFORCED/);
  assert.match(html, /SAMPLED_UNFROZEN \/ INCARNATION_CHANGED/);
  assert.match(html, /STRICT_DROP_UNAUTH/);
  assert.match(html, /PERMIT_ALL/);

  // Custom contradiction XSS escaping & focus filtering
  const filtered = compareView({
    compareMode: 'contradictions',
    contradictions: [{
      id: 'c1',
      title: 'XSS <img src=x onerror=alert(1)>',
      left: { claim: 'Claim Left', runId: 'r1', targetReference: 'a'.repeat(64) },
      right: { claim: 'Claim Right', runId: 'r2', targetReference: 'b'.repeat(64) },
    }],
  });
  assert.doesNotMatch(filtered, /Nominal vs Burst Fleet Comparison/);
  assert.doesNotMatch(filtered, /<img src=x/);
  assert.match(filtered, /Claim Left/);
  assert.match(filtered, /Claim Right/);
});

test('Feature 16 (driftView): separates configured, observed, derived, and inferred origins and handles offline, stale, and reset states', () => {
  // Offline / standalone state
  const offline = driftView({ survey: { status: 'unavailable', reason: 'standalone' } });
  for (const ep of inspectionEndpoints) {
    assert.ok(offline.includes(ep.path), `Missing configured endpoint ${ep.path}`);
  }
  assert.match(offline, /KARGUS_MESH_LISTEN/);
  assert.match(offline, /unavailable \(offline preview\)/);
  for (const origin of ['configured', 'observed', 'derived', 'inferred']) {
    assert.ok(offline.includes(`data-origin="${origin}"`), `Missing origin tag ${origin}`);
  }
  assert.match(offline, /WITHHELD \/ REJECTED — never inferred/);

  // Sampled live/survey state + boot/generation reset detection
  const t1 = '2026-11-25T18:00:00.000Z';
  const t2 = '2026-11-25T18:00:10.000Z';
  const r1 = makeSampledSurvey({ checkedAt: t1, boot: BOOT_A, generation: GEN_1 });
  const r2 = makeSampledSurvey({ checkedAt: t2, boot: BOOT_B, generation: GEN_2 });
  const sampled = driftView({
    live: r2,
    readings: [r1, r2],
    now: Date.parse(t2) + 5_000,
  });
  assert.match(sampled, /socket entry present/);
  assert.match(sampled, /missing \(path absent\)/);
  assert.match(sampled, /unexpected-type \(drift\)/);
  assert.match(sampled, /not_configured \(not-found\)/);
  assert.match(sampled, /Guest boot identity changed/);
  assert.match(sampled, /5\.0 s/);
  assert.match(sampled, /unavailable \(only 1 bounded receipt hashes observed/);

  // Stale state
  const stale = driftView({
    survey: { status: 'stale', reason: 'stale', checkedAt: t1 },
    lastGoodInspectionAt: t1,
    now: Date.parse(t1) + 45_000,
  });
  assert.match(stale, /stale \(reading expired\)/);
  assert.match(stale, /45\.0 s · stale/);
});

test('Feature 17 (lineageView): enforces 1..3 hop bounds, 5-tuple anchors, provenance disclosures, and claim separation', () => {
  const hop1 = lineageView({ lineageHops: 1, lineagePlane: 'observed_process_parent' });
  assert.match(hop1, /1 of 3 max hops/);
  assert.match(hop1, /containerd-shim \(PID 1024\).*nginx \(PID 2048\)/);
  assert.doesNotMatch(hop1, /miner\.elf \(PID 4892\)/);
  // 5-tuple fields visible
  for (const field of ['hostBootUuid', 'cgroupUuid', 'pidfdBirthNsec', 'hostPid', 'mntNsId']) {
    assert.ok(hop1.includes(field), `Missing 5-tuple field ${field}`);
  }
  // Missing-anchor / Provisional / unjoined state on D12 sleep parent
  assert.match(hop1, /Provisional \/ unjoined/);
  assert.match(hop1, /How this edge is known/);

  const hop3 = lineageView({ lineageHops: 3, lineagePlane: 'all' });
  assert.match(hop3, /3 of 3 max hops/);
  assert.match(hop3, /miner\.elf \(PID 4892\)/);
  assert.match(hop3, /O4 · Assessment proposal \(prop-unjoined\)/);
  assert.match(hop3, /ARM64 Remote exec projection/);
  assert.match(hop3, /Causal claim/);
  assert.match(hop3, /Communication attempt/);
  assert.match(hop3, /Evidence delivery/);
  assert.match(hop3, /Proposal \/ recommendation/);

  // Out-of-range hop clamps cleanly to default 2
  const clamped = lineageView({ lineageHops: 99 });
  assert.match(clamped, /2 of 3 max hops/);
});

test('Feature 18 (meshCostView): avoids byte fabrication, prevents divide-by-zero, and labels guest counters guest-level', () => {
  const defaultView = meshCostView({});
  for (const heading of [
    'Useful bytes', 'Framing bytes', 'TLS overhead bytes',
    'Handshake cost', 'Retries', 'Queue age', 'Kernel counters', 'Wire expansion ratio',
  ]) {
    assert.ok(defaultView.includes(heading), `Missing column ${heading}`);
  }
  assert.match(defaultView, /Unavailable/);
  assert.match(defaultView, /Guest-level/);
  assert.doesNotMatch(defaultView, /NaN|Infinity/);

  // Explicit zero usefulBytes must NOT divide by zero; valid peer computes exact ratio
  const withPeers = meshCostView({
    survey: makeSampledSurvey(),
    meshCostPeers: [
      {
        id: 'zero-peer',
        source: 'node-01',
        target: 'node-02',
        usefulBytes: '0',
        framingBytes: '128',
        tlsOverheadBytes: '64',
        retries: 0,
      },
      {
        id: 'measured-peer',
        source: 'node-03',
        target: 'node-05',
        usefulBytes: '1000',
        framingBytes: '100',
        tlsOverheadBytes: '150',
        handshakeCost: '1.2 ms',
        retries: 2,
        queueAge: '0.4 ms',
      },
    ],
  });
  assert.match(withPeers, /Useful bytes is 0 — wire expansion ratio undefined/);
  assert.match(withPeers, /1\.250× \(\+25\.0%\)/);
  assert.match(withPeers, /18,446,744,073,709,551,000/);
  assert.match(withPeers, /eth0 \(guest-level\)/);
  assert.doesNotMatch(withPeers, /NaN|Infinity/);
});

test('Feature 19 (handoff-destination): CSV formula neutralization, dangerous URL blocking, manifest SHA-256 parity (with & without crypto.subtle), and tamper detection', async () => {
  // Formula neutralization
  assert.equal(sanitizeCsvCell('=SUM(A1:A2)'), "'=SUM(A1:A2)");
  assert.equal(sanitizeCsvCell('+1+1'), "'+1+1");
  assert.equal(sanitizeCsvCell('-1+1'), "'-1+1");
  assert.equal(sanitizeCsvCell('@SUM(A1)'), "'@SUM(A1)");
  assert.equal(sanitizeCsvCell('\tcmd'), "'\tcmd");
  assert.equal(sanitizeCsvCell('\rcmd'), "\"'\rcmd\"");
  assert.equal(sanitizeCsvCell('  =cmd()'), "'  =cmd()");
  assert.equal(sanitizeCsvCell('hello, "world"'), '"hello, ""world"""');

  // Dangerous URL blocking
  assert.equal(sanitizeCsvCell('javascript:alert(1)'), '[BLOCKED_UNSAFE_URL]');
  assert.equal(sanitizeCsvCell('  DaTa:text/html,<script>'), '[BLOCKED_UNSAFE_URL]');
  assert.equal(sanitizeCsvCell('vbscript:msgbox(1)'), '[BLOCKED_UNSAFE_URL]');
  assert.equal(sanitizeCsvCell('file:///etc/passwd'), '[BLOCKED_UNSAFE_URL]');
  assert.equal(sanitizeCsvCell('=HYPERLINK("javascript:alert(1)","click")'), '[BLOCKED_UNSAFE_URL]');

  const csv = exportSanitizedCsv([
    { colA: '=1+1', colB: 'javascript:alert(1)', colC: 'safe_value' },
  ]);
  const lines = csv.split('\n');
  assert.equal(lines[0], 'colA,colB,colC');
  assert.equal(lines[1], "'=1+1,[BLOCKED_UNSAFE_URL],safe_value");

  // Manifest SHA-256 parity against Node crypto.createHash
  const samplePacket = { scope: 'TEST-SCOPE', omissions: ['secret_key'], verifierRefs: ['abc'], data: { count: 42 } };
  const expectedPacketSha = createHash('sha256').update(JSON.stringify(samplePacket)).digest('hex');

  const manifestWithSubtle = await computePacketManifest(samplePacket);
  assert.equal(manifestWithSubtle.packetSha256, expectedPacketSha);
  assert.equal(manifestWithSubtle.packetBytes, Buffer.byteLength(JSON.stringify(samplePacket)));
  assert.equal(manifestWithSubtle.verified, true);

  // Simulate file:// context where crypto.subtle is unavailable
  const originalCrypto = globalThis.crypto;
  Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
  try {
    const manifestNoSubtle = await computePacketManifest(samplePacket);
    assert.equal(manifestNoSubtle.packetSha256, expectedPacketSha);
    assert.equal(manifestNoSubtle.manifestSha256, manifestWithSubtle.manifestSha256);
  } finally {
    Object.defineProperty(globalThis, 'crypto', { value: originalCrypto, configurable: true });
  }

  // handoffView verified vs tamper simulation + reproducible v1 links
  const cleanView = handoffView({ recordedCase: 0, handoffTamper: false });
  assert.match(cleanView, /VERIFIED · SHA-256 MATCH/);
  assert.doesNotMatch(cleanView, /TAMPER MISMATCH DETECTED/);
  for (const route of ['#/overview', '#/recorded', '#/replay/inspect/v1/', '#/compare', '#/drift', '#/lineage', '#/mesh-cost', '#/handoff']) {
    assert.ok(cleanView.includes(route), `Missing reproducible link ${route}`);
  }
  assert.ok(cleanView.includes(RECORDED_EVIDENCE.packetSha256));

  const tamperedView = handoffView({ recordedCase: 0, handoffTamper: true });
  assert.match(tamperedView, /TAMPER MISMATCH DETECTED/);
  assert.match(tamperedView, /Tamper detected/);
});
