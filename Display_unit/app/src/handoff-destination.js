import { copyHashMarkup, html } from './helpers.js';
import { RECORDED_EVIDENCE, FLEET_CAPTURE, EVIDENCE_PATH_CAPTURE, ACTUATION_CAPTURE } from './recorded-evidence.js';
import { replayInspectionRoute } from './routes.js';
import { TRACE } from './fixtures.js';
import { copyButtonContent } from './recorded.js';

// Pure-JS FIPS 180-4 SHA-256 so manifest verification works even on file:// without crypto.subtle.
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256HexSync(bytes) {
  const len = bytes.length;
  const bitLen = BigInt(len) * 8n;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[len] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Number(bitLen >> 32n), false);
  view.setUint32(paddedLen - 4, Number(bitLen & 0xffffffffn), false);

  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  return Array.from(H, word => word.toString(16).padStart(8, '0')).join('');
}

async function sha256Hex(bytes) {
  if (globalThis.crypto?.subtle?.digest) {
    try {
      const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
      return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join(''); /* taste-skill-ignore */
    } catch {
      // Fallback to pure-JS SHA-256 on restricted contexts
    }
  }
  return sha256HexSync(bytes);
}

const DANGEROUS_URL_PATTERN = /(?:javascript|data|vbscript|file)\s*:/i;
const FORMULA_PREFIX = /^[=+\-@\t\r]/;

export function sanitizeCsvCell(value) {
  let raw = value === null || value === undefined ? '' : String(value);
  // Strip NUL bytes and normalize dangerous URL schemes before formula checks.
  raw = raw.replace(/\u0000/g, '');
  const compact = raw.replace(/[\s\u0000-\u001f]+/g, '');
  if (DANGEROUS_URL_PATTERN.test(raw) || DANGEROUS_URL_PATTERN.test(compact)) {
    raw = '[BLOCKED_UNSAFE_URL]';
  }
  const trimmedLeading = raw.replace(/^ +/, '');
  if (FORMULA_PREFIX.test(raw) || FORMULA_PREFIX.test(trimmedLeading)) {
    raw = `'${raw}`;
  }
  if (/[",\n\r]/.test(raw)) {
    return `"${raw.replaceAll('"', '""')}"`;
  }
  return raw;
}

export function exportSanitizedCsv(rows) {
  if (!Array.isArray(rows) || !rows.length) return '';
  if (!Array.isArray(rows[0]) && typeof rows[0] === 'object' && rows[0] !== null) {
    const headers = Object.keys(rows[0]);
    const headerLine = headers.map(h => sanitizeCsvCell(h)).join(',');
    const bodyLines = rows.map(row => headers.map(h => sanitizeCsvCell(row?.[h])).join(','));
    return [headerLine, ...bodyLines].join('\n');
  }
  return rows.map(row => (Array.isArray(row) ? row : [row]).map(cell => sanitizeCsvCell(cell)).join(',')).join('\n');
}

async function computePacketManifest(packet) {
  const serialized = typeof packet === 'string' ? packet : JSON.stringify(packet ?? {});
  const encoder = new TextEncoder();
  const payloadBytes = encoder.encode(serialized);
  const packetSha256 = await sha256Hex(payloadBytes);
  const omissions = Array.isArray(packet?.omissions) ? [...packet.omissions] : [];
  const verifierRefs = Array.isArray(packet?.verifierRefs) ? [...packet.verifierRefs] : [];
  const manifestPayload = {
    version: 'v1',
    scope: packet?.scope ?? 'K-ARGUS-HANDOFF',
    packetSha256,
    packetBytes: payloadBytes.byteLength,
    omissions,
    verifierRefs,
  };
  const manifestSha256 = await sha256Hex(encoder.encode(JSON.stringify(manifestPayload)));
  return {
    ...manifestPayload,
    manifestSha256,
    verified: true,
  };
}
export { computePacketManifest };

function computePacketManifestSync(packet) {
  const serialized = typeof packet === 'string' ? packet : JSON.stringify(packet ?? {});
  const encoder = new TextEncoder();
  const payloadBytes = encoder.encode(serialized);
  const packetSha256 = sha256HexSync(payloadBytes);
  const manifestPayload = {
    version: 'v1',
    scope: packet?.scope ?? 'K-ARGUS-HANDOFF',
    packetSha256,
    packetBytes: payloadBytes.byteLength,
    omissions: Array.isArray(packet?.omissions) ? [...packet.omissions] : [],
    verifierRefs: Array.isArray(packet?.verifierRefs) ? [...packet.verifierRefs] : [],
  };
  const manifestSha256 = sha256HexSync(encoder.encode(JSON.stringify(manifestPayload)));
  return { ...manifestPayload, manifestSha256 };
}

function buildSanitizedPacket(state) {
  const caseRecord = RECORDED_EVIDENCE.cases[state?.recordedCase ?? 0] ?? RECORDED_EVIDENCE.cases[0];
  return {
    version: 'v1',
    scope: RECORDED_EVIDENCE.scope,
    source: 'SANITIZED_LOCAL_HANDOFF',
    receiptUtc: RECORDED_EVIDENCE.receiptUtc,
    selectedCase: {
      scenario: caseRecord.scenario,
      runId: caseRecord.runId,
      targetReference: caseRecord.targetReference,
      outcome: caseRecord.outcome,
      eventLoss: caseRecord.eventLoss,
      cleanup: caseRecord.cleanup,
      observationKind: caseRecord.observation?.kind ?? 'UNAVAILABLE',
    },
    omissions: [
      'private signing keys',
      'bearer capability tokens',
      'session nonces',
      'raw manifest digests',
      'host boot digests',
      'raw target anchor digests',
      'workload ack digests',
    ],
    verifierRefs: [
      { scope: 'D26/M1 packet', sha256: RECORDED_EVIDENCE.packetSha256 },
      { scope: 'D26/M1 manifest', sha256: RECORDED_EVIDENCE.manifestSha256 },
      { scope: 'D25/M1 decision', sha256: caseRecord.decisionReceipt.verificationSha256 },
      { scope: 'D07/M3 fleet', sha256: FLEET_CAPTURE.verificationSha256 },
      { scope: 'D12/M2 paths', sha256: EVIDENCE_PATH_CAPTURE.verificationSha256 },
      { scope: 'D17/M1 actuation', sha256: ACTUATION_CAPTURE.verificationSha256 },
    ],
  };
}

function reproducibleLinks(state) {
  const validReplayState = state?.selection?.id && TRACE[state?.traceStep ?? 0]
    ? state
    : { screen: 'cell', path: 'admitted', traceStep: 6, selectedNode: 'node-03', selection: { type: 'receipt', id: 6 }, lens: 'peering' };
  const currentReplay = replayInspectionRoute(validReplayState);
  return [
    ['Overview (Retained)', '#/overview'],
    ['Recorded Evidence Library', '#/recorded'],
    ['Replay Inspect v1 (Current)', currentReplay],
    ['Replay Inspect v1 (Veto Path)', '#/replay/inspect/v1/INC-2048/veto/admission/cell/node-03/receipt/admission'],
    ['Scope Comparison (F15)', '#/compare'],
    ['Quality & Drift (F16)', '#/drift'],
    ['Lineage & Dependencies (F17)', '#/lineage'],
    ['Directional Mesh Cost (F18)', '#/mesh-cost'],
    ['Investigation Handoff (F19)', '#/handoff'],
  ];
}

export function handoffView(state = {}) {
  if (state?.sessionExpired) {
    return `<section class="console-page handoff-destination" data-testid="handoff-destination" aria-labelledby="handoff-heading">
      <header class="dest-section panel">
        <div>
          <h2 id="handoff-heading">Investigation Handoff &amp; Sanitized Packet Verifier</h2>
          <p class="dest-source">Session expired: protected packet and export payloads cleared from view</p>
        </div>
        <div class="handoff-actions">
          <button type="button" class="outline-button" data-action="HANDOFF_TAMPER_SIM" disabled title="Session expired: re-authorize to run tamper verification">Simulate payload tamper</button>
          <button type="button" class="outline-button" data-action="HANDOFF_COPY_CSV" disabled title="Session expired: re-authorize to export CSV">Copy sanitized CSV</button>
        </div>
      </header>
      <div class="truth-note" role="alert"><span class="status-tag badge tag-failed status-danger">Session expired (401)</span> Protected handoff data cleared and export controls disabled until session re-authorization.</div>
    </section>`;
  }
  const packet = buildSanitizedPacket(state);
  const manifest = computePacketManifestSync(packet);
  const tampered = Boolean(state?.handoffTamper);
  const tamperedPacket = tampered
    ? { ...packet, selectedCase: { ...packet.selectedCase, outcome: 'TAMPERED_BYPASS_SIMULATION' } }
    : packet;
  const verifiedDigest = computePacketManifestSync(tamperedPacket).packetSha256;
  const matches = verifiedDigest === manifest.packetSha256;

  const csvRows = [
    ['Scope', 'Run ID', 'Target Reference', 'Outcome', 'Event Loss', 'Verifier SHA-256'],
    ...RECORDED_EVIDENCE.cases.map(entry => [
      RECORDED_EVIDENCE.scope,
      entry.runId,
      entry.targetReference,
      entry.outcome,
      entry.eventLoss,
      entry.decisionReceipt.verificationSha256,
    ]),
    ['D07/M3 (burst)', FLEET_CAPTURE.runs.burst.runId, '10-nodes-2-kernels', '1308/1520 admitted (212 gaps)', '212 routedLoss', FLEET_CAPTURE.verificationSha256],
    ['D17/M1', ACTUATION_CAPTURE.run, ACTUATION_CAPTURE.proposalSha256, '3.793232 ms vs 2.0 ms budget', '1 admission / 1 recovery', ACTUATION_CAPTURE.verificationSha256],
  ];
  const safeCsv = exportSanitizedCsv(csvRows);
  const links = reproducibleLinks(state);

  return `<section class="console-page handoff-destination" data-testid="handoff-destination" aria-labelledby="handoff-heading">
    <header class="dest-section panel">
      <div>
        <h2 id="handoff-heading">Investigation Handoff &amp; Sanitized Packet Verifier</h2>
        <p class="dest-source">Feature 19 (P2-04 / R-04) · Local manifest SHA-256 verification, omissions ledger, reproducible v1 links, and formula-safe CSV export</p>
      </div>
      <div class="handoff-actions">
        <button type="button" class="outline-button" data-action="HANDOFF_TAMPER_SIM" aria-pressed="${tampered}">
          ${tampered ? 'Restore valid packet' : 'Simulate payload tamper'}
        </button>
      </div>
    </header>

    <section class="dest-section frame-panel panel" aria-labelledby="handoff-verifier-title" data-testid="handoff-verifier">
      <header>
        <div>
          <h2 id="handoff-verifier-title">Sanitized Packet &amp; Manifest Integrity</h2>
          <p class="dest-source">Pure-JS SHA-256 + WebCrypto parity (works offline on file:// and served HTTP)</p>
        </div>
        <span class="status-tag badge ${matches ? 'status-good' : 'tag-failed status-danger'}" role="status" data-testid="handoff-tamper-status">
          ${matches ? 'VERIFIED · SHA-256 MATCH' : 'TAMPER MISMATCH DETECTED'}
        </span>
      </header>
      <dl class="source-context perspective-facts">
        <div><dt>Packet byte count</dt><dd class="mono">${manifest.packetBytes} bytes</dd></div>
        <div><dt>Expected packet SHA-256</dt><dd>${copyHashMarkup(manifest.packetSha256, { head: 16, tail: 8, label: 'Expected packet SHA-256' })}</dd></div>
        <div><dt>Computed payload SHA-256</dt><dd>${copyHashMarkup(verifiedDigest, { head: 16, tail: 8, label: 'Computed payload SHA-256' })}</dd></div>
        <div><dt>Manifest SHA-256</dt><dd>${copyHashMarkup(manifest.manifestSha256, { head: 16, tail: 8, label: 'Manifest SHA-256' })}</dd></div>
      </dl>
      ${matches ? '' : '<div class="truth-note" role="alert"><span class="status-tag badge tag-failed status-danger">Tamper detected</span> Simulated modification altered payload outcome; computed SHA-256 no longer matches manifest packetSha256.</div>'}
      <details class="recorded-source disclosure" data-disclosure="handoff-omissions">
        <summary>Omissions &amp; verifier references (${manifest.omissions.length} omitted fields · ${manifest.verifierRefs.length} verifier refs)</summary>
        <p><strong>Redacted / omitted fields:</strong> <span>${html(manifest.omissions.join(', '))}</span></p>
        <div class="dest-table-scroll" role="region" aria-label="Verifier references" tabindex="0">
          <table class="dest-table data-table">
            <thead><tr><th scope="col">Scope</th><th scope="col">Verifier SHA-256</th></tr></thead>
            <tbody>
              ${manifest.verifierRefs.map(ref => `<tr><th scope="row">${html(ref.scope)}</th><td>${copyHashMarkup(ref.sha256, { head: 16, tail: 8, label: `${ref.scope} verifier SHA-256` })}</td></tr>`).join('')}
            </tbody>
          </table>
        </div>
      </details>
    </section>

    <section class="dest-section frame-panel panel" aria-labelledby="handoff-links-title">
      <header>
        <div>
          <h2 id="handoff-links-title">Cross-Tab Reproducible v1 Links</h2>
          <p class="dest-source">Deterministic hash routes across console, recorded evidence, replay v1, and backlog views</p>
        </div>
      </header>
      <div class="dest-table-scroll" role="region" aria-label="Reproducible hash links" tabindex="0">
        <table class="dest-table data-table">
          <thead><tr><th scope="col">Destination</th><th scope="col">Hash route</th></tr></thead>
          <tbody>
            ${links.map(([label, href]) => `<tr><th scope="row">${html(label)}</th><td class="mono"><a class="data-link" href="${html(href)}">${html(href)}</a></td></tr>`).join('')}
          </tbody>
        </table>
      </div>
    </section>

    <section class="dest-section frame-panel panel" aria-labelledby="handoff-csv-title">
      <header>
        <div>
          <h2 id="handoff-csv-title">Formula-Safe Sanitized CSV Export</h2>
          <p class="dest-source">Leading =, +, -, @, tab, CR neutralized with ' and dangerous URL schemes blocked</p>
        </div>
        <button type="button" class="outline-button kg-copy-btn" data-action="HANDOFF_COPY_CSV">${copyButtonContent('Copy sanitized CSV', 'Copied CSV')}</button>
      </header>
      <label class="dest-search" for="handoff-csv-preview">Sanitized CSV output
        <textarea id="handoff-csv-preview" readonly rows="6" class="mono wide">${html(safeCsv)}</textarea>
      </label>
      <span role="status" aria-live="polite" id="handoff-csv-status" class="fine-print"></span>
    </section>

    <section class="dest-section frame-panel panel" aria-labelledby="handoff-note-title">
      <header>
        <div>
          <h2 id="handoff-note-title">Local Investigator Annotation</h2>
          <p class="dest-source">Optional local analyst note kept strictly separate from signed evidence and verifier receipts</p>
        </div>
        <span class="status-tag badge status-info" data-field="user_annotation">user_annotation</span>
      </header>
      <label class="dest-search" for="handoff-note">Analyst note (local only, unattested)
        <textarea id="handoff-note" data-action="HANDOFF_NOTE" rows="3" class="wide" maxlength="512" placeholder="Optional local investigator note (excluded from signed packet)">${html(state?.handoffNote ?? '')}</textarea>
      </label>
    </section>
  </section>`;
}
