import { html, specRefsDetails } from './helpers.js';
import { ANALYTICS_FIXTURE } from './analytics-data.js';
import { EVIDENCE_PATH_CAPTURE, FLEET_CAPTURE } from './recorded-evidence.js';
import { formatBigIntCount, parseUnsigned64 } from './telemetry-contract.js';

function formatBytesOrUnavailable(value, reason) {
  const parsed = parseUnsigned64(value, { allowSafeNumber: true });
  if (parsed === null) {
    return { text: 'Unavailable', reason: reason ?? 'Per-peer byte measurement unavailable', valid: false };
  }
  return { text: `${formatBigIntCount(parsed)} B`, reason: null, valid: true, value: parsed };
}

function formatRatioOrUnavailable(usefulRaw, framingRaw, tlsRaw, reason) {
  const useful = parseUnsigned64(usefulRaw, { allowSafeNumber: true });
  if (useful === null) {
    return { text: 'Unavailable', reason: reason ?? 'Useful bytes unmeasured', valid: false };
  }
  if (useful === 0n) {
    return { text: 'Unavailable', reason: 'Useful bytes is 0 — wire expansion ratio undefined (no division by zero)', valid: false };
  }
  const framing = parseUnsigned64(framingRaw, { allowSafeNumber: true });
  const tls = parseUnsigned64(tlsRaw, { allowSafeNumber: true });
  if (framing === null || tls === null) {
    return { text: 'Unavailable', reason: reason ?? 'Framing or TLS overhead bytes unmeasured', valid: false };
  }
  const totalWire = useful + framing + tls;
  const ratioThousandths = (totalWire * 1000n) / useful;
  const whole = ratioThousandths / 1000n;
  const frac = (ratioThousandths % 1000n).toString().padStart(3, '0');
  const overheadPct = Number(((totalWire - useful) * 10000n) / useful) / 100;
  return { text: `${whole}.${frac}× (+${overheadPct.toFixed(1)}%)`, reason: null, valid: true };
}

function buildGuestInterfaceSummary(survey) {
  const interfaces = survey?.hostCounters?.interfaces;
  if (!Array.isArray(interfaces) || !interfaces.length) {
    return {
      label: 'Unavailable (guest-level host counters absent)',
      rows: [],
      reason: survey?.reason === 'standalone'
        ? 'Offline preview · no guest interface counters'
        : 'Guest interface counters unavailable from local collector',
    };
  }
  const totalRx = interfaces.reduce((sum, row) => sum + (parseUnsigned64(row.rxBytes) ?? 0n), 0n);
  const totalTx = interfaces.reduce((sum, row) => sum + (parseUnsigned64(row.txBytes) ?? 0n), 0n);
  return {
    label: `Guest-level (${interfaces.length} iface: RX ${formatBigIntCount(totalRx)} B · TX ${formatBigIntCount(totalTx)} B)`,
    rows: interfaces,
    reason: null,
  };
}

function buildPeerRows(state, guestSummary) {
  const rows = [];
  const d12 = EVIDENCE_PATH_CAPTURE.paths;
  const burst = FLEET_CAPTURE.runs.burst;
  const burstRoutedLoss = burst.kernels.reduce((sum, k) => sum + (k.routedLoss ?? 0), 0);

  for (const [id, path] of Object.entries(d12)) {
    const unavailableReason = 'Retained custody capture records frame receipts, not per-peer wire bytes';
    rows.push({
      id: `retained-${id}`,
      direction: `Kernel ${path.from} → Kernel ${path.to}`,
      scope: path.scope ?? EVIDENCE_PATH_CAPTURE.scope,
      usefulBytes: formatBytesOrUnavailable(null, unavailableReason),
      framingBytes: formatBytesOrUnavailable(null, unavailableReason),
      tlsOverheadBytes: formatBytesOrUnavailable(null, unavailableReason),
      handshakeCost: { text: 'Unavailable', reason: unavailableReason },
      retries: { text: id === 'a-to-b' ? `Unavailable (D07 burst routed loss: ${burstRoutedLoss})` : 'Unavailable', reason: 'Per-peer retry count absent in D12 export' },
      queueAge: { text: 'Unavailable', reason: 'Per-peer queue age requires comparable boundary clocks' },
      kernelCounters: guestSummary.label,
      wireExpansionRatio: formatRatioOrUnavailable(null, null, null, unavailableReason),
    });
  }

  const syntheticLinks = ANALYTICS_FIXTURE?.FLEET_TOPOLOGY?.peer_link_matrix ?? [];
  for (const link of syntheticLinks.slice(0, 4)) {
    const syntheticReason = 'Synthetic fixture: wire bytes never fabricated from modeled throughput';
    rows.push({
      id: `syn-${link.source}-${link.target}`,
      direction: `${link.source} → ${link.target}`,
      scope: `Synthetic example · ${link.transport}`,
      usefulBytes: formatBytesOrUnavailable(null, syntheticReason),
      framingBytes: formatBytesOrUnavailable(null, syntheticReason),
      tlsOverheadBytes: formatBytesOrUnavailable(null, syntheticReason),
      handshakeCost: { text: 'Unavailable', reason: `Modeled last handshake ${link.last_handshake}; byte cost unmeasured` },
      retries: { text: 'Unavailable', reason: `Modeled queue depth ${link.queue_depth}; retry count unmeasured` },
      queueAge: { text: 'Unavailable', reason: syntheticReason },
      kernelCounters: guestSummary.label,
      wireExpansionRatio: formatRatioOrUnavailable(null, null, null, `${syntheticReason} (modeled expansion ${link.wire_expansion_pct}% only)`),
    });
  }

  if (Array.isArray(state?.meshCostPeers)) {
    for (const peer of state.meshCostPeers) {
      const useful = formatBytesOrUnavailable(peer.usefulBytes, peer.reason ?? 'Useful bytes unavailable');
      const zeroOrMissingReason = useful.valid && useful.value === 0n
        ? 'Useful bytes is 0 — wire expansion ratio undefined (no division by zero)'
        : peer.reason ?? 'Boundary byte measurement unavailable';
      rows.unshift({
        id: peer.id ?? `${peer.source}-${peer.target}`,
        direction: `${peer.source ?? 'peer-a'} → ${peer.target ?? 'peer-b'}`,
        scope: peer.scope ?? 'Measured peer boundary',
        usefulBytes: useful,
        framingBytes: formatBytesOrUnavailable(peer.framingBytes, peer.reason),
        tlsOverheadBytes: formatBytesOrUnavailable(peer.tlsOverheadBytes, peer.reason),
        handshakeCost: peer.handshakeCost ? { text: String(peer.handshakeCost), reason: null } : { text: 'Unavailable', reason: 'Handshake cost unmeasured' },
        retries: peer.retries !== undefined && peer.retries !== null ? { text: String(peer.retries), reason: null } : { text: 'Unavailable', reason: 'Retries unmeasured' },
        queueAge: peer.queueAge ? { text: String(peer.queueAge), reason: null } : { text: 'Unavailable', reason: 'Queue age unmeasured' },
        kernelCounters: peer.kernelCounters ?? guestSummary.label,
        wireExpansionRatio: formatRatioOrUnavailable(peer.usefulBytes, peer.framingBytes, peer.tlsOverheadBytes, zeroOrMissingReason),
      });
    }
  }

  return rows;
}

function renderCell(cell) {
  if (cell.text === 'Unavailable' || cell.text.startsWith('Unavailable (')) {
    return `<span class="status-tag badge status-warn">Unavailable</span>${cell.reason ? `<small>${html(cell.reason)}</small>` : ''}`;
  }
  return `<span class="mono">${html(cell.text)}</span>${cell.reason ? `<small>${html(cell.reason)}</small>` : ''}`;
}

export function meshCostView(state = {}) {
  const survey = state?.survey ?? state?.live ?? { status: 'unavailable', reason: 'standalone' };
  const guestSummary = buildGuestInterfaceSummary(survey);
  const allPeers = buildPeerRows(state, guestSummary);
  const query = (state?.destinationQuery ?? '').trim().toLowerCase();
  const peers = query
    ? allPeers.filter(row => [row.direction, row.scope, row.usefulBytes.text, row.wireExpansionRatio.text].join(' ').toLowerCase().includes(query))
    : allPeers;
  const observer = survey?.observer?.counters;

  return `<section class="console-page mesh-cost-destination" data-testid="mesh-cost-destination" aria-labelledby="mesh-cost-heading">
    <header class="dest-section panel">
      <div>
        <h2 id="mesh-cost-heading">Directional Mesh Cost</h2>
        <p class="dest-source">Per-peer directional overhead, retries, queue age, and guest-level interface counters</p>
        ${specRefsDetails([
          ['Feature & spec', 'Feature 18 (P3-04 / P3-05)'],
          ['Denominator invariant', 'If usefulBytes = 0 or unmeasured, wireExpansionRatio stays Unavailable'],
          ['Interface scope', 'Guest-level non-loopback aggregate across all guest apps'],
        ])}
      </div>
      <span class="status-tag badge tag-info status-info">No fabricated bytes · Zero divide-by-zero</span>
    </header>

    <dl class="source-context perspective-facts" aria-label="Mesh cost measurement rules">
      <div><dt>Zero useful-byte rule</dt><dd>If usefulBytes = 0 or unmeasured, wireExpansionRatio renders Unavailable with reason</dd></div>
      <div><dt>Guest interface scope</dt><dd>Kernel counters remain guest-level (non-loopback aggregate across all guest apps)</dd></div>
      <div><dt>Observer egress drops</dt><dd class="num">${observer ? `mesh_egress_drops=${formatBigIntCount(observer.mesh_egress_drops)} · local_egress_failures=${formatBigIntCount(observer.local_egress_failures)}` : 'Unavailable'}</dd></div>
      <div data-metric="cpu-delta-pp"><dt>Matched baseline CPU delta (pp)</dt><dd>Unavailable: percentage points (pp) require a matched baseline build, workload, and clock scope</dd></div>
    </dl>

    <section class="dest-section frame-panel panel" aria-labelledby="mesh-cost-table-title">
      <header>
        <div>
          <h2 id="mesh-cost-table-title">Per-Peer Directional Cost Table</h2>
          <p class="dest-source">Retained captures and synthetic fixtures never synthesize unmeasured wire bytes</p>
        </div>
        <span class="dest-count" role="status">${peers.length} of ${allPeers.length} peer boundaries</span>
      </header>
      <div class="dest-toolbar">
        <label class="dest-search" for="mesh-cost-query">Filter peer boundaries <input id="mesh-cost-query" type="search" data-action="DESTINATION_QUERY" value="${html(state?.destinationQuery ?? '')}" maxlength="128" autocomplete="off" placeholder="Peer, scope or transport"></label>
        ${query ? '<button type="button" class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Reset filter</button>' : ''}
      </div>
      ${peers.length === 0 ? `
        <p class="dest-empty">No peer boundaries match this filter. <button type="button" class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Reset filter</button></p>
      ` : `
      <div class="dest-table-scroll" role="region" aria-label="Per-peer directional mesh cost" tabindex="0">
        <table class="dest-table data-table">
          <thead>
            <tr>
              <th scope="col">Peer direction</th>
              <th scope="col" class="num">Useful bytes</th>
              <th scope="col" class="num">Framing bytes</th>
              <th scope="col" class="num">TLS overhead bytes</th>
              <th scope="col" class="num">Handshake cost</th>
              <th scope="col" class="num">Retries</th>
              <th scope="col" class="num">Queue age</th>
              <th scope="col">Kernel counters <small>(guest-level)</small></th>
              <th scope="col" class="num">Wire expansion ratio</th>
            </tr>
          </thead>
          <tbody>
            ${peers.map(row => `<tr data-peer-id="${html(row.id)}">
              <th scope="row">${html(row.direction)}<small>${html(row.scope)}</small></th>
              <td class="num">${renderCell(row.usefulBytes)}</td>
              <td class="num">${renderCell(row.framingBytes)}</td>
              <td class="num">${renderCell(row.tlsOverheadBytes)}</td>
              <td class="num">${renderCell(row.handshakeCost)}</td>
              <td class="num">${renderCell(row.retries)}</td>
              <td class="num">${renderCell(row.queueAge)}</td>
              <td><span class="capture-chip">Guest-level</span><small>${html(row.kernelCounters)}</small></td>
              <td class="num">${renderCell(row.wireExpansionRatio)}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>`}
    </section>

    ${Array.isArray(state?.displayMeshLinks) && state.displayMeshLinks.length ? `<section class="dest-section frame-panel panel" aria-labelledby="mesh-live-links-title">
      <header>
        <div>
          <h2 id="mesh-live-links-title">Read-Model Directional Mesh Links</h2>
          <p class="dest-source">Bounded /display/v1/mesh/links telemetry with exact 64-bit unsigned byte counters</p>
        </div>
      </header>
      <div class="dest-table-scroll" role="region" aria-label="Read-model directional mesh links" tabindex="0">
        <table class="dest-table data-table">
          <thead><tr><th scope="col">Direction</th><th scope="col" class="num">Useful payload bytes</th><th scope="col" class="num">Wire bytes</th><th scope="col" class="num">Rate delta</th></tr></thead>
          <tbody>
            ${state.displayMeshLinks.slice(0, 200).map(link => {
              const useful = formatBytesOrUnavailable(link.useful_payload_bytes, 'Useful payload bytes unavailable');
              const wire = formatBytesOrUnavailable(link.wire_bytes, 'Wire bytes unavailable');
              const delta = link.generation_reset ? { text: 'Unavailable', reason: 'Generation reset between samples', valid: false } : wire;
              return `<tr><th scope="row">${html(link.source ?? 'unknown')} → ${html(link.target ?? 'unknown')}</th><td class="num">${renderCell(useful)}</td><td class="num">${renderCell(wire)}</td><td class="num">${renderCell(delta)}</td></tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>
    </section>` : ''}

    <details class="recorded-source disclosure" data-disclosure="mesh-cost-guest-counters">
      <summary>Guest-level Linux interface counters (${guestSummary.rows.length} interfaces, non-loopback aggregate)</summary>
      ${guestSummary.rows.length
        ? `<div class="dest-table-scroll" role="region" aria-label="Guest-level network counters" tabindex="0">
            <table class="dest-table data-table">
              <thead>
                <tr>
                  <th scope="col">Interface (guest-level)</th>
                  <th scope="col" class="num">RX bytes</th>
                  <th scope="col" class="num">TX bytes</th>
                  <th scope="col" class="num">RX drops</th>
                  <th scope="col" class="num">TX drops</th>
                </tr>
              </thead>
              <tbody>
                ${guestSummary.rows.map(iface => `<tr>
                  <th scope="row" class="mono">${html(iface.name)} (guest-level)</th>
                  <td class="mono num">${formatBigIntCount(iface.rxBytes)}</td>
                  <td class="mono num">${formatBigIntCount(iface.txBytes)}</td>
                  <td class="mono num">${formatBigIntCount(iface.rxDrops)}</td>
                  <td class="mono num">${formatBigIntCount(iface.txDrops)}</td>
                </tr>`).join('')}
              </tbody>
            </table>
          </div>`
        : `<p class="fine-print">Unavailable: ${html(guestSummary.reason)}</p>`}
    </details>
  </section>`;
}
