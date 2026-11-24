import { copyHashMarkup, html, rowChevronSvg, specRefsDetails } from './helpers.js';
import { ANALYTICS_FIXTURE } from './analytics-data.js';
import { FLEET_CAPTURE } from './recorded-evidence.js';

/**
 * Workloads & Mesh Topology Destination View (Zone 1 Distributed Transport)
 *
 * @param {Object} state - Application state
 * @returns {string} Rendered HTML string
 */
export function workloadsDestinationView(state) {
  const query = (state?.destinationQuery ?? '').trim().toLowerCase();
  const gapsOnly = Boolean(state?.workloadsGapsOnly);
  const topology = ANALYTICS_FIXTURE?.FLEET_TOPOLOGY ?? {};
  const summary = topology.summary ?? {
    total_nodes: 5120,
    healthy_nodes: 5114,
    stale_nodes: 4,
    active_containment_nodes: 2,
    total_regions: 4,
    total_cells: 40,
    net_throughput_gbps: 4.82,
    wire_expansion_pct: 18.4,
    retry_packets_sec: 142,
    packet_drop_count: 0
  };

  const rawRegions = topology.regions ?? [];
  const cell07 = topology.cell_07 ?? { name: 'Cell 07 (Ingress & Auth Core)', cluster: 'us-east-prod-01', nodes: [] };
  const rawNodes = cell07.nodes ?? [];
  const rawLinks = topology.peer_link_matrix ?? [];

  const nodeOverrides = {
    'node-01': { role: 'API Gateway / Ingress Router', kernel: '6.6.21-kargus-lsm-v2', rss: '22.4 MB', cpu: '0.22%', lsm: 'LSM enforcing', status: 'Healthy', containment: false },
    'node-02': { role: 'Cluster Egress Firewall', kernel: '6.6.21-kargus-lsm-v2', rss: '19.8 MB', cpu: '0.18%', lsm: 'LSM enforcing', status: 'Healthy', containment: false },
    'node-03': { role: 'Auth Core', kernel: '6.6.21-kargus-lsm-v2', rss: '24.8 MB', cpu: '0.28%', lsm: 'LSM enforcing', status: 'Containment active (cgroup.freeze)', containment: true },
    'node-04': { role: 'Ingress Worker', kernel: '6.6.21-kargus-lsm-v2', rss: '18.2 MB', cpu: '0.15%', lsm: 'LSM enforcing', status: 'Healthy', containment: false }
  };

  const hasRegionGap = r => (r.active_containment_nodes ?? 0) > 0 || (r.stale_nodes ?? 0) > 0 || String(r.status ?? '').includes('WARNING') || String(r.status ?? '').includes('DEGRADED');
  const hasNodeGap = n => {
    const ov = nodeOverrides[n.id];
    const isContained = ov?.containment ?? n.containment ?? false;
    const statusText = ov?.status ?? n.status ?? '';
    return isContained || statusText.toLowerCase() !== 'healthy';
  };
  const hasLinkGap = l => l.status?.includes('STALE') || l.status?.includes('CONTAINMENT') || (l.rtt_ms && l.rtt_ms > 50) || (l.drop_count ?? 0) > 0;

  const regions = rawRegions.filter(r => {
    if (gapsOnly && !hasRegionGap(r)) return false;
    if (!query) return true;
    const haystack = [r.region_id, r.name, r.status, `${r.total_nodes}`, `${r.throughput_gbps}`].join(' ').toLowerCase();
    return haystack.includes(query);
  });

  const nodes = rawNodes.filter(n => {
    if (gapsOnly && !hasNodeGap(n)) return false;
    if (!query) return true;
    const ov = nodeOverrides[n.id] || {};
    const haystack = [n.id, n.name, ov.role || n.role, ov.kernel || n.kernel, ov.rss || `${n.rss_mb} MB`, ov.cpu || `${n.cpu_pct}%`, ov.status || n.status, ov.lsm || n.lsm_status].join(' ').toLowerCase();
    return haystack.includes(query);
  });

  const links = rawLinks.filter(l => {
    if (gapsOnly && !hasLinkGap(l)) return false;
    if (!query) return true;
    const haystack = [l.source, l.target, l.status, l.transport, l.cipher, `${l.rtt_ms}`, `${l.throughput_mbps}`].join(' ').toLowerCase();
    return haystack.includes(query);
  });

  const burstRun = FLEET_CAPTURE?.runs?.burst;
  const nominalRun = FLEET_CAPTURE?.runs?.nominal;
  const burstNodes = burstRun?.kernels?.flatMap(k => k.nodes) ?? [];
  const burstTotals = {
    signed: burstNodes.reduce((sum, n) => sum + (n.signed || 0), 0),
    admitted: burstNodes.reduce((sum, n) => sum + (n.admitted || 0), 0),
    gaps: burstNodes.reduce((sum, n) => sum + (n.gaps || 0), 0),
    kernels: burstRun?.kernels?.length ?? 2,
    nodesCount: burstNodes.length || 10
  };

  const nominalNodes = nominalRun?.kernels?.flatMap(k => k.nodes) ?? [];
  const nominalTotals = {
    signed: nominalNodes.reduce((sum, n) => sum + (n.signed || 0), 0),
    admitted: nominalNodes.reduce((sum, n) => sum + (n.admitted || 0), 0),
    gaps: nominalNodes.reduce((sum, n) => sum + (n.gaps || 0), 0)
  };

  const hasActiveFilter = Boolean(query || gapsOnly);

  return `<div class="workloads-destination-root workload-section-flow">
    <header class="workloads-destination-header overview-layout-space-between-flex-start">
      <div class="workload-text">
        <h2 id="workloads-dest-heading" class="workload-heading-22px-ink">
          Fleet &amp; Mesh Topology (Zone 1 Distributed Transport)
        </h2>
        <p class="dest-source overview-description-13px-secondary-text">
          Synthetic fleet example · Modeled topology (no live fleet feed connected)
        </p>
        ${specRefsDetails([
          ['Transport spec', 'WireGuard Noise_IK + mTLS v1.3 Ed25519'],
          ['LSM enforcement hook', 'bpf_lsm_bprm_check_security'],
          ['Separate testbed', `${FLEET_CAPTURE?.scope ?? 'D07/M3'} · 10 logical nodes across 2 Linux kernels`],
        ])}
      </div>
      <div class="workloads-header-actions workload-workloads-header-actions-layout-center-10px">
        <button type="button" class="outline-button workload-layout-center-8px" data-action="OPEN_FLEET_CAPTURE" data-value="burst" aria-label="Explore separate retained fleet captures in D07/M3 testbed">
          <span>Open separate retained fleet</span>
          <span class="workload-panel-2px-6px-accent-surface">D07/M3</span>
        </button>
      </div>
    </header>

    <section aria-label="Modeled fleet telemetry metrics">
      <div class="dest-metrics workload-dest-metrics-text kg-kpi-strip" aria-label="Modeled Fleet &amp; Mesh Topology KPIs">
        <div class="workload-vault-card-layout-column-start">
          <span class="overview-text-secondary-text-12px-2">Modeled nodes</span>
          <strong class="workload-value-700">
            ${Number(summary.total_nodes).toLocaleString('en-US')} <small class="workload-description-14px-secondary-text">nodes</small>
          </strong>
          <small class="overview-description-12px-secondary-text">
            ${Number(summary.healthy_nodes).toLocaleString('en-US')} healthy · ${summary.stale_nodes} stale · ${summary.active_containment_nodes} contained (example)
          </small>
        </div>

        <div class="workload-vault-card-layout-column-start-2">
          <span class="overview-text-secondary-text-12px-2">Modeled throughput</span>
          <strong class="workload-value-700">
            ${summary.net_throughput_gbps} <small class="workload-description-14px-secondary-text">GB/s</small>
          </strong>
          <small class="overview-description-12px-secondary-text-2">
            Example WireGuard Noise_IK + mTLS
          </small>
        </div>

        <div class="workload-vault-card-layout-column-start-2">
          <span class="overview-text-secondary-text-12px-2">Modeled wire expansion</span>
          <strong class="workload-value-700">
            ${summary.wire_expansion_pct}%
          </strong>
          <small class="overview-description-12px-secondary-text-2">
            Example encapsulation overhead
          </small>
        </div>

        <div class="workload-vault-card-layout-column-start">
          <span class="overview-text-secondary-text-12px-2">Modeled delivery</span>
          <strong class="workload-value-700">
            ${summary.retry_packets_sec} <small class="workload-description-14px-secondary-text">retries/s</small>
          </strong>
          <small class="overview-description-12px-secondary-text">
            ${summary.packet_drop_count} modeled drops · Live loss unmeasured
          </small>
        </div>
      </div>
    </section>

    <div class="dest-toolbar workload-dest-toolbar-layout-space-between-center">
      <label class="dest-search workload-dest-search-layout-center-8px">
        <span class="workload-text-secondary-text-12px">Search topology</span>
        <input type="search" data-action="DESTINATION_QUERY" maxlength="128" autocomplete="off" value="${html(state?.destinationQuery ?? '')}" placeholder="Filter by node, role, region, link, status...">
      </label>
      <div class="workload-layout-center-12px">
        <button type="button" class="outline-button kg-filter-pill" data-action="WORKLOADS_GAP_FILTER" aria-pressed="${gapsOnly}">Only nodes with gaps</button>
        ${hasActiveFilter ? '<button type="button" class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Reset filter</button>' : ''}
        <span class="overview-dest-count-text-secondary-text-12px" role="status">
          ${nodes.length} nodes · ${links.length} mesh links visible
        </span>
      </div>
    </div>

    <section class="dest-section regional-hierarchy-section" aria-labelledby="regional-hierarchy-heading">
      <header class="workload-layout-space-between-center">
        <div>
          <h3 id="regional-hierarchy-heading" class="workload-heading-16px-ink">
            Multi-Tier Regional Hierarchy
          </h3>
          <span class="dest-source overview-text-secondary-text-12px-3">
            Spatial telemetry across 4 operational regions (40 total cells)
          </span>
        </div>
      </header>

      ${regions.length === 0 ? `<p class="dest-empty workload-dest-empty-description-secondary-text">No regions match the active filter. <button type="button" data-action="CLEAR_DESTINATION_QUERY" class="outline-button">Reset filter</button></p>` : `
      <div class="regional-grid workload-regional-grid-grid-min-250-14px">
        ${regions.map(r => {
          const isWarning = r.status?.includes('WARNING') || r.active_containment_nodes > 0;
          const isDegraded = r.status?.includes('DEGRADED') || r.stale_nodes > 1;
          const statusBadge = isWarning
            ? '<span class="status-tag status-warn workload-status-warn-badge-d83b01">Containment active</span>'
            : isDegraded
            ? `<span class="status-tag status-warn workload-status-warn-badge-8a6d3b">${r.stale_nodes} stale links</span>`
            : '<span class="status-tag status-good workload-status-good-badge-107c41">Healthy</span>';

          const pctOfMax = Math.min(100, Math.round(((r.throughput_gbps || 0) / 2.5) * 100));

          return `<div class="region-card workload-region-card-layout-column-10px">
            <div class="workload-layout-space-between-flex-start">
              <div>
                <strong class="workload-value-14px-ink">${html(r.name)}</strong>
                <span class="mono workload-fine-print-text-secondary-text-11px">${html(r.region_id)}</span>
              </div>
              <div>${statusBadge}</div>
            </div>

            <div class="workload-grid-1fr-1fr-8px-12px">
              <div>
                <span class="workload-text-secondary-text-11px">Nodes / cells</span>
                <strong class="workload-value-600">${r.total_nodes.toLocaleString('en-US')} <small class="workload-description-secondary-text">(${r.cells_count} cells)</small></strong>
              </div>
              <div>
                <span class="workload-text-secondary-text-11px">Throughput</span>
                <strong class="workload-value-600">${r.throughput_gbps} <small class="workload-description-secondary-text">GB/s</small></strong>
              </div>
              <div>
                <span class="workload-text-secondary-text-11px">Avg RTT</span>
                <strong class="workload-value-600">${r.avg_rtt_ms} <small class="workload-description-secondary-text">ms</small></strong>
              </div>
              <div>
                <span class="workload-text-secondary-text-11px">Wire expansion</span>
                <strong class="workload-value-600">${r.wire_expansion_pct}%</strong>
              </div>
            </div>

            <div>
              <div class="workload-layout-space-between">
                <span>Link saturation</span>
                <span class="workload-text-2">${pctOfMax}% (${r.throughput_gbps} GB/s)</span>
              </div>
              <svg class="link-saturation ${isWarning ? 'warning' : ''}" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
                <rect width="100" height="6" class="link-saturation-track"/>
                <rect width="${pctOfMax}" height="6" class="link-saturation-fill"/>
              </svg>
            </div>

            <div class="workload-layout-space-between-center-2">
              <span>Healthy: ${r.healthy_nodes.toLocaleString('en-US')}</span>
              <span>Stale: ${r.stale_nodes}</span>
              <span>Hold: ${r.active_containment_nodes}</span>
            </div>
          </div>`;
        }).join('')}
      </div>`}
    </section>

    <section class="dest-section cell-inventory-section" aria-labelledby="cell07-inventory-heading">
      <header class="workload-layout-space-between-center">
        <div>
          <h3 id="cell07-inventory-heading" class="workload-heading-16px-ink">
            Cell 07 Node Inventory (${html(cell07.name)})
          </h3>
          <span class="dest-source overview-text-secondary-text-12px-3">
            Cluster: ${html(cell07.cluster)} · Ingress &amp; auth core host infrastructure
          </span>
        </div>
      </header>

      ${nodes.length === 0 ? `<p class="dest-empty workload-dest-empty-description-secondary-text">No nodes match the active filter. <button type="button" data-action="CLEAR_DESTINATION_QUERY" class="outline-button">Reset filter</button></p>` : `
      <div class="dest-table-scroll" role="region" aria-label="Cell 07 Node Inventory Table" tabindex="0">
        <table class="dest-table">
          <caption class="sr-only">Cell 07 Node Inventory: logical nodes with kernel version, memory, CPU, and LSM containment status</caption>
          <thead>
            <tr>
              <th scope="col">Logical node</th>
              <th scope="col">Workload role</th>
              <th scope="col">Linux kernel</th>
              <th scope="col" class="num">Resident memory (RSS)</th>
              <th scope="col" class="num">Host CPU overhead</th>
              <th scope="col">LSM hook state</th>
              <th scope="col">Security status</th>
            </tr>
          </thead>
          <tbody>
            ${nodes.map((node, idx) => {
              const ov = nodeOverrides[node.id];
              const role = ov?.role ?? node.role;
              const kernel = ov?.kernel ?? node.kernel;
              const rss = ov?.rss ?? `${node.rss_mb} MB`;
              const cpu = ov?.cpu ?? `${node.cpu_pct}%`;
              const lsm = ov?.lsm ?? `LSM ${node.lsm_status}`;
              const isContained = ov?.containment ?? node.containment ?? false;
              const statusText = ov?.status ?? (isContained ? 'Containment active (cgroup.freeze)' : (node.status === 'HEALTHY' ? 'Healthy' : node.status));

              const statusBadge = isContained
                ? `<span class="status-tag tag-hold workload-tag-hold-badge-ffffff-3px-7px">Containment active (cgroup.freeze)</span>`
                : (statusText.toLowerCase() === 'healthy'
                  ? `<span class="status-tag status-good workload-status-good-badge-107c41-3px-7px">Healthy</span>`
                  : `<span class="status-tag status-warn workload-status-warn-badge-3px-7px">${html(statusText)}</span>`);

              const fleetNodeId = String((idx % 10) + 1);
              const nodeLink = `<button type="button" class="dest-link" data-action="OPEN_FLEET_CAPTURE" data-value="burst" data-id="${fleetNodeId}"><strong>${html(node.id)}</strong> ${rowChevronSvg()}</button><span class="workload-text-secondary-text-11px-3">${html(node.name)} (example)</span>`;

              return `<tr class="kg-linked-row${isContained ? ' workload-panel' : ''}">
                <th scope="row">${nodeLink}</th>
                <td class="workload-cell-600">${html(role)}</td>
                <td><code class="workload-code-11px">${html(kernel)}</code></td>
                <td class="workload-value-600 num">${html(rss)}</td>
                <td class="workload-value-600 num">${html(cpu)}</td>
                <td><span class="status-tag status-good workload-status-good-badge-107c41-10px">${html(lsm)}</span></td>
                <td>${statusBadge}</td>
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>`}
    </section>

    <section class="dest-section peer-links-section" aria-labelledby="peer-links-heading">
      <header class="workload-layout-space-between-center">
        <div>
          <h3 id="peer-links-heading" class="workload-heading-16px-ink">
            Peer Link Quality Matrix
          </h3>
          <span class="dest-source overview-text-secondary-text-12px-3">
            Zone 1 inter-node &amp; cross-region mesh telemetry
          </span>
        </div>
      </header>

      ${links.length === 0 ? `<p class="dest-empty workload-dest-empty-description-secondary-text">No peer links match the active filter. <button type="button" data-action="CLEAR_DESTINATION_QUERY" class="outline-button">Reset filter</button></p>` : `
      <div class="dest-table-scroll" role="region" aria-label="Peer Link Quality Matrix Table" tabindex="0">
        <table class="dest-table">
          <caption class="sr-only">Peer Link Quality Matrix: modeled latency, encryption cipher, wire expansion, and transport protocol across example mesh links</caption>
          <thead>
            <tr>
              <th scope="col">Mesh link (source → target)</th>
              <th scope="col">Modeled security state</th>
              <th scope="col" class="num">Round-trip time (RTT)</th>
              <th scope="col">Transport protocol</th>
              <th scope="col">Cipher suite</th>
              <th scope="col" class="num">Throughput</th>
              <th scope="col" class="num">Queue &amp; loss</th>
            </tr>
          </thead>
          <tbody>
            ${links.map(link => {
              const isStale = link.status?.includes('STALE') || (link.rtt_ms && link.rtt_ms > 50);
              const isContained = link.status?.includes('CONTAINMENT');
              const isAuthenticated = link.status === 'AUTHENTICATED';
              const rttFormatted = link.rtt_ms < 0.1 ? `${link.rtt_ms.toFixed(2)} ms` : `${link.rtt_ms.toFixed(1)} ms`;

              const statusBadge = isAuthenticated
                ? '<span class="status-tag status-good workload-status-good-badge-107c41-3px-7px">Modeled authenticated</span>'
                : (isStale
                  ? '<span class="status-tag status-warn workload-status-warn-badge-d83b01-3px-7px">Stale (warning)</span>'
                  : (isContained
                    ? '<span class="status-tag tag-hold workload-tag-hold-badge-fff-3px-7px">Containment filtered</span>'
                    : `<span class="status-tag status-warn workload-status-warn-badge-3px-7px">${html(link.status)}</span>`));

              return `<tr ${isStale ? 'class="workload-panel"' : ''}>
                <th scope="row" class="workload-cell-12px">
                  <strong>${html(link.source)}</strong>
                  <span class="workload-text-secondary-text" aria-hidden="true">→</span>
                  <strong>${html(link.target)}</strong>
                </th>
                <td>${statusBadge}</td>
                <td class="link-latency num ${isStale ? 'warning' : ''}">
                  ${rttFormatted}
                </td>
                <td class="overview-cell-12px">${html(link.transport)}</td>
                <td><code class="workload-code-11px">${html(link.cipher || 'ChaCha20-Poly1305')}</code></td>
                <td class="workload-value-600 num">${link.throughput_mbps} <small class="workload-description-secondary-text">Mbps</small></td>
                <td class="workload-cell-12px-2 num">
                  ${link.queue_depth ?? 0} queued · ${link.drop_count ?? 0} drops
                </td>
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>`}
    </section>

    <section class="dest-section fleet-recorded-card" aria-labelledby="fleet-recorded-heading">
      <header class="workload-layout-space-between-flex-start-2">
        <div>
          <h3 id="fleet-recorded-heading" class="workload-heading-15px-ink">
            Separate Retained Verification Evidence · Multi-Node Testbed
          </h3>
          <span class="dest-source overview-text-secondary-text-12px-3">
            Separate pinned ${html(FLEET_CAPTURE?.scope ?? 'D07/M3')} run · 10 logical nodes across 2 Linux kernels (distinct from synthetic scenario above)
          </span>
        </div>
        <div class="workload-layout-8px">
          <button type="button" class="outline-button" data-action="OPEN_FLEET_CAPTURE" data-value="burst" aria-label="Open burst capture with 106 delivery gaps">
            Inspect Burst Capture (${burstTotals.gaps} gaps)
          </button>
          <button type="button" class="outline-button" data-action="OPEN_FLEET_CAPTURE" data-value="nominal" aria-label="Open nominal capture with 0 delivery gaps">
            Inspect Nominal Capture (0 gaps)
          </button>
        </div>
      </header>

      <div class="dest-metrics kg-kpi-strip">
        <div class="workload-vault-card-layout-column-start-2">
          <span class="workload-text-secondary-text-11px-4">Burst stress run</span>
          <strong class="workload-value-16px">
            ${burstTotals.admitted.toLocaleString('en-US')} / ${burstTotals.signed.toLocaleString('en-US')} receipts
          </strong>
          <small class="workload-description-11px-d83b01">
            ${burstTotals.gaps} missing assessor receipts (packet loss under burst)
          </small>
        </div>

        <div class="workload-vault-card-layout-column-start-2">
          <span class="workload-text-secondary-text-11px-4">Nominal baseline run</span>
          <strong class="workload-value-16px">
            ${nominalTotals.admitted} / ${nominalTotals.signed} receipts
          </strong>
          <small class="workload-description-11px-107c41">
            0 missing receipts (100% reliable transport)
          </small>
        </div>

        <div class="workload-vault-card-layout-column-start-2">
          <span class="workload-text-secondary-text-11px-4">Cryptographic proof</span>
          ${copyHashMarkup(FLEET_CAPTURE?.verificationSha256, { prefix: 'SHA-256: ', label: 'D07/M3 fleet verification SHA-256' })}
          <small class="workload-description-11px-secondary-text">
            Tamper-evident DSSE verification
          </small>
        </div>
      </div>
    </section>
  </div>`;
}
