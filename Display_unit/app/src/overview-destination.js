import { html, kargusMeter, rowChevronSvg, specRefsDetails } from './helpers.js';
import { ANALYTICS_FIXTURE } from './analytics-data.js';
import { RECORDED_EVIDENCE, FLEET_CAPTURE, OBSERVATION_CAPTURE, ACTUATION_CAPTURE } from './recorded-evidence.js';
import { observedAnalytics, runTotals } from './observed-analytics.js';
import { formatNsAsMs, parseUnsigned64 } from './telemetry-contract.js';

/**
 * Calculates delivery totals from a FLEET_CAPTURE run structure.
 * @param {Object} run - Capture run object
 * @returns {{gaps: number, receipts: number, signed: number, nodes: number}}
 */
function deliveryTotals(run) {
  if (!run || !Array.isArray(run.kernels)) {
    return { gaps: 212, receipts: 1308, signed: 1520, nodes: 10 };
  }
  const nodes = run.kernels.flatMap(kernel => kernel.nodes || []);
  return {
    gaps: nodes.reduce((sum, node) => sum + (node.gaps || 0), 0),
    receipts: nodes.reduce((sum, node) => sum + (node.admitted || 0), 0),
    signed: nodes.reduce((sum, node) => sum + (node.signed || 0), 0),
    nodes: nodes.length || 10,
  };
}

/**
 * Overview Destination View (Executive SOC Command Center & Global Security Posture)
 *
 * @param {Object} state - Application state
 * @returns {string} Rendered HTML string
 */
function overviewExampleView(state = {}) {
  const query = (state?.destinationQuery ?? '').trim().toLowerCase();

  const fleetSummary = ANALYTICS_FIXTURE?.FLEET_TOPOLOGY?.summary ?? {
    total_nodes: 5120,
    healthy_nodes: 5114,
    stale_nodes: 4,
    active_containment_nodes: 2,
    packet_drop_count: 0,
  };

  const incident = ANALYTICS_FIXTURE?.ZONE2_THREAT_REASONING?.incident ?? {
    incident_id: 'INC-2048',
    severity: 'HIGH',
    target_cgroup: 'auth-service-prod-8f2',
    status: 'ACTIVE_CONTAINED',
  };

  const driftSummary = ANALYTICS_FIXTURE?.ZONE3_DECLARATIVE_POLICY?.drift_ledger?.summary ?? {
    total_resources_tracked: 24,
    total_drifts_detected: 3,
  };

  const ringBuffer = ANALYTICS_FIXTURE?.ZONE0_KERNEL_PMU?.ring_buffer ?? {
    fill_watermark_pct: 14.2,
    zero_syscall_consume_rate_pct: 98.4,
  };

  const latencyWaterfall = ANALYTICS_FIXTURE?.SLA_INFRASTRUCTURE_HEALTH?.latency_waterfall ?? {
    total_measured_latency_ms: 6.98,
    budget_max_ms: 10.0,
    budget_headroom_pct: 30.2,
  };

  const auditSummary = ANALYTICS_FIXTURE?.CRYPTOGRAPHIC_PROVENANCE?.audit_summary ?? {
    total_verified_envelopes: 1482910,
    integrity_verdict: '100% CRYPTOGRAPHICALLY TAMPER-EVIDENT (ZERO MUTATIONS)',
  };

  const burstTotals = deliveryTotals(FLEET_CAPTURE?.runs?.burst);
  const actuationMs = formatNsAsMs(ACTUATION_CAPTURE?.spanNs ?? '3793232', 2);
  const nativeCases = RECORDED_EVIDENCE?.cases ?? [];

  const rawEvents = ANALYTICS_FIXTURE?.ZONE1_INGESTION?.active_syscall_stream ?? [];
  const allInterceptions = [
    {
      id: 'evt-001',
      time: rawEvents[0]?.temporal_coordinates?.t_e_formatted ?? '17:42:10.104820',
      process: 'miner.elf',
      pid: 4892,
      syscall: 'bpf_lsm_socket_connect',
      action: 'Blocked',
      actionClass: 'tag-failed',
      outcome: 'Strict egress drop: unapproved mining pool IP 198.51.100.180',
      envelope: rawEvents[0]?.envelope_id ?? 'dsse-evt-node03-104820',
    },
    {
      id: 'evt-002',
      time: rawEvents[1]?.temporal_coordinates?.t_e_formatted ?? '17:42:10.098412',
      process: 'miner.elf',
      pid: 4892,
      syscall: 'bpf_lsm_bprm_check_security',
      action: 'Auto-freeze',
      actionClass: 'tag-hold',
      outcome: 'Target contained in cgroup /sys/fs/cgroup/auth-service-prod-8f2.scope (0 collateral)',
      envelope: rawEvents[1]?.envelope_id ?? 'dsse-evt-node03-098412',
    },
    {
      id: 'evt-003',
      time: rawEvents[2]?.temporal_coordinates?.t_e_formatted ?? '17:42:09.982140',
      process: 'sh',
      pid: 4890,
      syscall: 'bpf_lsm_bprm_check_security',
      action: 'Blocked',
      actionClass: 'tag-failed',
      outcome: 'Unauthorized shell escape fork intercepted in container namespace',
      envelope: rawEvents[2]?.envelope_id ?? 'dsse-evt-node03-082140',
    },
    {
      id: 'evt-004',
      time: rawEvents[3]?.temporal_coordinates?.t_e_formatted ?? '17:42:09.940500',
      process: 'nginx',
      pid: 2048,
      syscall: 'bpf_lsm_file_open',
      action: 'Pass',
      actionClass: 'tag-good',
      outcome: 'Modeled event logged: sensitive credential file read in synthetic trace',
      envelope: rawEvents[3]?.envelope_id ?? 'dsse-evt-node03-064050',
    },
    {
      id: 'evt-005',
      time: rawEvents[4]?.temporal_coordinates?.t_e_formatted ?? '17:42:09.810200',
      process: 'nginx',
      pid: 2048,
      syscall: 'bpf_lsm_socket_connect',
      action: 'Pass',
      actionClass: 'tag-good',
      outcome: 'Modeled TLS ingress connection on allowed port 443',
      envelope: rawEvents[4]?.envelope_id ?? 'dsse-evt-node03-051020',
    },
  ];

  const filteredInterceptions = query
    ? allInterceptions.filter(item =>
        [item.time, item.process, String(item.pid), item.syscall, item.action, item.outcome, item.envelope]
          .join(' ')
          .toLowerCase()
          .includes(query)
      )
    : allInterceptions;

  return `<div class="overview-destination-root overview-section-flow">
    <p class="overview-source-nav"><a class="ana-entry" href="#/overview">Back to analyst Overview</a></p>

    <header class="overview-hero-header">
      <div class="overview-layout-space-between-flex-start">
        <div class="overview-text">
          <div class="overview-layout-center-10px">
            <span class="status-tag tag-good overview-tag-good-badge-11px-3px-8px">
              SYNTHETIC SCENARIO
            </span>
            <span class="dest-source overview-text-secondary-text-11px">
              Zones 0 to 3 closed-loop autonomic defense
            </span>
          </div>
          <h2 id="overview-heading" class="overview-heading-22px-ink">
            Executive SOC Command Center &amp; Global Security Posture
          </h2>
          <p class="dest-source overview-description-13px-secondary-text">
            Modeled security posture across 5,120 nodes (synthetic scenario, no live feed connected)
          </p>
          ${specRefsDetails([
            ['Scenario scope', 'Modeled 5,120-node multi-region topology'],
            ['Zones covered', 'Zone 0 kernel · Zone 1 ingestion · Zone 2 DAG · Zone 3 PEP'],
            ['Retained cross-checks', `${RECORDED_EVIDENCE?.scope ?? 'D26/M1'} · ${FLEET_CAPTURE?.scope ?? 'D07/M3'} · ${ACTUATION_CAPTURE?.scope ?? 'D17/M1'}`],
          ])}
        </div>
      </div>
    </header>

    <section class="executive-kpis-container" aria-label="Executive Security Posture KPIs">
      <div class="dest-metrics overview-metrics-grid kg-kpi-strip" aria-label="Top Executive Security KPIs">
        <button type="button" class="overview-metric-button" data-action="DESTINATION" data-value="workloads" aria-label="Fleet posture: 5,120 nodes. 5,114 healthy, 2 active containment, 0 packet drops. Click to inspect workloads.">
          <div class="overview-layout-space-between-center">
            <span class="overview-text-secondary-text-12px-2">Fleet posture</span>
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">5,114 healthy</span>
          </div>
          <strong class="overview-value-700">
            ${fleetSummary.total_nodes.toLocaleString('en-US')} <small class="overview-description-13px-secondary-text-2">nodes</small>
          </strong>
          <small class="overview-description-12px-secondary-text">
            ${fleetSummary.healthy_nodes.toLocaleString('en-US')} healthy · ${fleetSummary.active_containment_nodes} contained · ${fleetSummary.packet_drop_count} drops
          </small>
          ${kargusMeter({ value: fleetSummary.healthy_nodes, max: fleetSummary.total_nodes, budget: fleetSummary.total_nodes, variant: 'strip', label: 'Modeled healthy fleet share' })}
        </button>

        <button type="button" class="overview-metric-button" data-action="DESTINATION" data-value="assessments" aria-label="Active threat: INC-2048. High severity, auth-service-prod-8f2 frozen, 0 collateral. Click to inspect assessments.">
          <div class="overview-layout-space-between-center">
            <span class="overview-text-secondary-text-12px-2">Active threat</span>
            <span class="status-tag tag-failed overview-tag-failed-badge-danger-10px">${html(incident.severity)}</span>
          </div>
          <strong class="overview-value-danger-700">
            ${html(incident.incident_id)}
          </strong>
          <small class="overview-description-12px-secondary-text-2">
            ${html(incident.target_cgroup)} frozen · 0 collateral
          </small>
          ${kargusMeter({ value: 100, max: 100, variant: 'strip', label: 'Containment isolation coverage' })}
        </button>

        <button type="button" class="overview-metric-button" data-action="WORKSPACE" data-value="policy" aria-label="Policy drift: 3 drifts detected. 2 manual actions required, 1 auto-contained. Click to inspect policy workspace.">
          <div class="overview-layout-space-between-center">
            <span class="overview-text-secondary-text-12px-2">Policy drift</span>
            <span class="status-tag tag-warning overview-tag-warning-badge-warning-10px">3 drifts</span>
          </div>
          <strong class="overview-value-700">
            ${driftSummary.drifted_resources ?? driftSummary.total_drifts_detected ?? 3} <small class="overview-description-13px-secondary-text-2">drifts detected</small>
          </strong>
          <small class="overview-description-12px-secondary-text-2">
            2 manual actions required · 1 auto-contained
          </small>
          ${kargusMeter({ value: driftSummary.drifted_resources ?? 3, max: driftSummary.total_resources_tracked ?? 24, variant: 'strip', label: 'Modeled policy drift share' })}
        </button>

        <button type="button" class="overview-metric-button" data-action="WORKSPACE" data-value="kernel" aria-label="In-kernel eBPF: 4/4 LSM hooks active. 14.2% ringbuf fill, 98.4% zero-syscall drains. Click to inspect kernel workspace.">
          <div class="overview-layout-space-between-center">
            <span class="overview-text-secondary-text-12px-2">In-kernel eBPF</span>
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">Enforcing</span>
          </div>
          <strong class="overview-value-700">
            4/4 <small class="overview-description-13px-secondary-text-2">LSM hooks active</small>
          </strong>
          <small class="overview-description-12px-secondary-text">
            ${ringBuffer.fill_watermark_pct}% ringbuf fill · ${ringBuffer.zero_syscall_consume_rate_pct}% zero-syscall
          </small>
          ${kargusMeter({ value: ringBuffer.fill_watermark_pct, max: 100, budget: 75, variant: 'strip', label: 'Modeled ring buffer fill watermark' })}
        </button>

        <button type="button" class="overview-metric-button" data-action="DESTINATION" data-value="coverage" aria-label="Datapath SLA: 6.98 ms end-to-end latency. Within 10.0 ms budget, 30.2% headroom. Click to inspect coverage.">
          <div class="overview-layout-space-between-center">
            <span class="overview-text-secondary-text-12px-2">Datapath SLA</span>
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">${latencyWaterfall.budget_headroom_pct}% headroom</span>
          </div>
          <strong class="overview-value-700">
            ${latencyWaterfall.total_measured_latency_ms.toFixed(2)} <small class="overview-description-13px-secondary-text-2">ms latency</small>
          </strong>
          <small class="overview-description-12px-secondary-text">
            Within ${latencyWaterfall.budget_max_ms.toFixed(1)} ms budget · ${latencyWaterfall.budget_headroom_pct}% headroom
          </small>
          ${kargusMeter({ value: latencyWaterfall.total_measured_latency_ms, max: latencyWaterfall.budget_max_ms, budget: latencyWaterfall.budget_max_ms, budgetLabel: `${latencyWaterfall.budget_max_ms.toFixed(1)} ms`, variant: 'strip', label: 'Modeled latency against 10 ms budget' })}
        </button>

        <button type="button" class="overview-metric-button" data-action="DESTINATION" data-value="evidence" aria-label="Cryptographic provenance: 1,482,910 modeled DSSE envelopes. Click to inspect evidence ledger.">
          <div class="overview-layout-space-between-center">
            <span class="overview-text-secondary-text-12px-2">Cryptographic provenance</span>
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">Fixture verdicts</span>
          </div>
          <strong class="overview-value-700">
            ${auditSummary.total_verified_envelopes.toLocaleString('en-US')} <small class="overview-description-13px-secondary-text-2">modeled</small>
          </strong>
          <small class="overview-description-12px-secondary-text-2">
            Modeled DSSE envelopes (fixture example · unverified)
          </small>
          ${kargusMeter({ value: 100, max: 100, variant: 'strip', label: 'Fixture envelope formatting check' })}
        </button>
      </div>
    </section>

    <section class="dest-section command-jump-section" aria-labelledby="jump-cards-heading">
      <header class="overview-text-2">
        <h3 id="jump-cards-heading" class="overview-heading-17px-ink">
          Modeled Workspace Consoles (Synthetic Example)
        </h3>
        <span class="dest-source overview-text-secondary-text-12px-3">
          Navigation to modeled zero-trust operational consoles and analytic planes
        </span>
      </header>

      <div class="jump-cards-grid overview-jump-cards-grid-grid-min-320-14px">
        <button type="button" class="jump-card-btn overview-jump-card-btn-layout-column-start kg-linked-row" data-action="DESTINATION" data-value="workloads" aria-label="Open Fleet and Mesh Topology. Inspect modeled 5,120 nodes across 4 regions.">
          <div class="overview-layout-space-between-center-2">
            <span class="overview-text-accent-11px">Zone 1 · Modeled transport</span>
            ${rowChevronSvg()}
          </div>
          <strong class="overview-value-16px-ink">Fleet &amp; Mesh Topology</strong>
          <p class="overview-description-12px-secondary-text-3">
            Modeled spatial scenario across 5,120 synthetic nodes, 4 regions (US-East, US-West, EU-West, AP-South), and WireGuard Noise_IK link examples.
          </p>
          <div class="overview-layout-center-8px">
            <span class="status-tag overview-tag-good-badge-10px-2px-6px">40 cells · 4.82 GB/s (model)</span>
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">0 drops (model)</span>
          </div>
        </button>

        <button type="button" class="jump-card-btn overview-jump-card-btn-layout-column-start kg-linked-row" data-action="DESTINATION" data-value="assessments" aria-label="Open Causal Threat DAG and SCM. Analyze modeled incident INC-2048.">
          <div class="overview-layout-space-between-center-2">
            <span class="overview-text-accent-11px">Zone 2 · Modeled threat reasoning</span>
            ${rowChevronSvg()}
          </div>
          <strong class="overview-value-16px-ink">Causal Threat DAG &amp; SCM</strong>
          <p class="overview-description-12px-secondary-text-3">
            Modeled Kahn process lineage DAG (G_π), counterfactual Structural Causal Model (SCM) blast-radius bounds, and MITRE ATT&amp;CK mappings.
          </p>
          <div class="overview-layout-center-8px">
            <span class="status-tag tag-failed overview-tag-failed-badge-danger-10px">INC-2048</span>
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">0 collateral (model)</span>
          </div>
        </button>

        <button type="button" class="jump-card-btn overview-jump-card-btn-layout-column-start kg-linked-row" data-action="WORKSPACE" data-value="kernel" aria-label="Open In-Kernel Sensors and Ringbuf. Inspect BPF LSM hooks.">
          <div class="overview-layout-space-between-center-2">
            <span class="overview-text-accent-11px">Zone 0 · Modeled datapath</span>
            ${rowChevronSvg()}
          </div>
          <strong class="overview-value-16px-ink">In-Kernel Sensors &amp; Ringbuf</strong>
          <p class="overview-description-12px-secondary-text-3">
            Modeled telemetry from 4 BPF LSM hooks, ring buffer watermarks (14.2% fill), 98.4% zero-syscall drains, and hardware PMU counter examples.
          </p>
          <div class="overview-layout-center-8px">
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">4/4 hooks (model)</span>
            <span class="status-tag overview-tag-good-badge-10px-2px-6px">98.4% zero-syscall (model)</span>
          </div>
        </button>

        <button type="button" class="jump-card-btn overview-jump-card-btn-layout-column-start kg-linked-row" data-action="WORKSPACE" data-value="policy" aria-label="Open Declarative Policy and Drift. Inspect modeled GitOps reconciliation.">
          <div class="overview-layout-space-between-center-2">
            <span class="overview-text-accent-11px">Zone 3A · Modeled reconciliation</span>
            ${rowChevronSvg()}
          </div>
          <strong class="overview-value-16px-ink">Declarative Policy &amp; Drift</strong>
          <p class="overview-description-12px-secondary-text-3">
            Modeled side-by-side reconciliation of declarative GitOps SecurityPolicy vs example eBPF map state and capability vault examples.
          </p>
          <div class="overview-layout-center-8px">
            <span class="status-tag tag-warning overview-tag-warning-badge-warning-10px">3 drifts (example)</span>
            <span class="status-tag overview-tag-good-badge-10px-2px-6px">Rev 4f9a12</span>
          </div>
        </button>

        <button type="button" class="jump-card-btn overview-jump-card-btn-layout-column-start kg-linked-row" data-action="DESTINATION" data-value="decisions" aria-label="Open Target PEP Admission. Inspect 5-stage Phi_admit checklist.">
          <div class="overview-layout-space-between-center-2">
            <span class="overview-text-accent-11px">Zone 3B · Modeled enforcement</span>
            ${rowChevronSvg()}
          </div>
          <strong class="overview-value-16px-ink">Target PEP Admission</strong>
          <p class="overview-description-12px-secondary-text-3">
            Modeled 5-stage Φ_admit admission checklist (121.7 µs example), synthetic containment examples, and bystander heartbeat examples.
          </p>
          <div class="overview-layout-center-8px">
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">5-stage Φ_admit</span>
            <span class="status-tag overview-tag-good-badge-10px-2px-6px">121.7 µs (model)</span>
          </div>
        </button>

        <button type="button" class="jump-card-btn overview-jump-card-btn-layout-column-start kg-linked-row" data-action="DESTINATION" data-value="evidence" aria-label="Open Cryptographic Evidence Ledger. Inspect modeled DSSE envelopes.">
          <div class="overview-layout-space-between-center-2">
            <span class="overview-text-accent-11px">Zones 1 to 3 · Modeled provenance</span>
            ${rowChevronSvg()}
          </div>
          <strong class="overview-value-16px-ink">Cryptographic Evidence Ledger</strong>
          <p class="overview-description-12px-secondary-text-3">
            Synthetic example of in-toto Statement v0.1 DSSE envelopes, Ed25519 signature fields, and BLAKE3 digest structure (unverified).
          </p>
          <div class="overview-layout-center-8px">
            <span class="status-tag tag-good overview-tag-good-badge-10px-2px-6px">Modeled provenance</span>
            <span class="status-tag overview-tag-good-badge-10px-2px-6px">Ed25519 + BLAKE3</span>
          </div>
        </button>
      </div>
    </section>

    <section class="dest-section soc-feed-section" aria-labelledby="soc-feed-heading">
      <header class="overview-layout-space-between-center-3">
        <div>
          <h3 id="soc-feed-heading" class="overview-heading-17px-ink">
            Synthetic Operations Feed · Modeled In-Kernel Interceptions
          </h3>
          <span class="dest-source overview-text-secondary-text-12px-3">
            Modeled kernel hook evaluations, process lineage attribution, and target containment examples (no live feed connected)
          </span>
        </div>
        <span class="dest-count overview-dest-count-text-secondary-text-12px" role="status">
          Showing ${filteredInterceptions.length} of ${allInterceptions.length} modeled interception events
        </span>
      </header>

      ${filteredInterceptions.length === 0 ? `
        <p class="dest-empty">No modeled interception events match this filter. <button type="button" class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Reset filter</button></p>
      ` : `
      <div class="dest-table-scroll" role="region" aria-label="Modeled in-kernel interceptions" tabindex="0">
        <table class="dest-table">
          <caption class="sr-only">Modeled in-kernel interceptions with microsecond timestamps</caption>
          <thead>
            <tr>
              <th scope="col">Timestamp (UTC)</th>
              <th scope="col">Process</th>
              <th scope="col" class="num">PID</th>
              <th scope="col">Intercepted syscall</th>
              <th scope="col">Action taken</th>
              <th scope="col">Target outcome</th>
              <th scope="col">DSSE envelope</th>
            </tr>
          </thead>
          <tbody>
            ${filteredInterceptions.map(evt => `<tr class="kg-linked-row">
              <th scope="row" class="mono overview-cell-600">
                ${html(evt.time)}
              </th>
              <td class="overview-cell">
                <strong>${html(evt.process)}</strong>
              </td>
              <td class="mono num">
                ${evt.pid}
              </td>
              <td>
                <code class="mono overview-code-11px">
                  ${html(evt.syscall)}
                </code>
              </td>
              <td>
                <span class="status-tag overview-event-status ${html(evt.actionClass)} ${evt.action === 'Blocked' ? 'tag-failed' : evt.action === 'Auto-freeze' ? 'tag-warning' : ''}">
                  ${html(evt.action)}
                </span>
              </td>
              <td class="overview-cell-12px">
                ${html(evt.outcome)}
              </td>
              <td class="mono overview-cell-11px">
                <button type="button" class="dest-link" data-action="DESTINATION" data-value="evidence" aria-label="Inspect envelope ${html(evt.envelope)}">
                  ${html(evt.envelope)} ${rowChevronSvg()}
                </button>
              </td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>`}
    </section>

    <section class="dest-section retained-investigations-section" aria-labelledby="retained-investigations-heading">
      <header class="overview-text-2">
        <h3 id="retained-investigations-heading" class="overview-heading-17px-ink">
          Separate Retained Linux Investigations
        </h3>
        <span class="dest-source overview-text-secondary-text-12px-3">
          Pinned forensic captures below are distinct from the 5,120-node synthetic scenario above
        </span>
      </header>

      <div class="dest-metrics overview-dest-metrics-grid-min-220-12px kg-kpi-strip" aria-label="Retained investigation scope">
        <button type="button" class="overview-metric-button" data-action="DESTINATION" data-value="decisions" aria-label="Recorded target decisions: ${nativeCases.length} native cases. Click to inspect decisions.">
          <span class="overview-text-secondary-text-12px-4">Recorded target decisions</span>
          <strong class="overview-value-700-2">${nativeCases.length}</strong>
          <small class="overview-text-secondary-text-12px-3">${html(RECORDED_EVIDENCE?.scope ?? 'D26/M1')} · Native cases</small>
        </button>

        <button type="button" class="overview-metric-button" data-action="DESTINATION" data-value="workloads" aria-label="Recorded logical nodes: ${burstTotals.nodes} nodes across 2 Linux kernels. Click to inspect workloads.">
          <span class="overview-text-secondary-text-12px-4">Recorded logical nodes</span>
          <strong class="overview-value-700-2">${burstTotals.nodes}</strong>
          <small class="overview-text-secondary-text-12px-3">${FLEET_CAPTURE?.runs?.burst?.kernels?.length ?? 2} Linux kernels · ${html(FLEET_CAPTURE?.scope ?? 'D07/M3')}</small>
        </button>

        <button type="button" class="overview-metric-button" data-action="OPEN_FLEET_CAPTURE" data-value="burst" aria-label="Missing assessor receipts: ${burstTotals.gaps} gaps out of ${burstTotals.signed} signed records. Click to open burst capture.">
          <span class="overview-text-secondary-text-12px-4">Missing assessor receipts</span>
          <strong class="overview-value-700-2">${burstTotals.gaps}</strong>
          <small class="overview-dest-count-text-secondary-text-12px">${burstTotals.signed} signed records · Burst capture</small>
        </button>

        <button type="button" class="overview-metric-button" data-action="SHOW_ACTUATION" aria-label="Target actuation latency: ${actuationMs} ms against 2.0 ms budget. Click to show actuation trace.">
          <span class="overview-text-secondary-text-12px-4">Target actuation latency</span>
          <strong class="overview-value-700-2">${actuationMs} ms</strong>
          <small class="overview-text-secondary-text-12px-3">${html(ACTUATION_CAPTURE?.scope ?? 'D26/M1')} · 2.0 ms stage budget</small>
        </button>
      </div>

      <div class="retained-actions-bar">
        <span class="overview-text-secondary-text-12px-5">Direct case inspection:</span>
        <button type="button" class="outline-button dest-link overview-dest-link-control-6px-12px-11px" data-action="OPEN_NATIVE_CASE" data-index="0" data-value="audit" aria-label="Inspect Native Case 0: Presenter mismatch">
          Presenter Mismatch (Case 0) ${rowChevronSvg()}
        </button>
        <button type="button" class="outline-button dest-link overview-dest-link-control-6px-12px-11px" data-action="OPEN_NATIVE_CASE" data-index="1" data-value="decision" aria-label="Inspect Native Case 1: Containment and thaw recovery">
          Containment &amp; Thaw Recovery (Case 1) ${rowChevronSvg()}
        </button>
        <button type="button" class="outline-button dest-link overview-dest-link-control-6px-12px-11px" data-action="OPEN_FLEET_CAPTURE" data-value="burst" aria-label="Inspect D07/M3 burst delivery verification">
          D07/M3 Burst Delivery Verification ${rowChevronSvg()}
        </button>
        <a class="outline-button dest-link overview-dest-link-control-6px-12px-11px" href="#/decisions/example" aria-label="Inspect the synthetic Phi_admit target gate">
          Φ<sub>admit</sub> Pre-Actuation Target Gate Example ${rowChevronSvg()}
        </a>
      </div>
    </section>
  </div>`;
}

export function overviewDestinationView(state = {}, survey = null) {
  if(state.overviewMode === 'example') return overviewExampleView(state);
  const run = FLEET_CAPTURE.runs.burst;
  const nodes = run.kernels.flatMap(kernel => kernel.nodes);
  const totals = runTotals(run);
  const counts = new Intl.NumberFormat('en-US');
  const percent = new Intl.NumberFormat('en-US',{style:'percent',maximumFractionDigits:1});
  const gapNodes = nodes.filter(node => node.gaps > 0).length;
  const actuationNs = parseUnsigned64(ACTUATION_CAPTURE.spanNs, { allowSafeNumber: true }) ?? 0n;
  const budgetNs = parseUnsigned64(ACTUATION_CAPTURE.budgetNs, { allowSafeNumber: true }) ?? 0n;
  const actuationMsNum = Number(actuationNs) / 1e6;
  const budgetMsNum = Number(budgetNs) / 1e6;
  const queue = [
    {
      title:'Burst delivery gaps', status:totals.gaps > 0 ? 'Missing receipts' : 'Receipts complete',
      tone:totals.gaps > 0 ? 'warn' : 'good',
      finding:`${counts.format(totals.gaps)} of ${counts.format(totals.signed)} signed records lack an assessor admission receipt.`,
      scope:FLEET_CAPTURE.scope, runId:run.runId, action:'OPEN_FLEET_CAPTURE', value:'burst',
    },
    ...RECORDED_EVIDENCE.cases.map((record,index) => {
      const refused = record.outcome === 'REJECTED_PRESENTER_MISMATCH';
      const unfrozen = record.observation.kind === 'SAMPLED_UNFROZEN';
      const recovered = record.observation.kind === 'FREEZE_AND_SAME_INCARNATION_THAW';
      return {
        title:refused ? 'Presenter mismatch' : 'Target containment',
        status:refused ? 'Refused' : recovered ? 'Recovered' : 'Effect unconfirmed',
        tone:recovered ? 'good' : 'warn',
        finding:refused ? `Target admission refused the presenter.${unfrozen ? ' The target was sampled unfrozen.' : ''}`
          : recovered ? 'An independent observation confirmed freeze and same-process thaw.'
          : 'The retained source does not establish recovery.',
        scope:RECORDED_EVIDENCE.scope, runId:record.runId, action:'OPEN_NATIVE_CASE',
        value:refused ? 'audit' : 'impact', index,
      };
    }),
  ];
  const query = (state.destinationQuery ?? '').trim().toLowerCase();
  const findings = queue.filter(row =>
    [row.title,row.status,row.finding,row.scope,row.runId].some(value => value.toLowerCase().includes(query)));
  return `<div class="overview-destination-root analyst-overview">
    <div class="analyst-overview-grid">
      <section class="analyst-snapshot" aria-labelledby="analyst-snapshot-title">
        <header><div><h2 id="analyst-snapshot-title">Capture summary</h2><p class="dest-source">Retained Linux runs</p></div>
          <button class="dest-link" data-action="SHOW_ACTUATION">Inspect actuation timing ${rowChevronSvg()}</button></header>
        <dl class="kg-kpi-strip">
          <div>
            <dt>Native hook coverage</dt><dd>${OBSERVATION_CAPTURE.nodes.length} nodes</dd>
            <small>D06/M3 · per-node kernel observations, signed records and assessor matches</small>
            <a class="data-link" href="#/delivery/burst/${state.fleetNode ?? 1}">Open recorded node data ${rowChevronSvg()}</a>
          </div>
          <div>
            <dt>Burst receipt completeness</dt><dd>${totals.signed ? percent.format(totals.admitted / totals.signed) : 'Unavailable'}</dd>
            <small>${counts.format(totals.admitted)} admitted / ${counts.format(totals.signed)} signed · ${html(FLEET_CAPTURE.scope)}</small>
            ${totals.signed ? kargusMeter({ value: totals.admitted, max: totals.signed, budget: totals.signed, label: 'Signed records matched to assessor receipts', variant: 'strip' }) : ''}
          </div>
          <div>
            <dt>Nodes with receipt gaps</dt><dd>${gapNodes} / ${nodes.length}</dd>
            <small>Burst run · ${run.kernels.length} Linux kernels</small>
            ${kargusMeter({ value: nodes.length - gapNodes, max: nodes.length, budget: nodes.length, label: 'Nodes without receipt gaps', variant: 'strip' })}
          </div>
          <div>
            <dt>Target actuation sample</dt><dd>${html(formatNsAsMs(ACTUATION_CAPTURE.spanNs, 2))} ms</dd>
            <small>${actuationNs > budgetNs ? 'Over ' : 'Within '}${html(formatNsAsMs(ACTUATION_CAPTURE.budgetNs, 0))} ms stage budget · ${html(ACTUATION_CAPTURE.scope)}</small>
            ${kargusMeter({ value: actuationMsNum, max: Math.max(5, actuationMsNum), budget: budgetMsNum, budgetLabel: `${formatNsAsMs(ACTUATION_CAPTURE.budgetNs, 0)} ms budget`, label: 'Target actuation sample against stage budget', variant: 'strip' })}
          </div>
        </dl>
      </section>
      <section class="dest-section analyst-triage" aria-labelledby="analyst-triage-title">
        <header><div><h2 id="analyst-triage-title">Investigations</h2><p class="dest-source">Retained Linux evidence</p></div></header>
        <div class="dest-toolbar">
          <label class="dest-search" for="analyst-query">Filter investigations <input id="analyst-query" type="search" data-action="DESTINATION_QUERY" value="${html(state.destinationQuery)}" maxlength="128" autocomplete="off" placeholder="Finding, status or run ID"></label>
          ${query ? '<button class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Reset filter</button>' : ''}
        </div>
        <p class="dest-count" role="status">${findings.length} of ${queue.length} findings</p>
        ${findings.length ? `<div class="dest-table-scroll" role="region" aria-label="Retained investigation queue" tabindex="0">
          <table class="dest-table analyst-findings"><caption class="sr-only">Retained findings and their evidence sources</caption>
          <thead><tr><th scope="col">Finding</th><th scope="col">Status</th><th scope="col">Source</th></tr></thead>
          <tbody>${findings.map(row => `<tr class="kg-linked-row">
            <th scope="row"><button class="dest-link" data-action="${row.action}" data-value="${row.value}"${row.index === undefined ? '' : ` data-index="${row.index}"`}>${html(row.title)} ${rowChevronSvg()}</button><span class="finding-context">${html(row.finding)}</span></th>
            <td><span class="status-tag status-${row.tone}">${html(row.status)}</span></td>
            <td class="mono">${html(row.scope)}</td></tr>`).join('')}</tbody></table>
        </div>` : '<p class="dest-empty">No retained findings match this filter. <button type="button" class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Reset filter</button></p>'}
      </section>
    </div>
    ${observedAnalytics(state,survey)}
    <a class="ana-entry analyst-example-link" href="#/overview/example">Open synthetic overview</a>
  </div>`;
}
