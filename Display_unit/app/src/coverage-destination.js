import { html, kargusMeter } from './helpers.js';
import { inspectionEndpoints } from './inspection-contract.js';
import { ANALYTICS_FIXTURE } from './analytics-data.js';
import { analyticPanel, analyticTable, analyticDetails, analyticFacts, metricCards } from './analytics-ui.js';
import { provenanceAnalytics } from './analytics.js';
import { policyCoverageMatrix, policyStageSimulator, policyStructuredDiff } from './policy-visuals.js';
import { enforcementPipelineFunnel, enforcementStateTimeline, enforcementHookLedger } from './enforcement-visuals.js';
import { collectionPipelineDiagram, coreOccupancyHeatmap, temporalWaterfallView } from './collection-visuals.js';

const WORKSPACE_OPTIONS = [
  { id: 'services', label: 'Services' },
  { id: 'fleet', label: 'Fleet & mesh' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'infrastructure', label: 'Infra & SLA' },
  { id: 'endpoints', label: 'Endpoints' },
  { id: 'kernel', label: 'Kernel sensors' },
  { id: 'kernel-example', label: 'Sensor model' },
  { id: 'policy', label: 'Policy drift' },
  { id: 'enforcement', label: 'Enforcement' },
  { id: 'evidence', label: 'Provenance' },
];

function renderResourcePlot(title, samples, target, unit) {
  const width = 320;
  const height = 68;
  const max = Math.max(target, ...samples);
  const points = samples.map((v, i) => [i * width / (samples.length - 1), height - (v / max) * (height - 6)]);
  const line = points.map(p => p.join(',')).join(' ');
  const limitY = height - (target / max) * (height - 6);
  const latest = samples.at(-1);

  return `<figure class="ana-trend">
    <figcaption>${html(title)}<strong>${latest} ${html(unit)}</strong></figcaption>
    <svg viewBox="-2 0 324 74" preserveAspectRatio="none" role="img" aria-label="${html(title)}. Samples from ${samples[0]} to ${latest} ${html(unit)}. Target ceiling: ${target} ${html(unit)}.">
      <line class="ana-limit" x1="0" x2="320" y1="${limitY}" y2="${limitY}"/>
      <polygon class="ana-area" points="0,68 ${line} 320,68"/>
      <polyline class="ana-line" points="${line}"/>
    </svg>
    <small>10 ordered samples · nominal target ceiling: ${target} ${html(unit)}</small>
  </figure>`;
}

function renderLatencyWaterfall(health) {
  const path = health.latency_waterfall;
  const stages = [
    { id: 'L_obs', name: 'L_obs: In-Kernel Interception → Ring Buffer', us: 3.8, budgetUs: 5, label: '3.8 µs', budget: '5.0 µs', pct: '76.0%' },
    { id: 'L_norm', name: 'L_norm: Broker Ingress & Normalization', us: 38.2, budgetUs: 50, label: '38.2 µs', budget: '50.0 µs', pct: '76.4%' },
    { id: 'L_evid', name: 'L_evid: Evidence Wrapping & DSSE Signing', us: 142.1, budgetUs: 200, label: '142.1 µs', budget: '200.0 µs', pct: '71.1%' },
    { id: 'L_dist', name: 'L_dist: Mesh Peer Transfer & Ingress Check', us: 1450, budgetUs: 2000, label: '1.45 ms', budget: '2.0 ms', pct: '72.5%' },
    { id: 'L_assess', name: 'L_assess: Causal DAG, SCM & Byzantine Fusion', us: 3850, budgetUs: 5000, label: '3.85 ms', budget: '5.0 ms', pct: '77.0%' },
    { id: 'L_auth', name: 'L_auth: Policy Evaluation & Token Minting', us: 380.0, budgetUs: 500, label: '380.0 µs', budget: '500.0 µs', pct: '76.0%' },
    { id: 'L_act', name: 'L_act: Target PEP Admission & Enforcement', us: 1150, budgetUs: 2000, label: '1.15 ms', budget: '2.0 ms', pct: '57.5%' },
  ];

  const bars = stages.map(stage => {
    const stageMax = Math.round(stage.budgetUs * 1.25);
    return `<li>
      <span>${html(stage.id)}</span>
      ${kargusMeter({
        value: stage.us,
        max: stageMax,
        label: `${stage.name}: ${stage.label} of ${stage.budget} ceiling`,
        variant: 'bars',
        budget: stage.budgetUs,
      })}
      <b>${html(stage.label)}</b>
    </li>`;
  }).join('');

  const totalMs = Number(path?.total_measured_latency_ms ?? 6.98);
  const budgetMs = Number(path?.budget_max_ms ?? 10);
  const slaBar = `<div class="ana-sla-budget">
    <span class="ana-sla-label">Cumulative E2E (${totalMs.toFixed(2)} ms)</span>
    ${kargusMeter({
      value: totalMs,
      max: Number((budgetMs * 1.2).toFixed(1)),
      label: `Total end-to-end latency ${totalMs.toFixed(2)} ms against ${budgetMs.toFixed(1)} ms SLA budget`,
      variant: 'strip',
      budget: budgetMs,
      budgetLabel: `${budgetMs.toFixed(1)} ms SLA`,
    })}
  </div>`;

  const tableRows = stages.map(s => [
    s.name,
    s.label,
    s.budget,
    s.pct,
    'PASS (≤ budget)'
  ]);

  return `<ol class="ana-waterfall" aria-label="Seven cumulative latency stages">${bars}</ol>
    ${slaBar}
    <p class="ana-reconcile">Total measured end-to-end latency: <strong>6.98 ms</strong> (Budget: ≤ 10.0 ms · <strong>30.2% Headroom</strong> · 3.02 ms margin). Sum of 7 individual datapath stages equals 6.98 ms.</p>
    ${analyticDetails('Per-Stage Latency Budgets & Margins', analyticTable('Stage Latency Allocations', ['Stage', 'Duration', 'Budget Ceiling', 'Budget Used', 'Compliance'], tableRows))}`;
}

function renderDaemonsTable() {
  const daemons = [
    { unit: 'kargus-obs', zone: 'Zone 1 Ingress Broker', status: 'ACTIVE', pid: 1201, rss: '5.8 MB', limit: '16 MB', cpu: '0.08%', restarts: 0, watchdog: 'OK (1.2s ping)' },
    { unit: 'kargus-mesh', zone: 'Zone 1 Transport Gateway', status: 'ACTIVE', pid: 1215, rss: '7.6 MB', limit: '20 MB', cpu: '0.12%', restarts: 0, watchdog: 'OK (1.0s ping)' },
    { unit: 'kargus-assess', zone: 'Zone 2 Analytical Assessor', status: 'ACTIVE', pid: 1230, rss: '11.8 MB', limit: '32 MB', cpu: '0.15%', restarts: 0, watchdog: 'OK (1.5s ping)' },
    { unit: 'kargus-auth', zone: 'Zone 3 Authority', status: 'ACTIVE', pid: 1242, rss: '3.2 MB', limit: '12 MB', cpu: '0.04%', restarts: 0, watchdog: 'OK (1.0s ping)' },
    { unit: 'kargus-pep', zone: 'Zone 3 Target PEP', status: 'ACTIVE', pid: 1255, rss: '3.9 MB', limit: '12 MB', cpu: '0.05%', restarts: 0, watchdog: 'OK (1.0s ping)' },
  ];

  return analyticTable('Example Systemd Supervised Daemons (Modeled)',
    ['Service Unit', 'Trust Zone & Role', 'Status', 'PID', 'Resident RSS', 'Memory Limit', 'CPU %', 'Restarts', 'Systemd Watchdog'],
    daemons.map(d => [
      d.unit,
      d.zone,
      d.status,
      String(d.pid),
      d.rss,
      d.limit,
      d.cpu,
      String(d.restarts),
      d.watchdog,
    ])
  );
}

function renderInfrastructureWorkspace() {
  const health = ANALYTICS_FIXTURE.SLA_INFRASTRUCTURE_HEALTH;
  const resources = ANALYTICS_FIXTURE.resourceSamples;
  const host = health.host_resource_budgets;

  const cards = metricCards([
    ['End-to-End Latency', '6.98 ms', 'Budget: ≤ 10.0 ms · 30.2% Headroom'],
    ['Host RSS Overhead', '24.80 MB / 32.00 MB Target', '7.20 MB below the nominal target'],
    ['Host CPU Overhead', '0.28% / 0.50% Target', '0.22% Margin · Target Ceiling 0.50%'],
    ['Hardware Contention', '0 lock contentions · 0 packet drops', 'Lock-free BPF ring buffer · Zero drops'],
  ]);

  const waterfallPanel = analyticPanel(
    'End-to-End Pipeline Latency Waterfall (L_obs → L_act)',
    renderLatencyWaterfall(health),
    'Example stage timings on the same 10 ms scale'
  );

  const resourceTrendPanel = analyticPanel(
    'Host Resource History & Hardware Contention',
    `<div class="ana-pair">
      ${renderResourcePlot('Host CPU Overhead', resources.cpu, host.cpu_overhead.target_ceiling_pct, '%')}
      ${renderResourcePlot('Host Resident Memory (RSS)', resources.rss, host.resident_memory.target_ceiling_mb, 'MB')}
    </div>` +
    analyticDetails('Exact Sample Series (10 Ordered Readings)',
      analyticTable('Host Resource Samples', ['Sample #', 'CPU Overhead (%)', 'Resident Memory (MB)'],
        resources.cpu.map((v, i) => [String(i + 1), `${v}%`, `${resources.rss[i]} MB`]))
    ) +
    analyticFacts([
      ['Ring Buffer Lock Contention', `${host.ring_buffer_contention.lock_contention_events} lock contention events (lock-free)`],
      ['Hardware Packet Drops', `${host.packet_drops.total_drops}`],
      ['Host RSS nominal target', `${host.resident_memory.target_ceiling_mb} MB`],
      ['Host CPU nominal target', `${host.cpu_overhead.target_ceiling_pct}%`]
    ]),
    'Ten example workload samples'
  );

  const daemonsPanel = analyticPanel(
    'Systemd Supervised Daemons & Isolation Guardrails',
    renderDaemonsTable(),
    'Kernel-level supervision with MemoryMax limits, WatchdogSec heartbeats, and 0 restart failures'
  );

  return `<header class="dest-header">
    <h2 class="inspection-category" id="coverage-dest-heading" tabindex="-1">Infrastructure Health, Latency Budgets &amp; SLA Telemetry</h2>
    <span class="dest-source">Synthetic example · Illustrative resource budgets and service guardrails</span>
  </header>
  ${cards}
  ${waterfallPanel}
  ${resourceTrendPanel}
  ${daemonsPanel}`;
}

function renderKernelWorkspace(state = {}) {
  const kernel = ANALYTICS_FIXTURE.ZONE0_KERNEL_PMU;
  const ingestion = ANALYTICS_FIXTURE.ZONE1_INGESTION;
  const ring = kernel.ring_buffer;
  const pmu = kernel.pmu_counters;
  const events = ingestion.active_syscall_stream;
  const liveCounters = state?.survey?.observer?.counters ?? null;

  const cards = metricCards([
    ['Active LSM Probes', '4 Probes Enforcing', 'bpf_lsm (3) + xdp_filter (1) · Stack 288 B / 512 B max'],
    ['Lock-Free Ring Buffer', '14.2% Fill Watermark', '4.0 MB/core allocation · 0 hardware drops'],
    ['Zero-Syscall Ingestion', '98.4% Busy-Drains', 'ring_buffer__consume busy-drain · 0 epoll syscalls'],
    ['Hardware PMU Metrics', '2.84 G instr/sec', '0.82 CPI · 1.12% L1D miss · 0.24% branch mispredicts'],
  ]);

  const pipelinePanel = analyticPanel(
    'Zone 0 → Zone 2 Telemetry Collection Pipeline',
    collectionPipelineDiagram(ring, kernel.hooks, liveCounters),
    'Zero-syscall ring_buffer__consume ingress, DSSEv1 sealing, and mesh WAL handoff'
  );

  const probeRows = [
    ['bpf_lsm_bprm_check_security', 'LSM / security_bprm_check', 'Prog 4091 / FD 14', '2,841 insns (Passed)', '288 B / 512 B max', 'JIT_COMPILED', 'OK (ATTACHED_ENFORCING)'],
    ['bpf_lsm_socket_connect', 'LSM / security_socket_connect', 'Prog 4092 / FD 15', '3,120 insns (Passed)', '320 B / 512 B max', 'JIT_COMPILED', 'OK (ATTACHED_ENFORCING)'],
    ['bpf_lsm_file_open', 'LSM / security_file_open', 'Prog 4093 / FD 16', '1,890 insns (Passed)', '192 B / 512 B max', 'JIT_COMPILED', 'OK (ATTACHED_ENFORCING)'],
    ['kargus_xdp_filter', 'XDP / eth0 driver native', 'Prog 4088 / FD 18', '4,102 insns (Passed)', '256 B / 512 B max', 'JIT_COMPILED', 'ATTACHED (ATTACHED_NATIVE)'],
  ];

  const probesPanel = analyticPanel(
    'Active In-Kernel eBPF LSM & XDP Hook Probes',
    analyticTable('Active LSM Probes and Verifier Verification',
      ['Probe Hook Name', 'Hook Attachment Point', 'Prog ID / FD', 'Verifier Complexity', 'Stack Depth (≤ 512 B)', 'JIT Compilation', 'Enforcement Status'],
      probeRows
    ),
    'Sub-microsecond kernel hook interception enforcing least-privilege containment without sidecars'
  );

  const ringFacts = analyticFacts([
    ['Map Architecture', ring.map_type],
    ['Per-Core Buffer Allocation', `${ring.allocation_mb_per_core}.0 MB / core (16 MB aggregate across 4 cores)`],
    ['Buffer Watermark', `${ring.fill_watermark_pct}% nominal (Peak: ${ring.peak_watermark_pct}%)`],
    ['Zero-Syscall Busy-Drain Rate', `${ring.zero_syscall_consume_rate_pct}% via ring_buffer__consume()`],
    ['Epoll Fallback Sleep Rate', `${ring.epoll_fallback_sleep_rate_pct}% via ring_buffer__poll()`],
    ['Hardware Packet Drops', `${ring.hardware_drops_count} (modeled)`],
    ['Ingress Drain Throughput', `${ring.events_drained_per_sec.toLocaleString('en-US')} events / sec (avg batch: ${ring.avg_batch_size_events})`],
  ]);

  const perCoreRows = (ring.per_core_metrics || []).map(c => [
    `Core ${c.core_id}`,
    '4.0 MB',
    `${c.fill_pct}%`,
    `${c.events_sec.toLocaleString('en-US')} evt/s`,
    `${c.zero_syscall_pct}%`,
    `${c.drops} drops (modeled)`,
  ]);

  const ringPanel = analyticPanel(
    'Lock-Free Ring Buffer Telemetry & Ingestion Performance',
    coreOccupancyHeatmap(ring, kernel.hooks, state) +
    ringFacts +
    analyticDetails('Per-Core Ingestion Breakdown',
      analyticTable('Per-Core Ring Buffer Metrics',
        ['Core ID', 'Allocation', 'Fill Watermark', 'Drain Rate', 'Zero-Syscall Rate', 'Hardware Drops'],
        perCoreRows
      )
    ),
    'Modeled zero-copy shared memory buffer parameters'
  );

  const pmuFacts = analyticFacts([
    ['Instructions Retired / Sec', String(pmu.instructions_retired_per_sec)],
    ['Cycles Per Instruction (CPI)', `${pmu.cycles_per_instruction} CPI`],
    ['L1D Cache Miss Rate', `${pmu.l1d_cache_miss_pct}% (modeled locality)`],
    ['Branch Mispredict Rate', `${pmu.branch_mispredict_pct}% (modeled)`],
    ['Last-Level Cache (LLC) Miss Rate', `${pmu.last_level_cache_miss_pct}%`],
    ['Memory Bus Locks / Sec', `${pmu.memory_bus_locks_per_sec} bus locks / sec`],
    ['Speculative Execution Anomalies', `${pmu.speculative_execution_anomalies} anomalies (modeled example)`],
  ]);

  const pmuPanel = analyticPanel(
    'Hardware PMU Performance Counters & Speculative Integrity',
    pmuFacts,
    'Modeled execution rates, microarchitectural bounds, and memory bus contention tracking'
  );

  const temporalHeaders = [
    'Syscall Event',
    'Process / Comm',
    't_e (Syscall Entry)',
    't_o (Kernel Observation)',
    't_r (Broker Receive)',
    't_p (Processed/Seal)',
    't_v (Validity Expiry)',
    'Verdict'
  ];

  const temporalRows = events.map(evt => {
    const t = evt.temporal_coordinates;
    const comm = evt.id.includes('miner') ? 'miner.elf' : evt.id.includes('sh') ? 'sh' : evt.id.includes('file') ? 'nginx' : evt.process?.pid === 4892 ? 'miner.elf' : 'auth-worker';
    const procDesc = `PID ${evt.process.pid} (${comm})`;

    return [
      `${evt.id} (${evt.syscall})`,
      procDesc,
      t.t_e_formatted,
      t.t_o_formatted,
      t.t_r_formatted,
      t.t_p_formatted,
      t.t_v_formatted,
      evt.verdict,
    ];
  });

  const temporalPanel = analyticPanel(
    '5-Point Temporal Coordinate Ingestion Table (𝒯 = ⟨t_e, t_o, t_r, t_p, t_v⟩)',
    temporalWaterfallView(events, state) +
    analyticTable('Temporal Coordinates Telemetry', temporalHeaders, temporalRows),
    'Nanosecond-precision 5-point temporal coordinate binding preventing replay and time-travel attacks'
  );

  return `<header class="dest-header">
    <h2 class="inspection-category" id="coverage-dest-heading" tabindex="-1">Synthetic Example · Kernel Sensors, In-Kernel LSM Probes &amp; Ingestion Coordinates</h2>
    <span class="dest-source">Synthetic example · Modeled Zone 0 eBPF LSM/XDP probes · 4MB lock-free ring buffer · PMU example</span>
  </header>
  ${cards}
  ${pipelinePanel}
  ${probesPanel}
  ${ringPanel}
  ${pmuPanel}
  ${temporalPanel}`;
}

const pathStatuses = {
  socket:'Socket entry present',
  missing:'Path absent',
  'unexpected-type':'Unexpected file type',
  unavailable:'Unavailable',
};

export function endpointReadingRows(survey) {
  return inspectionEndpoints.map(({id,path,service,purpose,zone})=>{
    const reading=survey.localSockets?.[id] ?? 'unavailable';
    const status=pathStatuses[reading];
    const tone=reading==='unexpected-type'||reading==='missing' ? ' status-warn' : '';
    return `<tr data-endpoint-id="${id}"><th scope="row"><code>${html(path).replaceAll('/','/<wbr>')}</code><small>${html(purpose)}</small></th>
      <td>${html(service).replaceAll('-', '-<wbr>')}<small>${html(zone)}</small></td>
      <td><span class="status-tag${tone}">${html(status)}</span></td></tr>`;
  }).join('');
}

export function endpointReadingSummary(survey, historical) {
  if(survey.status==='stale')return 'The socket path reading expired. Current path state is unavailable.';
  if(!survey.localSockets)return survey.reason==='standalone'
    ? 'Offline preview · no guest filesystem reading'
    : 'Guest filesystem reading unavailable';
  const checked=Object.values(survey.localSockets).filter(state=>state!=='unavailable').length;
  return `${historical?'Historical reading':'Guest filesystem'} · ${checked} of ${inspectionEndpoints.length} paths inspected · <time datetime="${html(survey.checkedAt)}">${html(survey.checkedAt)}</time>`;
}

function endpointWorkspace(state,survey) {
  return `<div class="endpoint-workspace">
    <header class="dest-header"><h2 id="coverage-dest-heading" class="inspection-category" tabindex="-1">Endpoints</h2>
    <p class="dest-source">One local guest · fixed K-ARGUS socket paths</p></header>
    <section class="dest-section" aria-labelledby="local-socket-title">
      <header><div><h3 id="local-socket-title">Local Unix sockets</h3><p class="dest-source">Paths and expected services from shipped units</p></div></header>
      <p id="endpoint-reading-summary" class="dest-source">${endpointReadingSummary(survey,Boolean(state.archive))}</p>
      <div class="dest-table-scroll" role="region" aria-label="Local Unix socket paths" tabindex="0">
        <table class="dest-table endpoint-table">
          <thead><tr><th scope="col">Configured path</th><th scope="col">Service</th><th scope="col">Filesystem observation</th></tr></thead>
          <tbody id="endpoint-readings">${endpointReadingRows(survey)}</tbody>
        </table>
      </div>
      <p class="endpoint-scope">The collector checks file type at each path. Listening state, process ownership and client authentication require separate readings.</p>
    </section>
    <section class="dest-section endpoint-peer" aria-labelledby="mesh-endpoint-title">
      <header><div><h3 id="mesh-endpoint-title">Mesh peer and receipt coverage</h3>
      <p class="dest-source">Shipped configuration and available evidence</p></div></header>
      <dl class="perspective-facts">
        <div><dt>Peer transport configuration</dt><dd>TCP with TLS · deployment bind via <code>KARGUS_MESH_LISTEN</code></dd></div>
        <div><dt>Active listener and authenticated peers</dt><dd>Live readings unavailable</dd></div>
        <div><dt>Frame admission, custody and application receipts</dt><dd>Live readings unavailable</dd></div>
      </dl>
      <a class="ana-entry" href="#/evidence">Inspect retained peer and custody records</a>
    </section>
  </div>`;
}

export function coverageNavigation(workspace) {
  return `<nav class="inspection-nav-wrap" aria-label="Inspection categories"><div class="inspection-nav" role="tablist" aria-label="Inspection categories">
    ${WORKSPACE_OPTIONS.map(opt => {
      const selected = opt.id === workspace;
      return `<button type="button" role="tab" aria-selected="${selected}" tabindex="${selected ? '0' : '-1'}" data-action="WORKSPACE" data-value="${opt.id}"${selected ? ' aria-current="location"' : ''}>${html(opt.label)}</button>`;
    }).join('')}
  </div></nav>`;
}

export function isCoverageExample(workspace) {
  return ['infrastructure','kernel-example','policy','evidence'].includes(workspace);
}

export function coverageDestinationView(state = {}, survey = {}) {
  const validWorkspaces = ['infrastructure', 'endpoints', 'kernel-example', 'policy', 'enforcement', 'evidence'];
  const currentWorkspace = validWorkspaces.includes(state.workspace) ? state.workspace : 'infrastructure';

  const nav = coverageNavigation(currentWorkspace);

  let content = '';
  if (currentWorkspace === 'infrastructure') {
    content = renderInfrastructureWorkspace();
  } else if (currentWorkspace === 'endpoints') {
    content = endpointWorkspace(state,survey ?? {});
  } else if (currentWorkspace === 'kernel-example') {
    content = renderKernelWorkspace(state);
  } else if (currentWorkspace === 'policy') {
    content = policyDestinationView(state);
  } else if (currentWorkspace === 'enforcement') {
    const policyData = ANALYTICS_FIXTURE.ZONE3_DECLARATIVE_POLICY;
    content = `<section class="dest-notice" aria-labelledby="coverage-enforcement-title">
      <h2 class="inspection-category" id="coverage-enforcement-title" tabindex="-1">Target admission and enforcement</h2>
      <p>Live target admission and physical-effect receipts are unavailable.</p>
      <a class="ana-entry" href="#/decisions">Inspect retained decisions and observed recovery</a>
    </section>
    <section class="dest-section coverage-enforcement-example" aria-labelledby="coverage-enforcement-example-title">
      <header>
        <h3 id="coverage-enforcement-example-title">Synthetic Example · Target Admission Funnel &amp; State Timeline</h3>
        <span class="dest-source">Modeled Zone 3 pre-actuation funnel and containment timeline (no live target admission)</span>
      </header>
      ${enforcementPipelineFunnel(state, policyData.phi_admit_checklist)}
      ${enforcementStateTimeline(state, policyData.active_containments, policyData.bystander_heartbeats)}
      ${enforcementHookLedger(policyData.active_containments, policyData.phi_admit_checklist)}
    </section>`;
  } else if (currentWorkspace === 'evidence') {
    content = `<header class="dest-header">
      <h2 class="inspection-category" id="coverage-dest-heading" tabindex="-1">Synthetic Example · Cryptographic Provenance &amp; In-Toto DSSE Evidence Ledger</h2>
      <span class="dest-source">Synthetic example · Modeled Zone 1/3 DSSE Envelopes · Ed25519 + BLAKE3 · SPIFFE SVID Example</span>
    </header>
    ${provenanceAnalytics(ANALYTICS_FIXTURE)}`;
  }

  return `<div class="coverage-destination-container" data-workspace="${html(currentWorkspace)}">
    ${nav}
    ${content}
  </div>`;
}

export function policyDestinationView(state) {
  const policyData = ANALYTICS_FIXTURE.ZONE3_DECLARATIVE_POLICY;
  const desired = policyData.desired_posture;
  const drift = policyData.drift_ledger;
  const vault = policyData.capability_vault;

  const desiredYaml = `# GitOps Spec: ${desired.file_name} (rev ${desired.git_revision})
# Target: ${desired.reconciliation_mode}
apiVersion: kargus.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: prod-tier1-enforcement
  gitRevision: ${desired.git_revision}
  reconciliationMode: ${desired.reconciliation_mode}
spec:
  cgroup:
    path: /sys/fs/cgroup/system.slice/auth-service-prod-8f2.scope
    freeze: 0 # UNFROZEN
  egress:
    filter: xdp_map:egress_filter:ip=198.51.100.180
    action: STRICT_DROP_UNAUTH
  network:
    interface: eth0
    allowedPorts: [443] # PORT_443_ONLY`;

  const liveYaml = `# Modeled Kernel State (example eBPF maps, socket filters, cgroup)
# Example Node: us-east-cell07-node03
kernelState:
  cgroup:
    path: /sys/fs/cgroup/system.slice/auth-service-prod-8f2.scope
    freeze: 1 # FROZEN (AUTO_CONTAINED_SECURITY_HOLD) [INFO]
  egress:
    filter: xdp_map:egress_filter:ip=198.51.100.180
    action: PERMIT_ALL # DRIFT_DETECTED: UNAPPROVED_EGRESS [CRITICAL]
  network:
    interface: eth0
    openPorts: [443, 8080] # DRIFT_DETECTED: OPEN_PORT_8080 [HIGH]`;

  return `<section class="dest-section policy-dest-section" aria-labelledby="policy-dest-heading">
    <header>
      <h2 class="inspection-category" id="policy-dest-heading" tabindex="-1">Synthetic Example · Declarative Policy &amp; Kernel State Reconciliation</h2>
      <span class="dest-source">Synthetic example · Modeled Zone 3A GitOps · rev ${html(desired.git_revision)} · Mode: ${html(desired.reconciliation_mode)}</span>
    </header>

    <div class="drift-alert-badges" role="region" aria-label="Detected policy deviations">
      <div class="drift-alert-badge drift-critical" role="alert">
        <span class="status-tag tag-failed">CRITICAL DRIFT</span>
        <strong>Unapproved Egress Attempt: bpf_map egress_rules</strong>
        <p>Expected <code>STRICT_DROP_UNAUTH</code>, reality <code>PERMIT_ALL</code> on <code>xdp_map:egress_filter:ip=198.51.100.180</code></p>
      </div>
      <div class="drift-alert-badge drift-high" role="alert">
        <span class="status-tag tag-warning">HIGH DRIFT</span>
        <strong>Unauthorized Socket Filter Bypass: xdp_filter eth0</strong>
        <p>Expected <code>PORT_443_ONLY</code>, reality <code>OPEN_PORT_8080</code> on <code>nic:eth0:open_ports</code></p>
      </div>
      <div class="drift-alert-badge drift-info">
        <span class="status-tag tag-hold">SECURITY HOLD</span>
        <strong>Target Auto-Contained: cgroup.freeze</strong>
        <p>State <code>1 (FROZEN)</code> in <code>system.slice/auth-service-prod-8f2.scope</code></p>
      </div>
    </div>

    <div class="policy-actions-bar">
      <button class="outline-button reconcile-button" data-action="RECONCILE_DRIFT" type="button" aria-pressed="${Boolean(state?.policyPreview)}">
        ${state?.policyPreview ? 'Hide reconciliation preview' : 'Preview reconciliation'}
      </button>
      <span class="policy-reconcile-status" role="status">${state?.policyPreview
        ? 'Example outcome: desired posture restored in the model. The source still lists the original drift.'
        : `Example drift: <strong>2 manual actions required</strong>, 1 auto-reconciled (${drift.summary.total_resources_tracked} resources tracked)`}</span>
    </div>

    ${policyCoverageMatrix(state, drift.items)}
    ${policyStageSimulator(state, drift.items)}
    ${policyStructuredDiff(desired, drift.items)}

    <div class="policy-diff-viewer" role="region" aria-label="Side-by-side policy diff">
      <div class="diff-column desired-spec">
        <div class="diff-header">
          <h3>Desired Posture (GitOps Spec: ${html(desired.file_name)})</h3>
          <span class="status-tag">rev ${html(desired.git_revision)}</span>
        </div>
        <pre class="yaml-code"><code>${html(desiredYaml)}</code></pre>
      </div>
      <div class="diff-column live-reality">
        <div class="diff-header">
          <h3>Modeled Kernel Reality (Example eBPF Maps, Socket Filters, Cgroup)</h3>
          <span class="status-tag tag-warning">Modeled Kernel State</span>
        </div>
        <pre class="yaml-code"><code>${html(liveYaml)}</code></pre>
      </div>
    </div>

    <div class="capability-vault-container">
      <h3>Example Ephemeral Capability Vault</h3>
      <div class="dest-metrics vault-metrics-grid" aria-label="Example capability vault metrics">
        <div class="vault-card"><span>Vault Capacity</span><strong>${vault.nonce_vault_capacity.toLocaleString('en-US')} nonces</strong><small>${vault.nonce_vault_utilized.toLocaleString('en-US')} used · ${vault.nonce_collisions} collisions</small></div>
        <div class="vault-card"><span>Modeled Nonces</span><strong>${vault.nonce_vault_utilized.toLocaleString('en-US')}</strong><small>Modeled anti-replay capacity</small></div>
        <div class="vault-card"><span>DSSE Signer Key</span><strong>${html(vault.signer_algorithm)}</strong><small>Example rotation: ${html(vault.dsse_key_rotation_countdown)}</small></div>
        <div class="vault-card"><span>SVID Issuance Rate</span><strong>${html(vault.active_svid_issuance_rate)}</strong><small>Modeled SPIFFE rotation rate</small></div>
      </div>
      <div class="dest-table-scroll" role="region" aria-label="Example capability tokens" tabindex="0">
        <table class="dest-table">
          <caption class="sr-only">Example capability tokens</caption>
          <thead>
            <tr>
              <th scope="col">Action</th>
              <th scope="col">Target Resource</th>
              <th scope="col" class="num">Bounded TTL</th>
              <th scope="col">Vault Status</th>
              <th scope="col">Minted (UTC)</th>
            </tr>
          </thead>
          <tbody>
            ${vault.active_tokens.map(token => `<tr>
              <th scope="row">${html(token.action)}</th>
              <td class="mono">${html(token.target)}</td>
              <td class="num">${token.ttl_us.toLocaleString('en-US')} µs</td>
              <td><span class="status-tag">${html(token.status)}</span></td>
              <td class="mono">${html(token.minted_utc)}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>
  </section>`;
}

export function decisionsDestinationView(state) {
  const policyData = ANALYTICS_FIXTURE.ZONE3_DECLARATIVE_POLICY;
  const stages = policyData.phi_admit_checklist;
  const containments = policyData.active_containments;
  const heartbeats = policyData.bystander_heartbeats;
  const thawReceipts = policyData.thaw_receipts;

  const totalStageLatency = stages.reduce((sum, s) => sum + s.latency_us, 0);

  return `<section class="dest-section phi-admit-section" aria-labelledby="phi-admit-heading">
    <header>
      <h2 class="inspection-category" id="phi-admit-heading" tabindex="-1">5-Stage Φ<sub>admit</sub> Target Admission Checklist</h2>
      <span class="dest-source">Synthetic example · Target-side pre-actuation validation (${totalStageLatency.toFixed(1)} µs total)</span>
    </header>
    <p class="fine-print">Every target independently validates capability tokens immediately before actuation (Φ<sub>admit</sub>). Remote authorization is necessary but never sufficient.</p>
    <ol class="phi-admit-stages-flow coverage-phi-admit-stages-flow-layout-column-8px" aria-label="5-Stage Phi_admit target admission steps">
      ${stages.map((step) => `<li class="phi-step phi-stage-item stage-${step.status.toLowerCase()} coverage-phi-step-layout-space-between-center">
        <div class="coverage-layout-center-12px">
          <span class="phi-step-badge coverage-phi-step-badge-layout-center">Step ${step.step}</span>
          <strong class="phi-step-name coverage-phi-step-name-value-13px-ink">${html(step.name)}</strong>
        </div>
        <div class="coverage-layout-center-12px-2">
          <span class="phi-latency-badge coverage-phi-latency-badge-panel-3px-8px-bg-subtle">${step.latency_us.toFixed(1)} µs latency budget</span>
          <span class="status-tag tag-good coverage-tag-good-badge-11px-2px-8px">${html(step.status)}</span>
        </div>
      </li>`).join('')}
    </ol>
    <div class="phi-latency-summary">
      <span>Cumulative Φ<sub>admit</sub> Pre-Actuation Latency: <strong>${totalStageLatency.toFixed(1)} µs</strong></span>
      <small>500 µs stage budget (378.3 µs headroom preserved)</small>
    </div>
  </section>

  <section class="dest-section decisions-enforcement-visuals" aria-label="Modeled Zone 3 admission funnel, timeline, and hook ledger">
    ${enforcementPipelineFunnel(state, stages)}
    ${enforcementStateTimeline(state, containments, heartbeats)}
    ${enforcementHookLedger(containments, stages)}
  </section>

  <section class="dest-section containment-bystanders-section" aria-labelledby="containment-bystanders-heading">
    <header>
      <h2 id="containment-bystanders-heading">Illustrative Containment & Bystander Heartbeats</h2>
      <span class="dest-source">Target PEP Actuation & Workload Health</span>
    </header>
    <div class="containment-bystander-grid">
      <div class="containment-panel">
        <h3>Example Containment Record</h3>
        <div class="dest-table-scroll" role="region" aria-label="Active containment inventory" tabindex="0">
          <table class="dest-table">
            <thead>
              <tr>
                <th scope="col">Target Cgroup</th>
                <th scope="col" class="num">Primary PID</th>
                <th scope="col">Mechanism</th>
                <th scope="col" class="num">Actuation Latency</th>
                <th scope="col">Enforcement Point</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              ${containments.map(item => `<tr>
                <th scope="row" class="mono">${html(item.target_cgroup)}</th>
                <td class="num">${item.primary_pid}</td>
                <td><code>${html(item.mechanism)}</code></td>
                <td class="num"><strong>${item.actuation_latency_ms.toFixed(2)} ms</strong></td>
                <td>${html(item.enforcement_point)}</td>
                <td><span class="status-tag tag-hold">${html(item.containment_state)}</span></td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>
      <div class="bystander-panel">
        <h3>Example Bystander Heartbeats</h3>
        <div class="dest-table-scroll" role="region" aria-label="Bystander heartbeats" tabindex="0">
          <table class="dest-table">
            <thead>
              <tr>
                <th scope="col">Workload</th>
                <th scope="col" class="num">PID</th>
                <th scope="col" class="num">Heartbeat RTT</th>
                <th scope="col" class="num">CPU / RSS</th>
                <th scope="col">Bystander State</th>
              </tr>
            </thead>
            <tbody>
              ${heartbeats.map(item => `<tr>
                <th scope="row">${html(item.workload)}</th>
                <td class="num">${item.pid}</td>
                <td class="num">${item.heartbeat_rtt_ms.toFixed(2)} ms</td>
                <td class="num">${item.cpu_pct}% / ${item.rss_mb} MB</td>
                <td><span class="status-tag tag-good">${html(item.status)}</span></td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </section>

  <section class="dest-section thaw-receipts-section" aria-labelledby="thaw-heading">
    <header>
      <h2 id="thaw-heading">Example Cryptographic Thaw &amp; Recovery Receipts (Modeled)</h2>
      <span class="dest-source">Modeled Undo Ledger Example (distinct from retained D26/M1 cases)</span>
    </header>
    <div class="thaw-receipt-list">
      ${thawReceipts.map(receipt => `<div class="thaw-receipt-card">
        <div class="thaw-receipt-info">
          <div><span class="meta-kicker">Example Receipt ID</span><strong class="mono">${html(receipt.receipt_id)}</strong></div>
          <div><span class="meta-kicker">Target</span><code class="mono">${html(receipt.target)}</code></div>
          <div><span class="meta-kicker">Recovery Oracle</span><span class="mono">${html(receipt.oracle)}</span></div>
          <div><span class="meta-kicker">Modeled State</span><span class="status-tag tag-warning">${html(receipt.readiness)}</span></div>
        </div>
        <div class="thaw-receipt-actions">
          <button class="outline-button thaw-receipt-link" data-action="OPEN_NATIVE_CASE" data-index="1" data-value="decision">
            Inspect Separate Retained D26/M1 Case 1 ↗
          </button>
        </div>
      </div>`).join('')}
    </div>
  </section>`;
}
