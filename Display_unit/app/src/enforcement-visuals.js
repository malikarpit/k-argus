import { html } from './helpers.js';

const PHI_ADMIT_GATES = Object.freeze([
  { id: 'Phi_1', label: 'DSSE & schema v1', budgetUs: 42 },
  { id: 'Phi_2', label: 'Presenter DPoP binding', budgetUs: 18.5 },
  { id: 'Phi_3', label: '5-tuple host anchor', budgetUs: 14 },
  { id: 'Phi_4', label: 'Canonical action & policy', budgetUs: 16 },
  { id: 'Phi_5', label: 'Validity & clock dispersion', budgetUs: 12 },
  { id: 'Phi_6', label: 'Incarnation & epochs', budgetUs: 8 },
  { id: 'Phi_7', label: 'Replay tracker nonce', budgetUs: 12 },
  { id: 'Phi_8', label: 'Essential service guard', budgetUs: 6 },
  { id: 'Phi_9', label: 'Actuator & WAL readiness', budgetUs: 18 },
  { id: 'Phi_10', label: 'Local blast-radius cap', budgetUs: 15.2 },
]);

function normalizeOutcome(state) {
  return state?.enforceOutcome === 'veto' ? 'veto' : 'admitted';
}

function summarizeStageLatencyUs(stages) {
  if (!Array.isArray(stages) || !stages.length) return null;
  const total = stages.reduce((sum, item) => sum + (Number.isFinite(Number(item?.latency_us)) ? Number(item.latency_us) : 0), 0);
  return Number(total.toFixed(1));
}

function targetTrackId(containment) {
  const cgroup = String(containment?.target_cgroup ?? 'auth-service-prod-8f2.scope');
  const tail = cgroup.split('/').filter(Boolean).pop() || 'auth-service-prod-8f2.scope';
  return containment?.id ? String(containment.id) : tail;
}

function shortScopeName(cgroup) {
  return String(cgroup ?? 'auth-service-prod-8f2.scope').split('/').filter(Boolean).pop() || 'auth-service-prod-8f2.scope';
}

/**
 * Renders an interactive Zone 3 pre-actuation pipeline funnel (Proposal O4 -> Capability O5 -> Phi_admit -> PEP -> Oracle -> Thaw/Undo O6).
 * @param {Object} [state={}]
 * @param {Array<Object>} [stages=[]]
 * @returns {string}
 */
export function enforcementPipelineFunnel(state = {}, stages = []) {
  const outcome = normalizeOutcome(state);
  const isVeto = outcome === 'veto';
  const stageList = Array.isArray(stages) ? stages : [];
  const measuredPreflightUs = summarizeStageLatencyUs(stageList);
  const authSummary = measuredPreflightUs !== null
    ? `${measuredPreflightUs.toFixed(1)} us modeled preflight <= 500 us auth budget`
    : '<= 500 us auth budget (Zone 3A)';

  const pipelineNodes = [
    {
      id: 'proposal-o4',
      step: '1. Proposal O4',
      zone: 'Zone 2 -> 3A',
      detail: 'Consequence certificate & target scope proposal',
      budget: 'Assessment basis',
      status: 'passed',
    },
    {
      id: 'capability-o5',
      step: '2. Capability O5',
      zone: 'Zone 3A Auth',
      detail: 'Bounded lease minted + presenter DPoP proof',
      budget: '<= 500 us auth',
      status: 'passed',
    },
    {
      id: 'phi-admit',
      step: '3. Phi_admit (Phi_1..Phi_10)',
      zone: 'Zone 3E Target PEP',
      detail: isVeto
        ? 'Stopped at Phi_5 RejectedClockUncertain (SAFE_HOLD)'
        : `${stageList.length ? `${stageList.length} fixture checks + ` : ''}Phi_1..Phi_10 + TOCTOU pin passed`,
      budget: authSummary,
      status: isVeto ? 'veto' : 'passed',
    },
    {
      id: 'pep-actuation',
      step: '4. Kernel PEP Actuation',
      zone: 'Zone 3E -> Zone 0',
      detail: isVeto
        ? 'Skipped on Phi_5 veto (zero cgroup.freeze or BPF writes)'
        : 'cgroup.freeze=1 & kargus_denied_cgroups committed',
      budget: '<= 2 ms PEP budget',
      status: isVeto ? 'skipped' : 'passed',
    },
    {
      id: 'postcondition-oracle',
      step: '5. Independent Oracle',
      zone: 'Zone 1 / Audit WAL',
      detail: isVeto
        ? 'Skipped on veto (target remains unfrozen SAFE_HOLD)'
        : 'epoll cgroup.events confirms freeze + 0 bystander harm',
      budget: 'Separate witness',
      status: isVeto ? 'skipped' : 'passed',
    },
    {
      id: 'thaw-undo-o6',
      step: '6. Thaw / Undo O6',
      zone: 'Recovery path',
      detail: isVeto
        ? 'Skipped (no freeze to unwind)'
        : 'Same-incarnation thaw receipt standby ready',
      budget: 'Bounded lease',
      status: isVeto ? 'skipped' : 'standby',
    },
  ];

  const boxWidth = 176;
  const gap = 28;
  const startX = 16;
  const svgWidth = startX * 2 + pipelineNodes.length * boxWidth + (pipelineNodes.length - 1) * gap;
  const svgHeight = 148;

  const svgNodes = pipelineNodes.map((node, index) => {
    const x = startX + index * (boxWidth + gap);
    const y = 18;
    const h = 104;
    const isStopped = node.status === 'veto';
    const isSkipped = node.status === 'skipped';
    const arrow = index < pipelineNodes.length - 1
      ? `<line x1="${x + boxWidth}" y1="${y + h / 2}" x2="${x + boxWidth + gap - 6}" y2="${y + h / 2}" class="enforce-funnel-connector" stroke="currentColor" stroke-width="1.5"${isVeto && index >= 2 ? ' stroke-dasharray="4 3"' : ''} /><polygon points="${x + boxWidth + gap - 6},${y + h / 2 - 4} ${x + boxWidth + gap},${y + h / 2} ${x + boxWidth + gap - 6},${y + h / 2 + 4}" fill="currentColor" class="enforce-funnel-arrow${isVeto && index >= 2 ? ' is-muted' : ''}" />`
      : '';
    return `<g class="enforce-funnel-node is-${html(node.status)}" data-stage-id="${html(node.id)}">
      <rect x="${x}" y="${y}" width="${boxWidth}" height="${h}" rx="8" fill="${isStopped ? 'currentColor' : 'none'}" fill-opacity="${isStopped ? '0.92' : '0'}" stroke="currentColor" stroke-width="${isStopped ? '2' : '1.2'}"${isSkipped ? ' stroke-dasharray="4 3"' : ''} />
      <text x="${x + 12}" y="${y + 24}" font-size="11" font-weight="600" fill="${isStopped ? 'var(--paper, #ffffff)' : 'currentColor'}">${html(node.zone)}</text>
      <text x="${x + 12}" y="${y + 48}" font-size="12.5" font-weight="700" fill="${isStopped ? 'var(--paper, #ffffff)' : 'currentColor'}">${html(node.step)}</text>
      <text x="${x + 12}" y="${y + 70}" font-size="10.5" fill="${isStopped ? 'var(--paper, #ffffff)' : 'currentColor'}" opacity="${isSkipped ? '0.65' : '0.88'}">${html(node.budget.slice(0, 26))}</text>
      <text x="${x + 12}" y="${y + 90}" font-size="10.5" font-weight="600" fill="${isStopped ? 'var(--paper, #ffffff)' : 'currentColor'}">${html(node.status.toUpperCase())}</text>
    </g>${arrow}`;
  }).join('');

  const gatesMarkup = PHI_ADMIT_GATES.map((gate, idx) => {
    const fixtureStage = stageList[idx];
    const label = fixtureStage?.name ? `${gate.label} (${fixtureStage.name})` : gate.label;
    const latency = Number.isFinite(Number(fixtureStage?.latency_us)) ? `${Number(fixtureStage.latency_us).toFixed(1)} us` : `${gate.budgetUs} us`;
    let gateState = 'passed';
    if (isVeto && gate.id === 'Phi_5') gateState = 'veto';
    else if (isVeto && idx > 4) gateState = 'skipped';
    return `<li class="enforce-funnel-gate is-${gateState}" data-gate="${html(gate.id)}">
      <span class="mono">${html(gate.id)}</span>
      <span>${html(label)}</span>
      <span class="mono">${gateState === 'veto' ? 'VETO (SAFE_HOLD)' : gateState === 'skipped' ? 'SKIPPED' : html(latency)}</span>
    </li>`;
  }).join('');

  return `<section class="dest-section enforce-funnel" data-outcome="${html(outcome)}" aria-labelledby="enforce-funnel-heading">
    <header class="enforce-funnel-header">
      <div>
        <h3 id="enforce-funnel-heading">Zone 3 Pre-Actuation Funnel &amp; Fail-Closed Phi_admit Gate</h3>
        <p class="dest-source">Modeled Zone 3A capability flow through Zone 3E target admission, PEP commit, oracle witness, and thaw readiness</p>
      </div>
      <div class="segment-toggle enforce-funnel-toggle" role="group" aria-label="Target PEP outcome simulation">
        <button type="button" class="segment-btn${!isVeto ? ' is-active' : ''}" data-action="ENFORCE_OUTCOME" data-value="admitted" aria-pressed="${!isVeto}">Admitted (&lt;= 500 us + &lt;= 2 ms)</button>
        <button type="button" class="segment-btn${isVeto ? ' is-active' : ''}" data-action="ENFORCE_OUTCOME" data-value="veto" aria-pressed="${isVeto}">Veto at Phi_5 (SAFE_HOLD)</button>
      </div>
    </header>

    <div class="enforce-funnel-budget" role="status">
      ${isVeto
        ? '<span class="status-tag status-warn">Phi_5 RejectedClockUncertain</span> <span>Pipeline stopped fail-closed before actuation; Kernel PEP, Independent Oracle, and Thaw/Undo O6 remain skipped (SAFE_HOLD).</span>'
        : `<span class="status-tag status-good">Admitted path</span> <span>Auth budget: <strong>${html(authSummary)}</strong> · PEP budget: <strong>&lt;= 2 ms</strong> target actuation ceiling.</span>`}
    </div>

    <div class="enforce-funnel-svg-wrap" role="region" aria-label="Zone 3 enforcement pipeline diagram" tabindex="0">
      <svg class="enforce-funnel-svg" viewBox="0 0 ${svgWidth} ${svgHeight}" role="img" aria-label="Zone 3 pipeline from Proposal O4 to Thaw O6 (${html(outcome)} outcome)">
        ${svgNodes}
      </svg>
    </div>

    <ol class="enforce-funnel-cards" aria-label="Zone 3 pipeline stage breakdown">
      ${pipelineNodes.map(node => `<li class="enforce-funnel-card is-${html(node.status)}" data-stage-id="${html(node.id)}">
        <div class="enforce-funnel-card-head">
          <span class="enforce-funnel-zone">${html(node.zone)}</span>
          <span class="status-tag ${node.status === 'veto' ? 'tag-failed status-warn' : node.status === 'skipped' ? 'status-warn' : node.status === 'standby' ? 'status-info' : 'status-good'}">${html(node.status.toUpperCase())}</span>
        </div>
        <strong>${html(node.step)}</strong>
        <p>${html(node.detail)}</p>
        <small class="mono">${html(node.budget)}</small>
      </li>`).join('')}
    </ol>

    <details class="recorded-source disclosure enforce-funnel-gates-disclosure">
      <summary>Phi_1..Phi_10 target admission predicate breakdown (${PHI_ADMIT_GATES.length} predicates)</summary>
      <ul class="enforce-funnel-gate-list">${gatesMarkup}</ul>
    </details>
  </section>`;
}

/**
 * Renders a Grafana-style Zone 3 containment and bystander heartbeat state timeline over t-2s..t+4s.
 * @param {Object} [state={}]
 * @param {Array<Object>} [containments=[]]
 * @param {Array<Object>} [heartbeats=[]]
 * @returns {string}
 */
export function enforcementStateTimeline(state = {}, containments = [], heartbeats = []) {
  const containmentList = Array.isArray(containments) ? containments : [];
  const heartbeatList = Array.isArray(heartbeats) ? heartbeats : [];
  const primary = containmentList[0] ?? {
    id: 'cont-001',
    target_cgroup: '/sys/fs/cgroup/system.slice/auth-service-prod-8f2.scope',
    primary_pid: 4892,
    mechanism: 'cgroup.freeze=1',
    enforcement_point: 'Zone 3B Target PEP node-03',
    containment_state: 'FROZEN',
    actuation_latency_ms: 1.15,
    collateral_bystander_count: 0,
    undo_receipt_id: 'thaw-receipt-sig-8f2a',
  };

  const bystanders = heartbeatList.length
    ? heartbeatList
    : [
        { workload: 'nginx-ingress', pid: null, state: 'RUNNING_HEALTHY', heartbeat_rtt_ms: null, cpu_pct: null, rss_mb: null, status: 'UNIMPACTED' },
        { workload: 'redis-cache', pid: null, state: 'RUNNING_HEALTHY', heartbeat_rtt_ms: null, cpu_pct: null, rss_mb: null, status: 'UNIMPACTED' },
        { workload: 'prometheus-node', pid: null, state: 'RUNNING_HEALTHY', heartbeat_rtt_ms: null, cpu_pct: null, rss_mb: null, status: 'UNIMPACTED' },
      ];

  const tracks = [
    {
      id: targetTrackId(primary),
      label: shortScopeName(primary.target_cgroup),
      role: 'Target scope',
      pid: primary.primary_pid ?? 'Unavailable',
      pinning: primary.primary_pid ? `pidfd_open(${primary.primary_pid}) + /proc/${primary.primary_pid}/stat + openat2 cgroup` : 'pidfd_open unavailable in fixture',
      mechanism: primary.mechanism ?? 'cgroup.freeze=1',
      rttText: Number.isFinite(Number(primary.actuation_latency_ms)) ? `${Number(primary.actuation_latency_ms).toFixed(2)} ms actuation` : 'Unavailable',
      resourceText: 'Isolated target cgroup v2',
      collateralText: `${primary.collateral_bystander_count ?? 0} bystander harm`,
      segments: [
        { from: -2, to: 0, label: 'UNFROZEN', tone: 'unfrozen' },
        { from: 0, to: 2.5, label: 'FROZEN cgroup v2', tone: 'frozen' },
        { from: 2.5, to: 4, label: 'THAWED', tone: 'thawed' },
      ],
    },
    ...bystanders.map((item) => {
      const workload = String(item.workload ?? 'bystander');
      return {
        id: workload,
        label: workload,
        role: 'Co-located bystander',
        pid: item.pid ?? 'Unavailable',
        pinning: 'Excluded from target cgroup containment scope (non-target bystander)',
        mechanism: 'None (zero freeze propagation)',
        rttText: Number.isFinite(Number(item.heartbeat_rtt_ms)) ? `${Number(item.heartbeat_rtt_ms).toFixed(2)} ms heartbeat RTT` : 'Unavailable in fixture',
        resourceText: Number.isFinite(Number(item.rss_mb)) && Number.isFinite(Number(item.cpu_pct))
          ? `${item.rss_mb} MB RSS · ${item.cpu_pct}% CPU`
          : 'Unavailable in fixture',
        collateralText: '0 bystander harm',
        segments: [
          { from: -2, to: 4, label: 'HEALTHY', tone: 'healthy' },
        ],
      };
    }),
  ];

  const selectedTrack = tracks.find(t => t.id === state?.enforceTrack) ?? tracks[0];
  const labelW = 196;
  const chartW = 540;
  const svgW = labelW + chartW + 24;
  const rowH = 34;
  const rowGap = 10;
  const topPad = 28;
  const svgH = topPad + tracks.length * (rowH + rowGap) + 12;
  const xForTime = t => labelW + ((t + 2) / 6) * chartW;
  const ticks = [-2, -1, 0, 1, 2, 3, 4];

  const axisMarkup = ticks.map(t => {
    const x = xForTime(t).toFixed(1);
    const tickLabel = t === 0 ? 't+0s (PEP)' : t < 0 ? `t${t}s` : `t+${t}s`;
    return `<line x1="${x}" y1="${topPad - 6}" x2="${x}" y2="${svgH - 8}" stroke="currentColor" stroke-opacity="${t === 0 ? '0.45' : '0.14'}" stroke-dasharray="${t === 0 ? 'none' : '3 3'}" />
      <text x="${x}" y="16" font-size="10.5" text-anchor="middle" font-weight="${t === 0 ? '700' : '500'}" fill="currentColor">${html(tickLabel)}</text>`;
  }).join('');

  const rowsMarkup = tracks.map((track, idx) => {
    const y = topPad + idx * (rowH + rowGap);
    const isSelected = track.id === selectedTrack.id;
    const segMarkup = track.segments.map(seg => {
      const x1 = xForTime(seg.from);
      const w = Math.max(4, xForTime(seg.to) - x1);
      const isFrozen = seg.tone === 'frozen';
      const isThawed = seg.tone === 'thawed';
      const fillOpacity = isFrozen ? '0.88' : isThawed ? '0.24' : seg.tone === 'healthy' ? '0.08' : '0.14';
      const textFill = isFrozen ? 'var(--paper, #ffffff)' : 'currentColor';
      return `<g class="enforce-timeline-seg is-${html(seg.tone)}">
        <rect x="${x1.toFixed(1)}" y="${y}" width="${w.toFixed(1)}" height="${rowH}" rx="4" fill="currentColor" fill-opacity="${fillOpacity}" stroke="currentColor" stroke-width="${isSelected ? '1.6' : '1'}" />
        <text x="${(x1 + 8).toFixed(1)}" y="${y + 21}" font-size="10.5" font-weight="600" fill="${textFill}">${html(seg.label)}</text>
      </g>`;
    }).join('');
    return `<g class="enforce-timeline-row${isSelected ? ' is-selected' : ''}" data-track-id="${html(track.id)}">
      <text x="8" y="${y + 16}" font-size="11.5" font-weight="${isSelected ? '700' : '600'}" fill="currentColor">${html(track.label)}</text>
      <text x="8" y="${y + 29}" font-size="10" fill="currentColor" opacity="0.7">${html(track.role)}</text>
      ${segMarkup}
    </g>`;
  }).join('');

  return `<section class="dest-section enforce-timeline" aria-labelledby="enforce-timeline-heading">
    <header class="enforce-timeline-header">
      <div>
        <h3 id="enforce-timeline-heading">Containment &amp; Bystander State Timeline (t-2s to t+4s)</h3>
        <p class="dest-source">Modeled cgroup v2 freeze &amp; thaw window alongside co-located bystanders (synthetic fixture)</p>
      </div>
      <div class="enforce-timeline-tracks" role="group" aria-label="Select workload track">
        ${tracks.map(track => {
          const active = track.id === selectedTrack.id;
          return `<button type="button" class="outline-button enforce-timeline-track-btn${active ? ' is-selected' : ''}" data-action="ENFORCE_TRACK" data-id="${html(track.id)}" aria-pressed="${active}">${html(track.label)}</button>`;
        }).join('')}
      </div>
    </header>

    <div class="enforce-timeline-svg-wrap" role="region" aria-label="Relative containment state timeline" tabindex="0">
      <svg class="enforce-timeline-svg" viewBox="0 0 ${svgW} ${svgH}" role="img" aria-label="State timeline from t-2s to t+4s comparing ${html(tracks.map(t => t.label).join(', '))}">
        ${axisMarkup}
        ${rowsMarkup}
      </svg>
    </div>

    <div class="enforce-timeline-detail" role="region" aria-label="Selected track telemetry detail" data-selected-track="${html(selectedTrack.id)}">
      <div class="enforce-timeline-detail-head">
        <strong>${html(selectedTrack.label)}</strong>
        <span class="status-tag status-good">${html(selectedTrack.collateralText)}</span>
      </div>
      <dl class="perspective-facts enforce-timeline-facts">
        <div><dt>Role</dt><dd>${html(selectedTrack.role)}</dd></div>
        <div><dt>PID</dt><dd class="mono">${html(String(selectedTrack.pid))}</dd></div>
        <div><dt>Heartbeat / Actuation RTT</dt><dd class="mono">${html(selectedTrack.rttText)}</dd></div>
        <div><dt>RSS / CPU</dt><dd class="mono">${html(selectedTrack.resourceText)}</dd></div>
        <div><dt>TOCTOU pinning</dt><dd class="mono">${html(selectedTrack.pinning)}</dd></div>
        <div><dt>Enforcement mechanism</dt><dd class="mono">${html(selectedTrack.mechanism)}</dd></div>
      </dl>
    </div>
  </section>`;
}

/**
 * Renders the searchable/scannable Zone 3 & Zone 0 enforcement point ledger table.
 * @param {Array<Object>} [containments=[]]
 * @param {Array<Object>} [stages=[]]
 * @returns {string}
 */
export function enforcementHookLedger(containments = [], stages = []) {
  const containmentList = Array.isArray(containments) ? containments : [];
  const stageList = Array.isArray(stages) ? stages : [];
  const primary = containmentList[0] ?? {};
  const targetCgroup = primary.target_cgroup ?? '/sys/fs/cgroup/system.slice/auth-service-prod-8f2.scope';
  const preflightUs = summarizeStageLatencyUs(stageList);
  const pepBudget = Number.isFinite(Number(primary.actuation_latency_ms))
    ? `${Number(primary.actuation_latency_ms).toFixed(2)} ms (<= 2.0 ms budget)`
    : '<= 2.0 ms stage budget';

  const rows = [
    {
      hook: 'cgroup.freeze',
      targetScope: targetCgroup,
      mechanism: primary.mechanism ?? 'cgroup.freeze=1 (cgroup v2 freezer)',
      latencyBudget: pepBudget,
      pepStatus: primary.containment_state ?? 'FROZEN (modeled)',
      statusTone: 'status-good',
      oracleNote: `ObservationOracle epoll (cgroup.events) · ${primary.collateral_bystander_count ?? 0} bystander impact`,
    },
    {
      hook: 'lsm/socket_connect',
      targetScope: `${shortScopeName(targetCgroup)} · outbound connect()`,
      mechanism: 'BPF_PROG_TYPE_LSM inline socket check (kargus_denied_cgroups)',
      latencyBudget: '<= 5.0 us L_obs budget',
      pepStatus: 'ENFORCING (modeled)',
      statusTone: 'status-good',
      oracleNote: `Verified in-kernel before userspace · ${preflightUs !== null ? `${preflightUs.toFixed(1)} us Phi_admit preflight` : 'fail-closed on map lookup miss'}`,
    },
    {
      hook: 'lsm/bprm_check_security',
      targetScope: 'Host workload execve boundary (5-tuple anchor)',
      mechanism: 'BPF_PROG_TYPE_LSM exec guard (bounded parent walk <= 8)',
      latencyBudget: '<= 5.0 us L_obs budget',
      pepStatus: 'ENFORCING (modeled)',
      statusTone: 'status-good',
      oracleNote: 'Captures ppid, uid, gid, comm & memfd fallback into 640 B ringbuf',
    },
    {
      hook: 'lsm/file_open',
      targetScope: 'Protected credential & policy path boundary',
      mechanism: 'BPF_PROG_TYPE_LSM file open denial on denied cgroup IDs',
      latencyBudget: '<= 5.0 us L_obs budget',
      pepStatus: 'ENFORCING (modeled)',
      statusTone: 'status-good',
      oracleNote: 'Zero dynamic heap allocation; per-CPU kargus_drops counter on pressure',
    },
    {
      hook: 'xdp_drop',
      targetScope: 'Node ingress NIC fast-path (Zone 0 XDP)',
      mechanism: 'XDP_DROP / redirect in driver hook prior to sk_buff',
      latencyBudget: '<= 5.0 us L_obs budget',
      pepStatus: 'STANDBY (modeled)',
      statusTone: 'status-info',
      oracleNote: 'Drops unauthorized peer traffic before socket stack; local drop counters retained',
    },
  ];

  return `<section class="dest-section enforce-ledger" aria-labelledby="enforce-ledger-heading">
    <header class="enforce-ledger-header">
      <div>
        <h3 id="enforce-ledger-heading">Enforcement Hook &amp; Kernel PEP Ledger (Modeled)</h3>
        <p class="dest-source">Zone 3B target admission mechanisms and Zone 0 in-kernel fast-path hooks (synthetic fixture, no live kernel writes)</p>
      </div>
      <span class="status-tag status-info">${rows.length} enforcement points</span>
    </header>
    <div class="dest-table-scroll enforce-ledger-scroll" role="region" aria-label="Enforcement hook ledger table" tabindex="0">
      <table class="dest-table enforce-ledger-table">
        <caption class="sr-only">Modeled enforcement hooks with target scope, mechanism, latency budget, PEP status, and independent oracle note</caption>
        <thead>
          <tr>
            <th scope="col">Enforcement hook</th>
            <th scope="col">Target scope</th>
            <th scope="col">Mechanism</th>
            <th scope="col" class="num">Latency budget</th>
            <th scope="col">PEP status</th>
            <th scope="col">Independent oracle note</th>
          </tr>
        </thead>
        <tbody>
          ${rows.map(row => `<tr>
            <th scope="row"><code class="mono">${html(row.hook)}</code></th>
            <td class="mono">${html(row.targetScope)}</td>
            <td>${html(row.mechanism)}</td>
            <td class="num mono">${html(row.latencyBudget)}</td>
            <td><span class="status-tag ${row.statusTone}">${html(row.pepStatus)}</span></td>
            <td>${html(row.oracleNote)}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>
  </section>`;
}
