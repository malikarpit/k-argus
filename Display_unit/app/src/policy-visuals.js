import { html } from './helpers.js';

const POLICY_RULES = [
  {
    id: 'cgroup-freeze',
    label: 'cgroup.freeze isolation',
    zone: 'Zone 3E Target PEP',
    expected: '0 (UNFROZEN) · 1 on hold',
    resourceKey: 'cgroup.freeze',
  },
  {
    id: 'xdp-egress',
    label: 'xdp_map egress_filter',
    zone: 'Zone 0 / 3E XDP',
    expected: 'STRICT_DROP_UNAUTH',
    resourceKey: 'bpf_map: egress_rules',
  },
  {
    id: 'lsm-bprm',
    label: 'bpf_lsm bprm_check',
    zone: 'Zone 0 eBPF LSM',
    expected: 'ENFORCING (stack <= 512 B)',
    resourceKey: null,
  },
  {
    id: 'nic-eth0',
    label: 'nic eth0 port lock',
    zone: 'Zone 0 XDP filter',
    expected: 'PORT_443_ONLY',
    resourceKey: 'xdp_filter: interface eth0',
  },
  {
    id: 'file-open',
    label: 'file_open credential guard',
    zone: 'Zone 0 eBPF LSM',
    expected: 'AUDIT_AND_RESTRICT',
    resourceKey: null,
  },
];

const POLICY_NODES = [
  { id: 'node-01', workload: 'gateway-a', role: 'Ingress' },
  { id: 'node-02', workload: 'worker-b', role: 'Worker' },
  { id: 'node-03', workload: 'auth-service', role: 'Target' },
  { id: 'node-04', workload: 'worker-d', role: 'Worker' },
  { id: 'node-05', workload: 'relay-b', role: 'Relay' },
  { id: 'node-06', workload: 'metrics-a', role: 'Collector' },
  { id: 'node-07', workload: 'assessor-c', role: 'Peer' },
  { id: 'node-08', workload: 'gateway-h', role: 'API' },
  { id: 'node-09', workload: 'worker-i', role: 'Stale' },
  { id: 'node-10', workload: 'worker-j', role: 'Worker' },
];

const STATUS_LABELS = {
  enforced: 'Enforced',
  audit: 'Audit',
  drifted: 'Drifted',
  unconfirmed: 'Unconfirmed',
};

const FILTER_OPTIONS = [
  ['all', 'All'],
  ['enforced', 'Enforced'],
  ['audit', 'Audit'],
  ['drifted', 'Drifted'],
  ['unconfirmed', 'Unconfirmed'],
];

const SIM_MODES = [
  {
    id: 'observe',
    label: 'Observe (Audit)',
    short: 'Observe',
    summary: 'Passive eBPF ringbuf telemetry and drift logging without blocking syscalls or egress.',
    blockedNote: '0 blocked (audit-only trace)',
    pidsAffected: '1 traced (PID 4892 · miner.elf)',
    bystanders: '0 impacted',
    rollbackSafety: 'Instant · zero kernel policy writes',
  },
  {
    id: 'dry-run',
    label: 'Dry-Run (Simulate Drop)',
    short: 'Dry-Run',
    summary: 'Evaluates Phi_1..Phi_10 and simulates XDP/LSM policy matches in Zone 2 without mutating kernel maps.',
    blockedNote: '2 egress/port + 1 exec would block (simulated)',
    pidsAffected: '1 candidate (PID 4892 · auth-service-prod-8f2.scope)',
    bystanders: '0 impacted (SCM G_bar_A verified)',
    rollbackSafety: 'Zero mutation · candidate discarded after dry-run',
  },
  {
    id: 'enforce',
    label: 'Enforce (Kernel PEP Block)',
    short: 'Enforce',
    summary: 'Applies cgroup.freeze and kargus_denied_cgroups updates after target-local Phi_admit pass.',
    blockedNote: '3 active controls enforced (modeled PEP)',
    pidsAffected: '1 contained (PID 4892 · FROZEN)',
    bystanders: '0 impacted (nginx-ingress, redis-cache healthy)',
    rollbackSafety: 'Reversible · SAFE_HOLD + authorized undo receipt',
  },
];

function findDriftItem(driftItems, resourceKey) {
  if (!resourceKey || !Array.isArray(driftItems)) return null;
  return driftItems.find(item => String(item?.resource ?? '') === resourceKey) ?? null;
}

function resolveCell(rule, node, driftItems) {
  if (node.id === 'node-09') {
    return {
      status: 'unconfirmed',
      expected: rule.expected,
      reality: 'Sensor stale · no current kernel map readback',
      note: 'Host link status is unknown; policy compliance cannot be inferred.',
    };
  }
  if (node.id === 'node-03') {
    const match = findDriftItem(driftItems, rule.resourceKey);
    if (match) {
      const isDrifted = String(match.status ?? '').includes('DRIFT');
      return {
        status: isDrifted ? 'drifted' : 'enforced',
        expected: String(match.expected ?? rule.expected),
        reality: String(match.reality ?? 'Unavailable'),
        note: isDrifted
          ? `Modeled drift (${match.severity ?? 'HIGH'}): ${match.target ?? rule.label}.`
          : `Auto-contained security hold (${match.status ?? 'FROZEN'}) on ${match.target ?? node.workload}.`,
      };
    }
    return {
      status: 'enforced',
      expected: rule.expected,
      reality: rule.id === 'lsm-bprm' ? 'ATTACHED_ENFORCING (2,841 insns)' : 'Enforced on auth-service',
      note: 'Active Zone 0 LSM policy attachment in fixture.',
    };
  }
  if (rule.id === 'file-open' || (rule.id === 'nic-eth0' && ['node-05', 'node-07'].includes(node.id))) {
    return {
      status: 'audit',
      expected: rule.expected,
      reality: 'AUDIT_ONLY (no drop flag)',
      note: 'Observed in audit mode; kernel enforcement remains read-only.',
    };
  }
  return {
    status: 'enforced',
    expected: rule.expected,
    reality: `${rule.expected} (matched in model)`,
    note: 'Desired posture and modeled kernel map state align.',
  };
}

function statusGlyphSvg(status) {
  if (status === 'enforced') {
    return '<svg class="policy-matrix-glyph" width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="2" width="10" height="10" rx="2" fill="currentColor" fill-opacity="0.16"/><path d="M4.5 7.2 6.3 9l3.4-3.8"/></svg>';
  }
  if (status === 'drifted') {
    return '<svg class="policy-matrix-glyph" width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="7,1.5 12.5,11.5 1.5,11.5" fill="currentColor" fill-opacity="0.18"/><path d="M7 5.2v2.8M7 9.8h.01"/></svg>';
  }
  if (status === 'audit') {
    return '<svg class="policy-matrix-glyph" width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="7" cy="7" r="4.5"/><circle cx="7" cy="7" r="1.5" fill="currentColor" stroke="none"/></svg>';
  }
  return '<svg class="policy-matrix-glyph" width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-dasharray="2 2" aria-hidden="true"><rect x="2.2" y="2.2" width="9.6" height="9.6" rx="2"/><path d="M5 7h4" stroke-dasharray="none"/></svg>';
}

/**
 * Renders an interactive Policy x Node/Workload coverage grid with status filters and cell inspection.
 * @param {object} [state]
 * @param {Array<object>} [driftItems]
 * @returns {string}
 */
export function policyCoverageMatrix(state = {}, driftItems = []) {
  const filter = FILTER_OPTIONS.some(([id]) => id === state?.policyStatusFilter)
    ? state.policyStatusFilter
    : 'all';

  const cells = new Map();
  const counts = { all: 0, enforced: 0, audit: 0, drifted: 0, unconfirmed: 0 };
  for (const rule of POLICY_RULES) {
    for (const node of POLICY_NODES) {
      const id = `${rule.id}:${node.id}`;
      const resolved = resolveCell(rule, node, driftItems);
      cells.set(id, { id, rule, node, ...resolved });
      counts.all += 1;
      counts[resolved.status] += 1;
    }
  }

  const defaultId = cells.has('xdp-egress:node-03') ? 'xdp-egress:node-03' : 'cgroup-freeze:node-03';
  const selectedId = cells.has(state?.policyCell) ? state.policyCell : defaultId;
  const active = cells.get(selectedId);

  return `<section class="policy-matrix-panel" aria-label="Policy coverage matrix">
    <div class="policy-matrix-toolbar">
      <div class="policy-matrix-filters" role="group" aria-label="Filter matrix cells by status">
        ${FILTER_OPTIONS.map(([id, label]) => {
          const pressed = filter === id;
          return `<button type="button" class="kg-filter-pill policy-matrix-filter" data-action="POLICY_STATUS_FILTER" data-value="${id}" aria-pressed="${pressed}">${html(label)} <span class="num">${counts[id]}</span></button>`;
        }).join('')}
      </div>
      <div class="policy-matrix-legend" aria-label="Cell status key">
        <span class="policy-matrix-legend-item" data-status="enforced">${statusGlyphSvg('enforced')} Enforced</span>
        <span class="policy-matrix-legend-item" data-status="audit">${statusGlyphSvg('audit')} Audit</span>
        <span class="policy-matrix-legend-item" data-status="drifted">${statusGlyphSvg('drifted')} Drifted</span>
        <span class="policy-matrix-legend-item" data-status="unconfirmed">${statusGlyphSvg('unconfirmed')} Unconfirmed</span>
      </div>
    </div>
    <div class="policy-matrix-scroll" role="region" aria-label="Policy rules across nodes 01 to 10" tabindex="0">
      <table class="policy-matrix-table">
        <thead>
          <tr>
            <th scope="col">Policy rule</th>
            ${POLICY_NODES.map(node => `<th scope="col" class="policy-matrix-col" title="${html(node.id)} · ${html(node.workload)}">${html(node.id.replace('node-', 'N'))}<small>${html(node.role)}</small></th>`).join('')}
          </tr>
        </thead>
        <tbody>
          ${POLICY_RULES.map(rule => `<tr>
            <th scope="row" class="policy-matrix-rule"><span class="mono">${html(rule.label)}</span><small>${html(rule.zone)}</small></th>
            ${POLICY_NODES.map(node => {
              const id = `${rule.id}:${node.id}`;
              const cell = cells.get(id);
              const isSelected = id === selectedId;
              const matches = filter === 'all' || cell.status === filter;
              return `<td><button type="button" class="policy-matrix-cell" data-action="POLICY_CELL" data-id="${html(id)}" data-status="${html(cell.status)}" data-selected="${isSelected}" data-dimmed="${!matches}" aria-pressed="${isSelected}" aria-label="${html(rule.label)} on ${html(node.id)} (${html(node.workload)}): ${html(STATUS_LABELS[cell.status])}" title="${html(rule.label)} · ${html(node.id)}: ${html(cell.reality)}">${statusGlyphSvg(cell.status)}<span class="sr-only">${html(STATUS_LABELS[cell.status])}</span></button></td>`;
            }).join('')}
          </tr>`).join('')}
        </tbody>
      </table>
    </div>
    <div class="policy-matrix-detail" role="region" aria-live="polite" aria-label="Selected policy matrix cell">
      <div class="policy-matrix-detail-head">
        <div>
          <strong class="mono">${html(active.rule.label)}</strong>
          <span>${html(active.node.id)} (${html(active.node.workload)}) · ${html(active.rule.zone)}</span>
        </div>
        <span class="status-tag policy-matrix-status" data-status="${html(active.status)}">${html(STATUS_LABELS[active.status])}</span>
      </div>
      <dl class="perspective-facts policy-matrix-facts">
        <div><dt>Expected posture</dt><dd class="mono">${html(active.expected)}</dd></div>
        <div><dt>Modeled kernel reality</dt><dd class="mono">${html(active.reality)}</dd></div>
        <div><dt>Read-only boundary</dt><dd>${html(active.note)} Read-only synthetic model.</dd></div>
      </dl>
    </div>
  </section>`;
}

/**
 * Renders an interactive Observe -> Dry-Run -> Enforce stage simulator with SVG impact funnel.
 * @param {object} [state]
 * @param {Array<object>} [driftItems]
 * @returns {string}
 */
export function policyStageSimulator(state = {}, driftItems = []) {
  const activeId = SIM_MODES.some(mode => mode.id === state?.policySimMode) ? state.policySimMode : 'observe';
  const activeIndex = SIM_MODES.findIndex(mode => mode.id === activeId);
  const activeMode = SIM_MODES[activeIndex];
  const driftedCount = Array.isArray(driftItems)
    ? driftItems.filter(item => String(item?.status ?? '').includes('DRIFT')).length
    : 2;

  const boxXs = [16, 214, 412];
  const svgNodes = SIM_MODES.map((mode, idx) => {
    const x = boxXs[idx];
    const reached = idx <= activeIndex;
    const isCurrent = idx === activeIndex;
    return `<g class="policy-sim-stage${reached ? ' is-reached' : ''}${isCurrent ? ' is-current' : ''}">
      <rect x="${x}" y="14" width="164" height="52" rx="6"/>
      <text x="${x + 14}" y="35" class="policy-sim-stage-title">${idx + 1}. ${html(mode.short)}</text>
      <text x="${x + 14}" y="53" class="policy-sim-stage-meta">${idx === 0 ? 'Audit ringbuf' : idx === 1 ? 'Phi_admit dry-run' : 'PEP cgroup + BPF'}</text>
    </g>`;
  }).join('');

  return `<section class="policy-sim-panel" aria-label="Policy rollout simulator">
    <div class="policy-sim-header">
      <div class="segment-toggle policy-sim-tabs" role="group" aria-label="Policy rollout stage">
        ${SIM_MODES.map(mode => `<button type="button" class="policy-sim-btn${mode.id === activeId ? ' is-active' : ''}" data-action="POLICY_SIM_MODE" data-value="${mode.id}" aria-pressed="${mode.id === activeId}">${html(mode.label)}</button>`).join('')}
      </div>
      <span class="capture-chip">Synthetic model · no live actuation (${driftedCount} drifted rules)</span>
    </div>
    <div class="policy-sim-diagram-wrap">
      <svg class="policy-sim-svg" viewBox="0 0 592 80" role="img" aria-label="Policy enforcement progression: Observe, Dry-Run, Enforce. Selected: ${html(activeMode.label)}">
        <line x1="180" y1="40" x2="214" y2="40" class="policy-sim-link${activeIndex >= 1 ? ' is-reached' : ''}"/>
        <polygon points="208,35 214,40 208,45" class="policy-sim-arrow${activeIndex >= 1 ? ' is-reached' : ''}"/>
        <line x1="378" y1="40" x2="412" y2="40" class="policy-sim-link${activeIndex >= 2 ? ' is-reached' : ''}"/>
        <polygon points="406,35 412,40 406,45" class="policy-sim-arrow${activeIndex >= 2 ? ' is-reached' : ''}"/>
        ${svgNodes}
      </svg>
    </div>
    <p class="policy-sim-summary">${html(activeMode.summary)}</p>
    <dl class="card-strip policy-sim-metrics">
      <div><dt>Modeled affected PIDs</dt><dd class="mono">${html(activeMode.pidsAffected)}</dd></div>
      <div><dt>Egress &amp; exec effect</dt><dd>${html(activeMode.blockedNote)}</dd></div>
      <div><dt>Collateral bystanders</dt><dd class="num">${html(activeMode.bystanders)}</dd></div>
      <div><dt>Rollback safety</dt><dd>${html(activeMode.rollbackSafety)}</dd></div>
    </dl>
  </section>`;
}

/**
 * Renders a structured row-by-row desired-vs-reality policy diff table.
 * @param {object} [desired]
 * @param {Array<object>} [driftItems]
 * @returns {string}
 */
export function policyStructuredDiff(desired = {}, driftItems = []) {
  const rows = Array.isArray(driftItems) && driftItems.length
    ? driftItems
    : [
        {
          resource: 'bpf_map: egress_rules',
          target: 'xdp_map:egress_filter:ip=198.51.100.180',
          expected: 'STRICT_DROP_UNAUTH',
          reality: 'PERMIT_ALL',
          status: 'DRIFT_DETECTED',
          severity: 'CRITICAL',
        },
        {
          resource: 'xdp_filter: interface eth0',
          target: 'nic:eth0:open_ports',
          expected: 'PORT_443_ONLY',
          reality: 'OPEN_PORT_8080',
          status: 'DRIFT_DETECTED',
          severity: 'HIGH',
        },
        {
          resource: 'cgroup.freeze',
          target: 'cgroup:/sys/fs/cgroup/system.slice/auth-service-prod-8f2.scope',
          expected: '0 (UNFROZEN)',
          reality: '1 (FROZEN)',
          status: 'AUTO_CONTAINED_SECURITY_HOLD',
          severity: 'INFO',
        },
      ];

  const fileName = desired?.file_name ?? 'prod-tier1-enforcement.yaml';
  const revision = desired?.git_revision ?? '4a2f8c9b';
  const mode = desired?.reconciliation_mode ?? 'AUTOMATED_FAIL_CLOSED';

  return `<section class="policy-diff-panel" aria-label="Structured desired versus reality diff">
    <div class="policy-diff-meta">
      <span>Spec <code class="mono">${html(fileName)}</code> · rev <code class="mono">${html(revision)}</code></span>
      <span>Mode: <code class="mono">${html(mode)}</code> · Read-only synthetic diff</span>
    </div>
    <div class="dest-table-scroll" role="region" aria-label="Policy posture mismatches" tabindex="0">
      <table class="dest-table policy-diff-table">
        <thead>
          <tr>
            <th scope="col">Resource</th>
            <th scope="col">Target</th>
            <th scope="col">Desired (GitOps)</th>
            <th scope="col">Kernel reality (fixture)</th>
            <th scope="col">Severity</th>
            <th scope="col">Status</th>
          </tr>
        </thead>
        <tbody>
          ${rows.map(item => {
            const status = String(item?.status ?? 'UNKNOWN');
            const severity = String(item?.severity ?? 'INFO');
            const isDrift = status.includes('DRIFT');
            return `<tr class="policy-diff-row${isDrift ? ' kg-diff-row' : ''}" data-status="${html(status)}" data-severity="${html(severity)}">
              <th scope="row" class="mono">${html(item?.resource ?? 'Unavailable')}</th>
              <td class="mono">${html(item?.target ?? 'Unavailable')}</td>
              <td class="mono policy-diff-expected">${html(item?.expected ?? 'Unavailable')}</td>
              <td class="mono policy-diff-reality">${html(item?.reality ?? 'Unavailable')}</td>
              <td><span class="status-tag policy-diff-badge" data-severity="${html(severity)}">${html(severity)}</span></td>
              <td><span class="status-tag policy-diff-status" data-drift="${isDrift}">${html(status)}</span></td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>
  </section>`;
}
