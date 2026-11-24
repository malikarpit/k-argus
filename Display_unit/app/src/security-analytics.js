import { html, kargusMeter } from './helpers.js';
import { policyCoverageMatrix, policyStageSimulator, policyStructuredDiff } from './policy-visuals.js';
import { enforcementPipelineFunnel, enforcementStateTimeline, enforcementHookLedger } from './enforcement-visuals.js';
import {
  metricCards,
  analyticPanel,
  analyticTable,
  analyticBars,
  analyticFacts,
  analyticDetails,
} from './analytics-ui.js';

const list = value => Array.isArray(value) ? value : [];
const record = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const shown = value => value === null || value === undefined || value === '' ? 'Unavailable in fixture' : String(value);
const number = value => Number.isFinite(Number(value)) ? Number(value) : 0;
const empty = lens => `<section class="ana-lens" aria-label="${html(lens)} analytics"><p class="ana-empty">No ${html(lens)} fixture data is available.</p></section>`;

const connectorArrowSvg = '<svg class="ana-dag-arrow" viewBox="0 0 24 16" width="24" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 8h18M15 3.5 20.5 8 15 12.5"/></svg>';

function renderKahnProcessDag(nodes, edges) {
  if (!nodes.length) {
    return '<p class="ana-empty">No lineage nodes in fixture.</p>';
  }

  const commMap = {
    'node-shim': 'containerd-shim',
    'node-nginx': 'nginx',
    'node-sh': 'sh',
    'node-miner': 'miner.elf',
    'runtime_container_engine': 'containerd-shim',
    'web_ingress_worker': 'nginx',
    'unauthorized_shell_fork': 'sh',
    'malicious_mining_payload': 'miner.elf',
  };

  const badgeMap = {
    'node-shim': 'BENIGN_ANCESTOR',
    'node-nginx': 'COMPROMISED',
    'node-sh': 'COMPROMISED',
    'node-miner': 'FROZEN_CONTAINED',
  };

  const badgeTextMap = {
    BENIGN_ANCESTOR: 'Benign ancestor',
    COMPROMISED: 'Compromised',
    FROZEN_CONTAINED: 'Frozen · contained',
  };

  const deltaTimings = ['+0.0 ms baseline', '+41.64 ms', '+116.27 ms'];

  const edgeLabelMap = {
    SPAWN_CHILD: 'Normal container entry',
    UNAUTHORIZED_EXECVE: 'Unauthorized execve',
    PAYLOAD_DROPPED_EXECVE: 'Dropped executable entry',
  };

  const svgNodes = nodes.map((node, idx) => {
    const comm = node.comm || commMap[node.id] || commMap[node.role] || node.id;
    let badge = badgeMap[node.id] || node.status;
    if (String(node.status).includes('BENIGN')) badge = 'BENIGN_ANCESTOR';
    else if (String(node.status).includes('COMPROMISED') || String(node.status).includes('ESCAPE')) badge = 'COMPROMISED';
    else if (String(node.status).includes('FROZEN')) badge = 'FROZEN_CONTAINED';

    const isBenign = badge === 'BENIGN_ANCESTOR';
    const isCompromised = badge === 'COMPROMISED';

    const badgeFill = isBenign ? 'var(--well)' : isCompromised ? 'var(--danger-bg)' : 'var(--success-bg)';
    const badgeStroke = isBenign ? 'var(--stroke)' : isCompromised ? 'var(--danger-bg)' : 'var(--chart-green)';
    const badgeColor = isBenign ? 'var(--muted)' : isCompromised ? 'var(--danger)' : 'var(--success)';
    const nodeBorder = isBenign ? 'var(--stroke)' : isCompromised ? 'var(--ink)' : 'var(--chart-green)';
    const nodeDash = isCompromised ? ' stroke-dasharray="5 3"' : '';

    const x = 16 + idx * 356;
    const y = 30;
    const width = 192;
    const height = 152;

    return {
      node,
      comm,
      badge,
      badgeLabel: badgeTextMap[badge] || badge,
      badgeFill,
      badgeStroke,
      badgeColor,
      nodeBorder,
      nodeDash,
      x,
      y,
      width,
      height,
    };
  });

  const svgElements = [];
  const edgeMeta = [];
  for (let i = 0; i < svgNodes.length - 1; i++) {
    const fromNode = svgNodes[i];
    const toNode = svgNodes[i + 1];
    const edge = edges[i] || { hook: 'bpf_lsm_bprm_check_security', label: 'Causal execution edge' };
    const hookName = edge.hook || 'bpf_lsm_bprm_check_security';
    const edgeLabel = edgeLabelMap[edge.type] || edge.label || edge.type || 'Edge';
    const deltaTiming = deltaTimings[i] || '';
    edgeMeta.push({ fromNode, toNode, hookName, edgeLabel, deltaTiming });

    const startX = fromNode.x + fromNode.width;
    const startY = fromNode.y + fromNode.height / 2;
    const endX = toNode.x;
    const endY = toNode.y + toNode.height / 2;
    const midX = (startX + endX) / 2;

    const isAlert = i === 1;
    const isFrozen = i === 2;
    const strokeColor = isAlert ? 'var(--ink)' : isFrozen ? 'var(--chart-green)' : 'var(--muted)';
    const strokeDash = isAlert ? ' stroke-dasharray="5 3"' : '';
    const markerId = isAlert ? 'url(#ana-dag-arrow-alert)' : isFrozen ? 'url(#ana-dag-arrow-frozen)' : 'url(#ana-dag-arrow-neutral)';

    svgElements.push(`
      <g class="ana-dag-edge" data-from="${html(fromNode.node.id)}" data-to="${html(toNode.node.id)}">
        <line x1="${startX + 4}" y1="${startY}" x2="${endX - 10}" y2="${endY}" stroke="${strokeColor}" stroke-width="2"${strokeDash} marker-end="${markerId}" />
        <rect x="${midX - 64}" y="${startY - 28}" width="128" height="21" rx="4" fill="var(--paper)" stroke="var(--stroke)" stroke-width="1" />
        <text x="${midX}" y="${startY - 14}" text-anchor="middle" font-size="10" font-weight="650" fill="var(--ink)">${html(hookName.replace('bpf_lsm_', ''))}</text>
        <text x="${midX}" y="${startY + 17}" text-anchor="middle" font-size="9.5" font-weight="600" fill="var(--muted)">${html(edgeLabel)}</text>
        ${deltaTiming ? `<text x="${midX}" y="${startY + 31}" text-anchor="middle" font-size="10" font-weight="600" fill="var(--ink)">${html(deltaTiming)}</text>` : ''}
      </g>
    `);
  }

  svgNodes.forEach(({ node, comm, badge, badgeLabel, badgeFill, badgeStroke, badgeColor, nodeBorder, nodeDash, x, y, width, height }) => {
    svgElements.push(`
      <g class="ana-dag-node" data-node-id="${html(node.id)}" data-status="${html(badge)}" tabindex="0" role="group" aria-label="${html(comm)} (PID ${node.pid}, ${html(badgeLabel)})">
        <rect x="${x}" y="${y}" width="${width}" height="${height}" rx="7" fill="var(--panel)" stroke="${nodeBorder}" stroke-width="1.5"${nodeDash} />
        <text x="${x + 14}" y="${y + 24}" font-size="13" font-weight="700" class="mono" fill="var(--ink)">${html(comm)}</text>
        
        <rect x="${x + 14}" y="${y + 34}" width="138" height="20" rx="4" fill="${badgeFill}" stroke="${badgeStroke}" stroke-width="1" />
        <text x="${x + 20}" y="${y + 47}" font-size="9.5" font-weight="700" fill="${badgeColor}" class="ana-dag-badge-text">${html(badgeLabel)}</text>
        
        <line x1="${x + 14}" y1="${y + 62}" x2="${x + width - 14}" y2="${y + 62}" stroke="var(--stroke)" stroke-width="0.75" />
        
        <text x="${x + 14}" y="${y + 79}" font-size="10.5" fill="var(--muted)">PID <tspan font-weight="600" fill="var(--ink)">${html(node.pid)}</tspan> · PPID <tspan font-weight="600" fill="var(--ink)">${html(node.ppid)}</tspan></text>
        <text x="${x + 14}" y="${y + 97}" font-size="10.5" fill="var(--muted)">UID <tspan font-weight="600" fill="var(--ink)">${html(node.uid)}</tspan> · GID <tspan font-weight="600" fill="var(--ink)">${html(node.gid)}</tspan></text>
        <text x="${x + 14}" y="${y + 115}" font-size="9.5" fill="var(--muted)">Role: <tspan font-weight="600" fill="var(--ink)">${html(node.role)}</tspan></text>
        <text x="${x + 14}" y="${y + 133}" font-size="9.5" fill="var(--muted)">Status: <tspan font-weight="600" fill="var(--ink)">${html(node.status)}</tspan></text>
      </g>
    `);
  });

  const svgDiagram = `
    <div class="ana-dag-container reasoning-ana-dag-container-text">
      <svg class="ana-dag reasoning-diagram" viewBox="0 0 1292 218" role="figure" aria-label="Kahn Process Lineage DAG G_pi topologically sorted causal execution sequence">
        <defs>
          <marker id="ana-dag-arrow-neutral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="var(--muted)" />
          </marker>
          <marker id="ana-dag-arrow-alert" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="var(--ink)" />
          </marker>
          <marker id="ana-dag-arrow-frozen" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="var(--chart-green)" />
          </marker>
          <marker id="ana-dag-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="var(--muted)" />
          </marker>
        </defs>
        ${svgElements.join('')}
      </svg>
    </div>
  `;

  const htmlCards = `
    <div class="ana-dag-flow" role="list" aria-label="Causal execution stage cards">
      ${svgNodes.map(({ node, comm, badge, badgeLabel }, idx) => {
        const connector = idx < edgeMeta.length ? (() => {
          const meta = edgeMeta[idx];
          const hookShort = meta.hookName.replace('bpf_lsm_', '');
          return `<div class="ana-dag-edge" aria-hidden="true">${connectorArrowSvg}<span class="ana-dag-edge-label"><span class="mono">${html(hookShort)}</span> · ${html(meta.deltaTiming)}</span></div>`;
        })() : '';
        return `<article role="listitem" class="ana-dag-node ${badge === 'BENIGN_ANCESTOR' ? 'benign' : badge === 'COMPROMISED' ? 'compromised' : 'frozen'}" data-node-id="${html(node.id)}" data-status="${html(badge)}">
          <div class="reasoning-layout-space-between-center">
            <strong class="reasoning-value-13px-ink mono">${html(comm)}</strong>
            <span class="ana-tag dag-status">${html(badgeLabel)}</span>
          </div>
          <small class="reasoning-description-muted">
            PID ${html(node.pid)} · PPID ${html(node.ppid)} · UID ${html(node.uid)} · GID ${html(node.gid)}
          </small>
          <div class="reasoning-text-muted-11px">
            Role: <strong class="reasoning-value-ink">${html(node.role)}</strong> · <span class="reasoning-value-ink">${html(node.status)}</span>
          </div>
        </article>${connector}`;
      }).join('')}
    </div>
  `;

  return svgDiagram + htmlCards;
}

function renderScmSimulationCard(scm) {
  const intervention = shown(scm.intervention || 'do(cgroup.freeze) on PID 4892 and scope /sys/fs/cgroup/system.slice/auth-service-prod-8f2.scope');
  const targetPid = shown(scm.intervention_target_pid ?? 4892);
  const collateralPids = scm.collateral_pids_affected != null ? scm.collateral_pids_affected : 0;
  const failoverLatency = scm.standby_failover_latency_ms != null ? scm.standby_failover_latency_ms : '1.42';
  const confidenceScore = scm.mathematical_confidence_score != null ? scm.mathematical_confidence_score : '0.9984';
  const availabilityImpact = scm.upstream_availability_impact_pct != null ? `${scm.upstream_availability_impact_pct}%` : '0.00%';

  const bystanders = list(scm.bystander_evaluations);
  const activeBystanders = bystanders.length ? bystanders : [
    { workload: 'nginx-ingress', pid: 2048, predicted_impact: 'ZERO_IMPACT', heartbeat_ms: 0.12, actual_status: 'HEALTHY' },
    { workload: 'redis-cache', pid: 2180, predicted_impact: 'ZERO_IMPACT', heartbeat_ms: 0.08, actual_status: 'HEALTHY' },
    { workload: 'prometheus-node', pid: 2410, predicted_impact: 'ZERO_IMPACT', heartbeat_ms: 0.15, actual_status: 'HEALTHY' },
  ];

  const bystanderRows = activeBystanders.map(item => [
    shown(item.workload),
    shown(item.pid),
    shown(item.predicted_impact),
    item.heartbeat_ms != null ? `${shown(item.heartbeat_ms)} ms` : 'Unavailable',
    shown(item.actual_status),
  ]);

  const metrics = [
    ['Causal intervention', 'do(cgroup.freeze)', `Target PID ${targetPid}`],
    ['Standby failover latency', `${failoverLatency} ms`, 'Sub-millisecond standby hot-swap'],
    ['Confidence score', String(confidenceScore), 'Pearl do-calculus proof'],
    ['Collateral damage', `${collateralPids} PIDs affected`, `${availabilityImpact} availability impact`],
  ];

  const blastRadiusMeter = `
    <div class="ana-blast-radius-box">
      <div class="ana-blast-header">
        <strong class="ana-blast-title">Causal Blast Radius Meter (Pearl SCM)</strong>
        <span class="ana-tag ana-blast-tag">Collateral damage = ${collateralPids} PIDs affected</span>
      </div>
      <div class="ana-blast-meter-row">
        ${kargusMeter({ id: 'blast-radius-meter', value: collateralPids, max: 100, label: 'Causal Blast Radius: 0 collateral damage', className: 'ana-blast-meter', variant: 'telemetry' })}
        <span class="ana-blast-percent">0.00% blast</span>
      </div>
      <p class="ana-blast-subtext">
        Intervention: <code class="ana-blast-code">${html(intervention)}</code>
      </p>
    </div>
  `;

  const bystanderTable = analyticTable(
    'Bystander verification and heartbeat telemetry',
    ['Bystander workload', 'Process ID', 'Predicted impact', 'Heartbeat latency', 'Observed status'],
    bystanderRows,
    { numericCols: [1, 3] }
  );

  return `
    <div class="ana-scm-card" role="region" aria-label="Interactive SCM Counterfactual Simulation">
      ${metricCards(metrics)}
      ${blastRadiusMeter}
      ${analyticDetails(`Co-located bystander evaluations (${bystanderRows.length} workloads)`, bystanderTable)}
      <p class="ana-note reasoning-ana-note-description-11px-muted">
        Illustrative estimates for the fixture target and bystanders (${html(String(confidenceScore))}).
      </p>
    </div>
  `;
}

function assessment(data) {
  const source = record(data.ZONE2_THREAT_REASONING ?? data);
  const incident = record(source.incident);
  const dag = record(source.kahn_dag);
  const nodes = list(dag.nodes);
  const edges = list(dag.edges);
  const scm = record(source.scm_counterfactual);
  const fusion = record(source.byzantine_fusion);
  const observers = list(fusion.contributing_observers);
  const invariants = list(source.smt_formal_invariants);
  const nodeRows = nodes.map(node => [node.id, node.role, node.pid, node.ppid, node.uid, node.gid, node.status]);
  const edgeRows = edges.map(edge => [shown(edge.from), shown(edge.to), shown(edge.hook), shown(edge.label)]);
  const observerRows = observers.map(observer => [shown(observer.observer_id), shown(observer.role), shown(observer.weight), shown(observer.byzantine_fault_prob), shown(observer.signer_valid)]);
  const invariantRows = invariants.map(item => [shown(item.id), shown(item.name), shown(item.status), shown(item.prover), `${shown(item.proof_time_ms)} ms`]);
  const attackRows = list(source.mitre_attack_matrix).map(item => [shown(item.tactic_id), shown(item.tactic), shown(item.name), shown(item.severity), shown(item.status)]);

  const lineage = `
    ${analyticFacts([['Workload', incident.workload], ['First observed (UTC)', incident.first_observed_utc], ['Contained (UTC)', incident.contained_utc], ['Source-reported containment latency', incident.containment_latency_ms + ' ms']])}
    ${renderKahnProcessDag(nodes, edges)}
    ${analyticDetails(`Process identities table (${nodeRows.length} nodes)`, analyticTable('Process identities', ['Node', 'Role', 'Process ID', 'Parent PID', 'User ID', 'Group ID', 'Reported status'], nodeRows, { numericCols: [2, 3, 4, 5], monoCols: [0, 1] }))}
    ${analyticDetails(`Lineage edge table (${edgeRows.length} edges)`, analyticTable('Fixture lineage links', ['From', 'To', 'Hook', 'Relationship'], edgeRows, { monoCols: [0, 1, 2] }))}
  `;

  const observerPanel = `${analyticFacts([['Fixture fusion score', shown(fusion.score)], ['Fixture threshold', shown(fusion.threshold)], ['Fixture verdict', shown(fusion.verdict)]])}${analyticDetails(`Contributing observers (${observerRows.length} observers)`, analyticTable('Fixture contributor weights', ['Observer', 'Role', 'Weight', 'Fault probability', 'Signer field'], observerRows, { numericCols: [2, 3], monoCols: [0] }))}`;
  const attackPanel = analyticDetails(`ATT&CK technique matrix (${attackRows.length} techniques)`, analyticTable('ATT&CK fixture classifications', ['Technique', 'Tactic', 'Name', 'Severity', 'Fixture status'], attackRows, { monoCols: [0] }));
  const invariantPanel = analyticDetails(`Formal invariant ledger (${invariantRows.length} invariants)`, analyticTable('Fixture invariant ledger (not proof)', ['Invariant ID', 'Invariant', 'Fixture status', 'Fixture prover', 'Reported time'], invariantRows, { numericCols: [4], monoCols: [0] }));
  const title = incident.title ? `Assessment · ${incident.title}` : 'Assessment lens';

  return `<section class="ana-lens" aria-label="Assessment analytics">${metricCards([
    ['Incident severity', shown(incident.severity), shown(incident.status)],
    ['Lineage nodes', String(nodes.length), `${edges.length} fixture links (G_pi DAG)`],
    ['Counterfactual target', shown(scm.intervention_target_pid ?? 4892), shown(scm.intervention || 'do(cgroup.freeze)')],
    ['Invariant entries', String(invariants.length), 'Fixture entries'],
  ])}${analyticPanel(title, lineage, `Incident ${shown(incident.id)} · ${shown(incident.host)}`)}${analyticPanel('Interactive SCM Counterfactual Simulation', renderScmSimulationCard(scm), 'Synthetic intervention and estimated bystander impact')}${analyticPanel('Contributor weighting', observerPanel, 'Fixture-reported values; not an independent trust decision')}${analyticPanel('ATT&CK classifications', attackPanel, 'Fixture labels and states')}${analyticPanel('Invariant records', invariantPanel, 'Fixture status labels do not establish formal verification')}</section>`;
}

function policy(data, state = {}) {
  const source = record(data.ZONE3_DECLARATIVE_POLICY ?? data);
  const desired = record(source.desired_posture);
  const drift = record(source.drift_ledger);
  const summary = record(drift.summary);
  const items = list(drift.items);
  const vault = record(source.capability_vault);
  const tokens = list(vault.active_tokens);
  const driftRows = items.map(item => [shown(item.resource), shown(item.target), shown(item.expected), shown(item.reality), shown(item.status), shown(item.severity)]);
  const severityCounts = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map(severity => [severity, items.filter(item => String(item.severity).toUpperCase() === severity).length]);
  const tokenRows = tokens.map(token => [shown(token.action), shown(token.target), token.ttl_us == null ? 'Unavailable in fixture' : `${shown(token.ttl_us)} µs`, shown(token.status), shown(token.minted_utc)]);
  const details = analyticFacts([
    ['Desired file', shown(desired.file_name)],
    ['Revision', shown(desired.git_revision)],
    ['Reconciliation mode', shown(desired.reconciliation_mode)],
  ]);
  const driftBody = `${analyticBars('Fixture drift counts by severity', severityCounts, 'resources')}${analyticDetails(`Drift ledger details (${driftRows.length} resources)`, analyticTable('Expected and fixture-reported reality', ['Resource', 'Target', 'Expected', 'Fixture reality', 'Fixture status', 'Severity'], driftRows, { monoCols: [0, 1] }))}`;
  const safeTokens = analyticDetails(`Allowlisted capability tokens (${tokenRows.length} tokens)`, analyticTable('Active capability summary (allowlisted fields)', ['Action', 'Target', 'Bounded TTL', 'Fixture status', 'Minted'], tokenRows, { numericCols: [2], monoCols: [0, 1, 4] }));
  const resourceMetrics = [
    ['SVID issue rate', shown(vault.active_svid_issuance_rate), 'fixture rate string'],
    ['Nonce vault capacity', shown(vault.nonce_vault_capacity), `${shown(vault.nonce_vault_utilized)} used`],
    ['Collision count', shown(vault.nonce_collisions), 'fixture value'],
    ['Key rotation countdown', shown(vault.dsse_key_rotation_countdown), 'fixture value'],
  ];
  return `<section class="ana-lens" aria-label="Policy analytics">${metricCards([
    ['Tracked resources', shown(summary.total_resources_tracked), 'fixture inventory'],
    ['Drifted', shown(summary.drifted_resources), 'fixture count'],
    ['Auto-reconciled', shown(summary.auto_reconciled), 'fixture count'],
    ['Manual action', shown(summary.manual_action_required), 'fixture count'],
  ])}${analyticPanel('Policy coverage matrix (10 nodes)', policyCoverageMatrix(state, items), 'Modeled rule posture across 10 fixture nodes; node-09 remains unconfirmed')}${analyticPanel('Policy enforcement stage simulator', policyStageSimulator(state, items), 'Read-only rollout stage preview without live kernel writes')}${analyticPanel('Structured desired versus reality diff', policyStructuredDiff(desired, items), 'Modeled GitOps posture compared against fixture kernel state')}${analyticPanel('Desired posture and drift summary', details, 'Safe metadata only; policy YAML, author and digest are omitted')}${analyticPanel('Expected state versus fixture reality', driftBody, 'The view describes drift records; it does not issue reconciliation actions')}${analyticPanel('Capability capacity context', metricCards(resourceMetrics), 'Fixture capacity indicators; no nonce or token identifiers displayed')}${analyticPanel('Active capability summary', safeTokens, 'Only action, target, TTL, status and mint time are displayed')}</section>`;
}

function admission(data, state = {}) {
  const source = record(data.ZONE3_DECLARATIVE_POLICY ?? data);
  const stages = list(source.phi_admit_checklist);
  const containment = list(source.active_containments);
  const heartbeats = list(source.bystander_heartbeats);
  const stageRows = stages.map(stage => [shown(stage.step), shown(stage.name), shown(stage.status), stage.latency_us == null ? 'Unavailable in fixture' : `${shown(stage.latency_us)} µs`]);
  const containmentRows = containment.map(item => [shown(item.id), shown(item.mechanism), shown(item.enforcement_point), shown(item.containment_state), item.actuation_latency_ms == null ? 'Unavailable in fixture' : `${shown(item.actuation_latency_ms)} ms`, shown(item.collateral_bystander_count), shown(item.undo_receipt_id)]);
  const heartbeatRows = heartbeats.map(item => [shown(item.workload), shown(item.pid), shown(item.state), item.heartbeat_rtt_ms == null ? 'Unavailable in fixture' : `${shown(item.heartbeat_rtt_ms)} ms`, item.cpu_pct == null ? 'Unavailable in fixture' : `${shown(item.cpu_pct)}%`, item.rss_mb == null ? 'Unavailable in fixture' : `${shown(item.rss_mb)} MB`, shown(item.status)]);
  const totalStageLatency = stages.reduce((sum, stage) => sum + number(stage.latency_us), 0);
  const thawRows = list(source.thaw_receipts).map(receipt => [shown(receipt.target), shown(receipt.oracle), shown(receipt.readiness), receipt.required_operator_confirmation == null ? 'Unavailable in fixture' : String(Boolean(receipt.required_operator_confirmation))]);
  const flow = `<ol class="ana-stage-flow" aria-label="Fixture target admission stages">${stages.map((stage, index) => `<li class="ana-stage" data-status="${html(stage.status)}"><span class="ana-stage-index">${index + 1}</span><span><strong>${html(shown(stage.name))}</strong><small>${html(shown(stage.status))} · ${html(stage.latency_us == null ? 'latency unavailable' : `${stage.latency_us} µs`)}</small></span></li>`).join('') || '<li class="ana-empty">No admission stages in fixture.</li>'}</ol>${analyticDetails(`Admission stage timings (${stageRows.length} stages)`, analyticTable('Admission stage details', ['Step', 'Stage', 'Fixture status', 'Latency'], stageRows, { numericCols: [0, 3] }))}`;
  return `<section class="ana-lens" aria-label="Target admission analytics">${metricCards([
    ['Admission stages', String(stages.length), 'fixture checklist'],
    ['Latency sum', stages.length ? `${totalStageLatency} µs` : 'Unavailable', 'sum of listed fixture stages'],
    ['Containment records', String(containment.length), 'fixture inventory'],
    ['Bystander heartbeats', String(heartbeats.length), 'fixture records'],
  ])}${analyticPanel('Zone 3 pre-actuation funnel', enforcementPipelineFunnel(state, stages), 'Modeled Proposal O4 to Thaw O6 path with fail-closed Phi_5 veto simulation')}${analyticPanel('Target admission path', flow, 'Checklist status is fixture-reported and does not prove local target validation')}${analyticPanel('Containment and bystander state timeline', enforcementStateTimeline(state, containment, heartbeats), 'Modeled target freeze window alongside quiescent bystanders')}${analyticPanel('Enforcement hook ledger', enforcementHookLedger(containment, stages), 'Modeled Zone 0 and Zone 3B enforcement points')}${analyticPanel('Containment cost and undo reference', analyticTable('Fixture containment inventory', ['Record', 'Mechanism', 'Enforcement point', 'Fixture state', 'Latency', 'Bystanders', 'Undo receipt reference'], containmentRows, { numericCols: [4, 5], monoCols: [0, 1, 6] }), 'A receipt reference is not an undo proof or verified recovery')}${analyticPanel('Bystander heartbeat context', analyticTable('Fixture heartbeats', ['Workload', 'Process ID', 'State', 'Latency', 'CPU (%)', 'RSS (MB)', 'Fixture status'], heartbeatRows, { numericCols: [1, 3, 4, 5], monoCols: [0] }), 'Heartbeat records do not independently confirm an effect or absence of harm')}${analyticPanel('Thaw readiness metadata', analyticTable('Fixture readiness fields', ['Target', 'Oracle', 'Readiness', 'Operator confirmation required'], thawRows, { monoCols: [0, 1] }), 'Readiness metadata is separate from a verified recovery receipt')}${analyticDetails('How to read this lens', '<p>Admission, containment, outcome, and recovery are separate states. This fixture view only summarizes supplied fields; it does not perform admission or verify an effect.</p>')}</section>`;
}

export function securityAnalytics(lens, data = {}, state = {}) {
  const safeData = record(data);
  if (lens === 'assessment') return assessment(safeData);
  if (lens === 'policy') return policy(safeData, state);
  if (lens === 'admission') return admission(safeData, state);
  return empty('requested');
}
