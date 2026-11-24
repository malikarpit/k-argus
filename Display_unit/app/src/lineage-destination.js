import { html, specRefsDetails, truncateHash } from './helpers.js';
import { evaluateRecordJoin, hasSyntheticProposalPrefix } from './join-guard.js';
import { EVIDENCE_PATH_CAPTURE, RECORDED_EVIDENCE } from './recorded-evidence.js';
import { inspectionEndpoints } from './inspection-contract.js';

const PLANES = [
  ['all', 'All planes'],
  ['observed_process_parent', 'Process parent (5-tuple)'],
  ['evidence_lifecycle', 'Evidence lifecycle (O0→O6)'],
  ['service_dependency', 'Service dependency'],
];

const CLAIM_CLASSES = {
  causal: { label: 'Causal claim', tone: 'status-good', rule: 'Local process lineage with complete 5-tuple anchor; never inferred across hosts.' },
  communication: { label: 'Communication attempt', tone: 'tag-info status-info', rule: 'Socket connect() or network path attempt; does not prove session or causal execution.' },
  delivery: { label: 'Evidence delivery', tone: 'tag-info status-info', rule: 'Signed DSSE relay, ACK, custody, or assessor receipt; RemoteObservationOnly (zero authority).' },
  proposal: { label: 'Proposal / recommendation', tone: 'status-warn', rule: 'Zone 2 assessment proposal (O4); distinct from Zone 3 authorization and target admission.' },
};

const PROCESS_ANCHORS = {
  'proc-shim': {
    label: 'containerd-shim',
    scope: 'Synthetic / modeled (node-03)',
    processAnchor: {
      hostBootUuid: '9a4f1b2c-8d3e-4c11-a012-000000000003',
      cgroupUuid: 'cg-auth-service-prod-8f2',
      pidfdBirthNsec: '1000001024',
      hostPid: '1024',
      mntNsId: '4026532101',
    },
    runId: 'INC-2048',
    targetReference: '1'.repeat(64),
  },
  'proc-nginx': {
    label: 'nginx',
    scope: 'Synthetic / modeled (node-03)',
    processAnchor: {
      hostBootUuid: '9a4f1b2c-8d3e-4c11-a012-000000000003',
      cgroupUuid: 'cg-auth-service-prod-8f2',
      pidfdBirthNsec: '1000421800',
      hostPid: '2048',
      mntNsId: '4026532101',
    },
    runId: 'INC-2048',
    targetReference: '1'.repeat(64),
  },
  'proc-sh': {
    label: 'sh',
    scope: 'Synthetic / modeled (node-03)',
    processAnchor: {
      hostBootUuid: '9a4f1b2c-8d3e-4c11-a012-000000000003',
      cgroupUuid: 'cg-auth-service-prod-8f2',
      pidfdBirthNsec: '1004890020',
      hostPid: '4890',
      mntNsId: '4026532101',
    },
    runId: 'INC-2048',
    targetReference: '1'.repeat(64),
  },
  'proc-miner': {
    label: 'miner.elf',
    scope: 'Synthetic / modeled (node-03)',
    processAnchor: {
      hostBootUuid: '9a4f1b2c-8d3e-4c11-a012-000000000003',
      cgroupUuid: 'cg-auth-service-prod-8f2',
      pidfdBirthNsec: '1004892850',
      hostPid: '4892',
      mntNsId: '4026532101',
    },
    runId: 'INC-2048',
    targetReference: '1'.repeat(64),
  },
  'proc-d12-sleep': {
    label: 'sleep (D12/M2 retained)',
    scope: 'Retained D12/M2 (parent unconfirmed)',
    processAnchor: {
      hostBootUuid: null,
      cgroupUuid: null,
      pidfdBirthNsec: null,
      hostPid: null,
      mntNsId: null,
    },
    runId: 'd12-a-to-b',
    targetReference: EVIDENCE_PATH_CAPTURE.paths['a-to-b'].eventReference,
  },
};

function buildAllEdges() {
  const d12 = EVIDENCE_PATH_CAPTURE.paths['a-to-b'];
  const arm64 = EVIDENCE_PATH_CAPTURE.paths['arm64-a-to-b'];
  const normal = RECORDED_EVIDENCE.cases[1];

  const fiveTupleJoin = (parentId, childId) => {
    const p = PROCESS_ANCHORS[parentId];
    const c = PROCESS_ANCHORS[childId];
    const parentValid = evaluateRecordJoin(p, p, { requireFiveTuple: true });
    const childValid = evaluateRecordJoin(c, c, { requireFiveTuple: true });
    if (!parentValid.joined) return parentValid;
    if (!childValid.joined) return childValid;
    if (p.processAnchor.hostBootUuid !== c.processAnchor.hostBootUuid) {
      return { joined: false, status: 'provisional_unjoined', label: 'Provisional / unjoined', code: 'boot-mismatch', reason: 'hostBootUuid mismatch across parent/child' };
    }
    return { joined: true, status: 'joined', label: 'Exact join verified', code: null, reason: null };
  };

  return [
    {
      id: 'pp-1',
      plane: 'observed_process_parent',
      hop: 1,
      from: 'containerd-shim (PID 1024)',
      to: 'nginx (PID 2048)',
      claimType: 'causal',
      anchor: PROCESS_ANCHORS['proc-nginx'].processAnchor,
      join: fiveTupleJoin('proc-shim', 'proc-nginx'),
      howKnown: 'Synthetic eBPF clone/exec trace on node-03 with complete 5-tuple process anchor (hostBootUuid, cgroupUuid, pidfdBirthNsec, hostPid, mntNsId).',
      source: 'Synthetic / modeled · INC-2048',
    },
    {
      id: 'pp-2',
      plane: 'observed_process_parent',
      hop: 2,
      from: 'nginx (PID 2048)',
      to: 'sh (PID 4890)',
      claimType: 'causal',
      anchor: PROCESS_ANCHORS['proc-sh'].processAnchor,
      join: fiveTupleJoin('proc-nginx', 'proc-sh'),
      howKnown: 'Synthetic bpf_lsm_bprm_check_security fork/exec observation sharing hostBootUuid, cgroupUuid, and mntNsId with distinct pidfdBirthNsec.',
      source: 'Synthetic / modeled · INC-2048',
    },
    {
      id: 'pp-3',
      plane: 'observed_process_parent',
      hop: 3,
      from: 'sh (PID 4890)',
      to: 'miner.elf (PID 4892)',
      claimType: 'causal',
      anchor: PROCESS_ANCHORS['proc-miner'].processAnchor,
      join: fiveTupleJoin('proc-sh', 'proc-miner'),
      howKnown: 'Synthetic bpf_lsm_bprm_check_security payload execution with monotonic pidfdBirthNsec and matching cgroupUuid.',
      source: 'Synthetic / modeled · INC-2048',
    },
    {
      id: 'pp-missing',
      plane: 'observed_process_parent',
      hop: 1,
      from: 'unknown_parent (missing anchor)',
      to: 'sleep (D12/M2 retained)',
      claimType: 'causal',
      anchor: PROCESS_ANCHORS['proc-d12-sleep'].processAnchor,
      join: evaluateRecordJoin(PROCESS_ANCHORS['proc-d12-sleep'], PROCESS_ANCHORS['proc-d12-sleep'], { requireFiveTuple: true }),
      howKnown: 'Retained D12/M2 export records eventReference only without 5-tuple process anchor; parent lineage remains unconfirmed.',
      source: 'Retained D12/M2 · Unconfirmed parent',
    },
    {
      id: 'el-1',
      plane: 'evidence_lifecycle',
      hop: 1,
      from: 'O0 · Kernel observation',
      to: 'O2 · Signed DSSE evidence',
      claimType: 'delivery',
      anchor: null,
      join: evaluateRecordJoin(
        { runId: normal.runId, targetReference: d12.eventReference },
        { runId: normal.runId, targetReference: d12.eventReference }
      ),
      howKnown: `D12/M2 original DSSE envelope (${truncateHash(d12.envelopeSha256)}) matched to exec marker (${truncateHash(d12.eventReference)}).`,
      source: `Retained D12/M2 · Verifier ${truncateHash(EVIDENCE_PATH_CAPTURE.verificationSha256)}`,
    },
    {
      id: 'el-2',
      plane: 'evidence_lifecycle',
      hop: 2,
      from: 'O2 · Signed DSSE evidence',
      to: 'O4 · Assessment proposal (prop-unjoined)',
      claimType: 'proposal',
      anchor: null,
      join: evaluateRecordJoin(
        { runId: normal.runId, targetReference: normal.targetReference, proposalId: 'prop-derived-cap-001' },
        { runId: normal.runId, targetReference: normal.targetReference }
      ),
      howKnown: 'Synthetic prop- identifier derived from capability_id without verified proposal_id binding; Zone 2 proposal carries zero execution authority.',
      source: 'Provisional / unjoined · Proposal stage',
    },
    {
      id: 'el-3',
      plane: 'evidence_lifecycle',
      hop: 3,
      from: 'O4 · Assessment proposal',
      to: 'O5/O6 · Authority & Target PEP admission',
      claimType: 'delivery',
      anchor: null,
      join: evaluateRecordJoin(normal, normal.decisionReceipt),
      howKnown: `Target PEP locally verified D25/M1 decision receipt (${truncateHash(normal.decisionReceipt.verificationSha256)}) for run ${normal.runId}.`,
      source: `Retained D26/M1 + D25/M1 · ${normal.outcome}`,
    },
    {
      id: 'el-arm64',
      plane: 'evidence_lifecycle',
      hop: 2,
      from: 'O2 · ARM64 Assessor custody',
      to: 'O3 · ARM64 Remote exec projection',
      claimType: 'delivery',
      anchor: null,
      join: { joined: false, status: 'provisional_unjoined', label: 'Provisional / unjoined', code: 'missing-projection', reason: 'ARM64 revisionTimeNs / processReference unavailable (projection: NOT_VERIFIED)' },
      howKnown: `ARM64 custody confirmed through assessorReceiptSha256 (${truncateHash(arm64.assessorReceiptSha256)}); remote projection lacks anchor.`,
      source: `Retained ARM64 · ${arm64.runId}`,
    },
    {
      id: 'sd-1',
      plane: 'service_dependency',
      hop: 1,
      from: 'kargus-obs.service',
      to: `kargus-assess.service (${inspectionEndpoints[0].path})`,
      claimType: 'communication',
      anchor: null,
      join: { joined: true, status: 'joined', label: 'Configured boundary', code: null, reason: null },
      howKnown: `Declared systemd unit socket contract (${inspectionEndpoints[0].path}); inferred communication boundary, not observed process causality.`,
      source: 'Configured · inspection-contract.js',
    },
    {
      id: 'sd-2',
      plane: 'service_dependency',
      hop: 2,
      from: 'kargus-assess.service',
      to: `kargus-auth.service (${inspectionEndpoints[3].path})`,
      claimType: 'proposal',
      anchor: null,
      join: { joined: true, status: 'joined', label: 'Configured boundary', code: null, reason: null },
      howKnown: `Zone 2 assessor forwards O4 proposals to Zone 3 authority via ${inspectionEndpoints[3].path}; inferred service dependency only.`,
      source: 'Configured · inspection-contract.js',
    },
    {
      id: 'sd-3',
      plane: 'service_dependency',
      hop: 3,
      from: 'kargus-auth.service',
      to: `kargus-pep.service (${inspectionEndpoints[4].path})`,
      claimType: 'delivery',
      anchor: null,
      join: { joined: true, status: 'joined', label: 'Configured boundary', code: null, reason: null },
      howKnown: `Zone 3 authority delivers bounded capability to Target PEP via ${inspectionEndpoints[4].path}; inferred dependency edge, PEP enforces Φ_admit locally.`,
      source: 'Configured · inspection-contract.js',
    },
    {
      id: 'sd-remote',
      plane: 'service_dependency',
      hop: 2,
      from: 'node-03 (auth-service)',
      to: '198.51.100.180 (external connect attempt)',
      claimType: 'communication',
      anchor: null,
      join: { joined: false, status: 'provisional_unjoined', label: 'Provisional / unjoined', code: 'remote-unverified', reason: 'Socket connect() attempt intercepted at LSM; remote session never established' },
      howKnown: 'bpf_lsm_socket_connect() records a connection attempt only; inferred attempt does not prove established session or causal remote parent.',
      source: 'Synthetic / modeled · O0 socket attempt',
    },
  ];
}

function formatFiveTuple(anchor) {
  if (!anchor) return 'Not applicable to this plane';
  const fields = [
    ['hostBootUuid', anchor.hostBootUuid],
    ['cgroupUuid', anchor.cgroupUuid],
    ['pidfdBirthNsec', anchor.pidfdBirthNsec],
    ['hostPid', anchor.hostPid],
    ['mntNsId', anchor.mntNsId],
  ];
  return fields.map(([k, v]) => `${k}=${v ?? 'MISSING'}`).join(' · ');
}

export function lineageView(state = {}) {
  const rawHops = Number(state?.lineageHops);
  const maxHops = Number.isInteger(rawHops) && rawHops >= 1 && rawHops <= 3 ? rawHops : 2;
  const plane = PLANES.some(([id]) => id === state?.lineagePlane) ? state.lineagePlane : 'all';

  const allEdges = buildAllEdges();
  const visibleEdges = allEdges.filter(edge => (plane === 'all' || edge.plane === plane) && edge.hop <= maxHops);
  const claimEntries = Object.entries(CLAIM_CLASSES);

  return `<section class="console-page lineage-destination" data-testid="lineage-destination" aria-labelledby="lineage-heading">
    <header class="dest-section panel">
      <div>
        <h2 id="lineage-heading">Lineage &amp; Dependency Exploration</h2>
        <p class="dest-source">Bounded 1 to 3 hop traversal with per-edge provenance and strict separation of causal, communication, delivery, and proposal claims</p>
        ${specRefsDetails([
          ['Feature & spec', 'Feature 17 (R-10 / P3-03)'],
          ['5-tuple anchor fields', 'hostBootUuid · cgroupUuid · pidfdBirthNsec · hostPid · mntNsId'],
          ['Traversal bound', 'Maximum 3 hops'],
        ])}
      </div>
      <div class="lineage-controls">
        <div class="perspective-switch" role="group" aria-label="Bounded hop depth">
          ${[1, 2, 3].map(h => `<button type="button" class="outline-button" data-action="LINEAGE_HOPS" data-value="${h}" aria-pressed="${h === maxHops}">${h} ${h === 1 ? 'hop' : 'hops'}</button>`).join('')}
        </div>
        <div class="perspective-switch" role="group" aria-label="Lineage plane filter">
          ${PLANES.map(([id, label]) => `<button type="button" class="outline-button" data-action="LINEAGE_PLANE" data-value="${id}" aria-pressed="${id === plane}">${html(label)}</button>`).join('')}
        </div>
      </div>
    </header>

    <dl class="source-context perspective-facts" aria-label="Lineage traversal bounds">
      <div><dt>Active hop bound</dt><dd class="num">${maxHops} of 3 max hops</dd></div>
      <div><dt>Active plane</dt><dd>${html(PLANES.find(([id]) => id === plane)?.[1] ?? 'All planes')}</dd></div>
      <div><dt>Visible edges</dt><dd class="num">${visibleEdges.length} of ${allEdges.length} edges within ${maxHops} hop(s)</dd></div>
      <div><dt>5-tuple requirement</dt><dd class="mono">hostBootUuid · cgroupUuid · pidfdBirthNsec · hostPid · mntNsId</dd></div>
    </dl>

    <section class="dest-section frame-panel panel" aria-labelledby="lineage-edges-title">
      <header>
        <div>
          <h2 id="lineage-edges-title">Bounded-Hop Edges (${maxHops} ${maxHops === 1 ? 'hop' : 'hops'})</h2>
          <p class="dest-source">Every edge includes a "How this edge is known" provenance disclosure and join status</p>
        </div>
      </header>
      <div class="dest-table-scroll" role="region" aria-label="Lineage edges table" tabindex="0">
        <table class="dest-table data-table">
          <thead>
            <tr>
              <th scope="col" class="num">Hop</th>
              <th scope="col">Plane</th>
              <th scope="col">Edge (source → target)</th>
              <th scope="col">Claim class</th>
              <th scope="col">Join / anchor state</th>
              <th scope="col">How this edge is known</th>
            </tr>
          </thead>
          <tbody>
            ${visibleEdges.map(edge => {
              const claimMeta = CLAIM_CLASSES[edge.claimType];
              return `<tr data-edge-id="${html(edge.id)}" data-plane="${html(edge.plane)}" data-hop="${edge.hop}">
                <th scope="row" class="num">${edge.hop}</th>
                <td class="mono">${html(edge.plane)}</td>
                <td><strong>${html(edge.from)}</strong> → <strong>${html(edge.to)}</strong><small>${html(edge.source)}</small></td>
                <td><span class="status-tag badge ${claimMeta.tone}">${html(claimMeta.label)}</span></td>
                <td>
                  <span class="status-tag badge ${edge.join.joined ? 'status-good' : 'status-warn'}">${html(edge.join.label)}</span>
                  ${edge.join.reason ? `<small>${html(edge.join.reason)}</small>` : ''}
                  ${edge.anchor ? `<small class="mono">${html(formatFiveTuple(edge.anchor))}</small>` : ''}
                </td>
                <td>
                  <details class="recorded-source disclosure" data-disclosure="edge-${html(edge.id)}">
                    <summary>How this edge is known</summary>
                    <p>${html(edge.howKnown)}</p>
                    ${edge.anchor ? `<p class="mono">5-tuple: ${html(formatFiveTuple(edge.anchor))}</p>` : ''}
                    <p class="fine-print">Claim rule: ${html(claimMeta.rule)}</p>
                  </details>
                </td>
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>
    </section>

    <details class="recorded-source disclosure" data-disclosure="lineage-claim-rules" aria-labelledby="lineage-claims-legend">
      <summary id="lineage-claims-legend">Claim separation rules (${claimEntries.length} claim classes)</summary>
      <p class="fine-print">Lineage never conflates causal execution with network communication, signed delivery, or assessment proposals.</p>
      <div class="dest-metrics kg-kpi-strip">
        ${claimEntries.map(([key, info]) => `<div class="card" data-claim-class="${html(key)}">
          <span class="status-tag badge ${info.tone}">${html(info.label)}</span>
          <small>${html(info.rule)}</small>
        </div>`).join('')}
      </div>
    </details>

    ${hasSyntheticProposalPrefix(state?.displayFeed?.correlation?.proposal_ref) ? `<section class="dest-section frame-panel panel" role="status" aria-labelledby="lineage-prop-guard">
      <h2 id="lineage-prop-guard">Proposal linkage unavailable · Synthetic prefix unjoined</h2>
      <p>Synthetic proposal reference <code class="mono">${html(state.displayFeed.correlation.proposal_ref)}</code> is never upgraded into a proven admission or causal execution claim.</p>
    </section>` : ''}
    ${Array.isArray(state?.displayGraph?.nodes) && state.displayGraph.nodes.length ? `<section class="dest-section frame-panel panel" aria-labelledby="lineage-live-nodes-title">
      <header>
        <div>
          <h2 id="lineage-live-nodes-title">Read-Model Graph Nodes</h2>
          <p class="dest-source">Bounded /display/v1/graphs/* projection (${Math.min(state.displayGraph.nodes.length, 100)} nodes)</p>
        </div>
        ${(state.displayGraph.quality === 'resource_limited' || state.displayGraph.complete === false || (state.displayGraph.totalNodes ?? 0) > 100 || (state.displayGraph.totalEdges ?? 0) > 300 || (state.displayGraph.depth ?? 0) > 3)
          ? `<span class="status-tag badge status-warn" role="status">resource_limited · truncated (${html(String(state.displayGraph.hidden_count_decimal ?? '?'))} omitted)</span>`
          : ''}
      </header>
      <ul class="mono">${state.displayGraph.nodes.slice(0, 100).map(n => `<li>${html(n.id ?? '')}: ${html(n.label ?? '')}</li>`).join('')}</ul>
    </section>` : ''}
  </section>`;
}
