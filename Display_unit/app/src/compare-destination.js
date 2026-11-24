import { copyHashMarkup, html, specRefsDetails } from './helpers.js';
import { RECORDED_EVIDENCE, FLEET_CAPTURE, EVIDENCE_PATH_CAPTURE } from './recorded-evidence.js';
import { ANALYTICS_FIXTURE } from './analytics-data.js';
import { formatBigIntCount, formatNsAsMs } from './telemetry-contract.js';
import { evaluateRecordJoin } from './join-guard.js';

const COMPARE_MODES = [
  ['all', 'All comparisons'],
  ['fleet', 'Nominal vs Burst (D07/M3)'],
  ['paths', 'D12 vs ARM64 custody'],
  ['cases', 'D26 refusal vs freeze/thaw'],
  ['contradictions', 'Paraconsistent contradictions'],
];

const SCOPE_AXES = [
  ['window', 'Window'],
  ['population', 'Population'],
  ['identity', 'Identity'],
  ['verificationMethod', 'Verification method'],
  ['generation', 'Generation / boot'],
];

function summarizeRun(run) {
  const nodes = (run?.kernels ?? []).flatMap(kernel => kernel.nodes ?? []);
  return {
    signed: nodes.reduce((sum, n) => sum + (n.signed ?? 0), 0),
    admitted: nodes.reduce((sum, n) => sum + (n.admitted ?? 0), 0),
    gaps: nodes.reduce((sum, n) => sum + (n.gaps ?? 0), 0),
    burstOperations: nodes.reduce((sum, n) => sum + (n.burstOperations ?? 0), 0),
    affectedNodes: nodes.filter(n => (n.gaps ?? 0) > 0).length,
    totalNodes: nodes.length,
    routedLoss: (run?.kernels ?? []).reduce((sum, k) => sum + (k.routedLoss ?? 0), 0),
    kernelDrops: (run?.kernels ?? []).reduce((sum, k) => sum + (k.kernelDrops ?? 0), 0),
    kernelReceived: (run?.kernels ?? []).reduce((sum, k) => sum + (k.kernelReceived ?? 0), 0),
    brokerValidated: (run?.kernels ?? []).reduce((sum, k) => sum + (k.brokerValidated ?? 0), 0),
    brokerRejected: (run?.kernels ?? []).reduce((sum, k) => sum + (k.brokerRejected ?? 0), 0),
  };
}

function renderScopeCell(cell) {
  if (cell && typeof cell === 'object' && cell.hash) {
    return `${html(cell.prefix ?? '')}${copyHashMarkup(cell.hash, { label: cell.label ?? 'verification SHA-256' })}`;
  }
  return html(cell ?? 'Unavailable');
}

function renderScopeColumns(title, subtitle, left, right, joinEvaluation, { badgeLabel = 'Incompatible scopes · Separate columns', collapseTable = false, disclosureKey = '' } = {}) {
  const joinTag = joinEvaluation.joined
    ? `<span class="status-tag badge status-good">${html(joinEvaluation.label)}</span>`
    : `<span class="status-tag badge status-warn">Unresolved · ${html(joinEvaluation.label)}</span>`;

  const rows = [
    { key: 'finding', label: 'Key findings', left: left.finding, right: right.finding, differs: String(left.finding) !== String(right.finding) || !joinEvaluation.joined },
    ...SCOPE_AXES.map(([key, label]) => {
      const lVal = left.scope[key] ?? 'Unavailable';
      const rVal = right.scope[key] ?? 'Unavailable';
      const lCmp = typeof lVal === 'object' ? `${lVal.prefix ?? ''}${lVal.hash ?? ''}` : String(lVal);
      const rCmp = typeof rVal === 'object' ? `${rVal.prefix ?? ''}${rVal.hash ?? ''}` : String(rVal);
      return { key, label, left: lVal, right: rVal, differs: lCmp !== rCmp };
    }),
  ];

  // Prioritize rows that differ or reflect join mismatches first (#75).
  const orderedRows = [
    ...rows.filter(r => r.differs),
    ...rows.filter(r => !r.differs),
  ];

  const tableMarkup = `<div class="dest-table-scroll" role="region" aria-label="${html(title)} scope matrix" tabindex="0">
      <table class="dest-table data-table compare-table">
        <caption class="sr-only">${html(title)} side-by-side scope dimensions</caption>
        <thead>
          <tr>
            <th scope="col">Scope dimension</th>
            <th scope="col">${html(left.label)}</th>
            <th scope="col">${html(right.label)}</th>
          </tr>
        </thead>
        <tbody>
          ${orderedRows.map(row => `<tr${row.differs ? ' class="kg-diff-row" data-diff="true"' : ''}>
            <th scope="row">${html(row.label)}${row.differs ? ' <span class="status-tag status-warn">Differs</span>' : ''}</th>
            <td>${renderScopeCell(row.left)}</td>
            <td>${renderScopeCell(row.right)}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>`;

  return `<section class="dest-section frame-panel panel compare-panel" aria-label="${html(title)}">
    <header>
      <div>
        <h2>${html(title)}</h2>
        <p class="dest-source">${html(subtitle)}</p>
      </div>
      <div class="compare-badges">
        <span class="status-tag badge tag-info status-info">${html(badgeLabel)}</span>
        ${joinTag}
      </div>
    </header>
    ${joinEvaluation.joined ? '' : `<div class="truth-note" role="status"><span class="status-tag badge status-warn">Unresolved</span> Join across scopes blocked: ${html(joinEvaluation.reason)}</div>`}
    ${collapseTable
      ? `<p class="fine-print"><strong>${html(left.label)}:</strong> ${html(left.finding)}<br><strong>${html(right.label)}:</strong> ${html(right.finding)}</p>
         <details class="recorded-source disclosure" data-disclosure="${html(disclosureKey)}">
           <summary>Scope dimension breakdown (${orderedRows.length} dimensions)</summary>
           ${tableMarkup}
         </details>`
      : tableMarkup}
  </section>`;
}

function renderNominalVsBurst() {
  const nominal = FLEET_CAPTURE.runs.nominal;
  const burst = FLEET_CAPTURE.runs.burst;
  const nomSum = summarizeRun(nominal);
  const burstSum = summarizeRun(burst);

  const joinEval = evaluateRecordJoin(
    { runId: nominal.runId, targetReference: FLEET_CAPTURE.verificationSha256 },
    { runId: burst.runId, targetReference: FLEET_CAPTURE.verificationSha256 }
  );

  const left = {
    label: `Nominal (${nominal.runId.slice(0, 8)}…)`,
    scope: {
      window: `Receipt UTC ${FLEET_CAPTURE.receiptUtc} (distinct nominal capture window)`,
      population: `${nomSum.totalNodes} logical nodes across ${nominal.kernels.length} kernels · ${nomSum.burstOperations} burst ops · ${nomSum.signed} signed records · ${nomSum.admitted} assessor receipts`,
      identity: `Run ${nominal.runId}`,
      verificationMethod: { prefix: 'D07/M3 independent verifier · ', hash: FLEET_CAPTURE.verificationSha256, label: 'D07/M3 verification SHA-256' },
      generation: `Capture nominal · Kernel received ${formatBigIntCount(nomSum.kernelReceived)} · Broker validated ${formatBigIntCount(nomSum.brokerValidated)}`,
    },
    finding: `${nomSum.admitted} / ${nomSum.signed} admitted · ${nomSum.gaps} gaps across ${nomSum.affectedNodes} / ${nomSum.totalNodes} nodes · ${nomSum.routedLoss} routed loss · ${nomSum.kernelDrops} kernel drops.`,
  };

  const right = {
    label: `Burst (${burst.runId.slice(0, 8)}…)`,
    scope: {
      window: `Receipt UTC ${FLEET_CAPTURE.receiptUtc} (distinct burst capture window)`,
      population: `${burstSum.totalNodes} logical nodes across ${burst.kernels.length} kernels · ${formatBigIntCount(burstSum.burstOperations)} burst ops · ${formatBigIntCount(burstSum.signed)} signed records · ${formatBigIntCount(burstSum.admitted)} assessor receipts`,
      identity: `Run ${burst.runId}`,
      verificationMethod: { prefix: 'D07/M3 independent verifier · ', hash: FLEET_CAPTURE.verificationSha256, label: 'D07/M3 verification SHA-256' },
      generation: `Capture burst · Kernel received ${formatBigIntCount(burstSum.kernelReceived)} · Broker validated ${formatBigIntCount(burstSum.brokerValidated)}`,
    },
    finding: `${formatBigIntCount(burstSum.admitted)} / ${formatBigIntCount(burstSum.signed)} admitted · ${burstSum.gaps} gaps across ${burstSum.affectedNodes} / ${burstSum.totalNodes} nodes · ${burstSum.routedLoss} routed loss · ${burstSum.kernelDrops} kernel drops.`,
  };

  const nomNodes = nominal.kernels.flatMap(k => k.nodes.map(n => ({ ...n, kernel: k.id })));
  const burstNodes = burst.kernels.flatMap(k => k.nodes.map(n => ({ ...n, kernel: k.id })));
  const orderedNodes = [...nomNodes].sort((a, b) => {
    const ba = burstNodes.find(item => item.id === a.id)?.gaps ?? 0;
    const bb = burstNodes.find(item => item.id === b.id)?.gaps ?? 0;
    return bb - ba || a.id - b.id;
  });

  return `${renderScopeColumns(
    'Nominal vs Burst Fleet Comparison (D07/M3)',
    'Two separate Linux runs · Incompatible workload populations remain in separate columns',
    left,
    right,
    joinEval
  )}
  <details class="recorded-source disclosure" data-disclosure="compare-fleet-nodes">
    <summary>Per-node Nominal vs Burst reconciliation (${orderedNodes.length} logical nodes)</summary>
    <div class="dest-table-scroll" role="region" aria-label="Per-node Nominal vs Burst table" tabindex="0">
      <table class="dest-table data-table">
        <thead>
          <tr>
            <th scope="col">Logical node</th>
            <th scope="col">Kernel</th>
            <th scope="col" class="num">Nominal admitted</th>
            <th scope="col" class="num">Nominal signed</th>
            <th scope="col" class="num">Nominal gaps</th>
            <th scope="col" class="num">Burst ops</th>
            <th scope="col" class="num">Burst admitted</th>
            <th scope="col" class="num">Burst signed</th>
            <th scope="col" class="num">Burst gaps</th>
            <th scope="col">Burst health</th>
          </tr>
        </thead>
        <tbody>
          ${orderedNodes.map(n => {
            const b = burstNodes.find(item => item.id === n.id) ?? {};
            const hasDiff = (b.gaps ?? 0) > 0 || (n.gaps ?? 0) > 0;
            return `<tr${hasDiff ? ' class="kg-diff-row" data-diff="true"' : ''}>
              <th scope="row"><a class="data-link" href="#/delivery/burst/${n.id}">Node ${n.id}</a></th>
              <td class="mono">${html(n.kernel.toUpperCase())}</td>
              <td class="num">${n.admitted}</td>
              <td class="num">${n.signed}</td>
              <td class="num">${n.gaps}</td>
              <td class="num">${formatBigIntCount(b.burstOperations ?? 0)}</td>
              <td class="num">${b.admitted ?? 0}</td>
              <td class="num">${b.signed ?? 0}</td>
              <td class="num">${b.gaps ?? 0}</td>
              <td><span class="status-tag badge ${(b.gaps ?? 0) > 0 ? 'status-warn' : 'status-good'}">${html(b.sourceHealth ?? 'Unavailable')}</span></td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>
  </details>`;
}

function renderD12VsArm64(collapseTable) {
  const d12 = EVIDENCE_PATH_CAPTURE.paths['a-to-b'];
  const arm64 = EVIDENCE_PATH_CAPTURE.paths['arm64-a-to-b'];

  const joinEval = evaluateRecordJoin(
    { runId: d12.runId ?? 'd12-a-to-b-missing-runid', targetReference: d12.eventReference },
    { runId: arm64.runId, targetReference: arm64.eventReference }
  );

  const left = {
    label: `D12/M2 · Kernel ${d12.from} → ${d12.to}`,
    scope: {
      window: `${d12.windowUtc.start} → ${d12.windowUtc.end} (receipt ${d12.receiptUtc})`,
      population: `1 cross-kernel exec trace (${d12.process}) · Kernel ${d12.from} → ${d12.to} · Remote revision committed`,
      identity: `Event ${d12.eventReference} · Work ${d12.workId} · Run ID unavailable in D12 path export`,
      verificationMethod: { prefix: 'D12/M2 custody verifier · ', hash: EVIDENCE_PATH_CAPTURE.verificationSha256, label: 'D12/M2 verification SHA-256' },
      generation: `x86_64 D12/M2 capture (2026-11-17) · Revision time ${formatBigIntCount(d12.revisionTimeNs)} ns`,
    },
    finding: `4 custody stages + remote exec projection verified (processReference ${d12.processReference.slice(0, 8)}…${d12.processReference.slice(-6)}).`,
  };

  const right = {
    label: `ARM64 · Kernel ${arm64.from} → ${arm64.to}`,
    scope: {
      window: `${arm64.windowUtc.start} → ${arm64.windowUtc.end}`,
      population: `1 cross-kernel exec trace (${arm64.process}) · Kernel ${arm64.from} → ${arm64.to} · Projection NOT_VERIFIED`,
      identity: `Run ${arm64.runId} · Event ${arm64.eventReference} · Work ${arm64.workId}`,
      verificationMethod: { prefix: 'ARM64 custody verifier · ', hash: arm64.verificationSha256, label: 'ARM64 verification SHA-256' },
      generation: `ARM64 capture (2026-11-22) · revisionTimeNs unavailable · projection: NOT_VERIFIED`,
    },
    finding: `Custody stages (observation, ack, custody, assessor) verified; remote exec projection remains NOT_VERIFIED / unverified.`,
  };

  return renderScopeColumns(
    'Multi-Plane Claim Comparison: D12/M2 vs ARM64 Custody',
    'Cross-architecture evidence paths remain separated · D12 projection proof does not transfer to ARM64',
    left,
    right,
    joinEval,
    { collapseTable, disclosureKey: 'compare-d12-arm64' }
  );
}

function renderD26RefusalVsRecovery(collapseTable) {
  const refusal = RECORDED_EVIDENCE.cases[0];
  const recovery = RECORDED_EVIDENCE.cases[1];

  const joinEval = evaluateRecordJoin(refusal, recovery);

  const left = {
    label: `D26 Case 0 · ${refusal.scenario} (Refusal)`,
    scope: {
      window: `${RECORDED_EVIDENCE.windowUtc.start} → ${RECORDED_EVIDENCE.windowUtc.end} · Unfrozen witness ${formatNsAsMs(refusal.observation.windowNs, 3)} ms`,
      population: `1 target process (${refusal.targetReference.slice(0, 8)}…${refusal.targetReference.slice(-6)}) · Bystander heartbeats not reported`,
      identity: `Run ${refusal.runId} · Target ${refusal.targetReference}`,
      verificationMethod: { prefix: 'D26/M1 + D25/M1 · ', hash: refusal.decisionReceipt.verificationSha256, label: 'D26 Case 0 verifier SHA-256' },
      generation: `Shared Linux boot · Distinct run & target incarnation · Lease ${refusal.leaseMs} ms`,
    },
    finding: `${refusal.outcome} · ${refusal.observation.kind} · Cleanup ${refusal.cleanup} · Event loss ${refusal.eventLoss}.`,
  };

  const right = {
    label: `D26 Case 1 · ${recovery.scenario} (Freeze/Thaw)`,
    scope: {
      window: `${RECORDED_EVIDENCE.windowUtc.start} → ${RECORDED_EVIDENCE.windowUtc.end} · Actuation ${formatNsAsMs(recovery.decisionReceipt.reportedActuationNs, 6, { trimTrailingZeros: true })} ms`,
      population: `Target heartbeat ${recovery.observation.targetHeartbeat.join(' → ')} · Bystander heartbeat ${recovery.observation.bystanderHeartbeat.join(' → ')}`,
      identity: `Run ${recovery.runId} · Target ${recovery.targetReference}`,
      verificationMethod: { prefix: 'D26/M1 + D25/M1 · ', hash: recovery.decisionReceipt.verificationSha256, label: 'D26 Case 1 verifier SHA-256' },
      generation: `Shared Linux boot · Same-incarnation thaw verified (${recovery.decisionReceipt.recoveryStatus}) · Lease ${recovery.leaseMs} ms`,
    },
    finding: `${recovery.outcome} · ${recovery.observation.kind} · Cleanup ${recovery.cleanup} · Event loss ${recovery.eventLoss}.`,
  };

  return renderScopeColumns(
    'Multi-Plane Claim Comparison: D26 Refusal vs Freeze/Thaw',
    'Separate target runs and observations preserved side-by-side',
    left,
    right,
    joinEval,
    { collapseTable, disclosureKey: 'compare-d26-cases' }
  );
}

function renderParaconsistentContradictions(state, collapseSecondary = false) {
  const recovery = RECORDED_EVIDENCE.cases[1];
  const driftItems = ANALYTICS_FIXTURE?.ZONE3_DECLARATIVE_POLICY?.drift_ledger?.items ?? [];
  const egressDrift = driftItems.find(item => item.resource === 'bpf_map: egress_rules') ?? {
    resource: 'bpf_map: egress_rules',
    target: 'xdp_map:egress_filter:ip=198.51.100.180',
    expected: 'STRICT_DROP_UNAUTH',
    reality: 'PERMIT_ALL',
    status: 'DRIFT_DETECTED',
  };

  const syntheticPropRecord = {
    runId: recovery.runId,
    targetReference: recovery.targetReference,
    proposalId: 'prop-synthetic-derived-01',
    claim: 'ADMITTED_AND_ENFORCED · FullyThawed (same incarnation)',
  };
  const conflictingWitness = {
    runId: recovery.runId,
    targetReference: recovery.targetReference,
    observation: {
      kind: 'FREEZE_AND_DIFFERENT_INCARNATION',
      recoveryTargetReference: 'b'.repeat(64),
    },
    claim: 'SAMPLED_UNFROZEN / INCARNATION_CHANGED (conflicting witness)',
  };
  const contradictionJoin = evaluateRecordJoin(
    { ...recovery, proposalId: syntheticPropRecord.proposalId },
    { ...conflictingWitness, targetReference: 'b'.repeat(64) }
  );

  const declaredClaim = {
    runId: 'gitops-rev-4a2f8c9b',
    targetReference: '1'.repeat(64),
    claim: `${egressDrift.expected} (declared GitOps posture)`,
  };
  const kernelRealityClaim = {
    runId: 'kernel-readback-node03',
    targetReference: '2'.repeat(64),
    claim: `${egressDrift.reality} (modeled kernel eBPF map readback)`,
  };
  const policyJoin = evaluateRecordJoin(declaredClaim, kernelRealityClaim);

  const customContradictions = Array.isArray(state?.contradictions) ? state.contradictions : [];

  const conflicts = [
    {
      id: 'ADR0019-INC-WITNESS',
      title: 'Target decision claim vs conflicting physical/incarnation witness',
      tag: 'ADR-0019 Paraconsistent · Both claims preserved (never LWW)',
      join: contradictionJoin,
      sideA: {
        source: 'Claim A · Target decision receipt + synthetic proposal ref',
        claim: syntheticPropRecord.claim,
        window: '2026-11-15T18:13:44Z → 18:14:12Z (actuation 3.321417 ms)',
        population: '1 target process (4efee8ae…)',
        identity: `Run ${recovery.runId} · Proposal ${syntheticPropRecord.proposalId}`,
        verificationMethod: 'D25/M1 receipt + synthetic prop- prefix flagged unjoined',
        generation: 'Incarnation A (4efee8ae…)',
      },
      sideB: {
        source: 'Claim B · Conflicting physical/incarnation witness (negative scenario)',
        claim: conflictingWitness.claim,
        window: 'Post-actuation observation window (separate sample)',
        population: '1 mismatched target reference (bbbbbbbb…)',
        identity: `Run ${recovery.runId} · Recovery target bbbbbbbb…`,
        verificationMethod: 'Independent witness comparison (target anchor SHA-256 mismatch)',
        generation: 'Incarnation B (bbbbbbbb… ≠ 4efee8ae…)',
      },
    },
    {
      id: 'ADR0019-POLICY-DRIFT',
      title: 'Declared GitOps SecurityPolicy vs modeled kernel map state (Synthetic Example)',
      tag: 'Synthetic example · ADR-0019 Paraconsistent (never LWW)',
      join: policyJoin,
      sideA: {
        source: 'Claim A · Declared Zone 3A GitOps spec (configured)',
        claim: `${egressDrift.expected} on ${egressDrift.target}`,
        window: 'Git revision 4a2f8c9b (modeled)',
        population: 'prod-tier1-enforcement SecurityPolicy',
        identity: 'prod-tier1-enforcement.yaml · rev 4a2f8c9b',
        verificationMethod: 'Declarative manifest parser (configured origin)',
        generation: 'GitOps desired generation 4a2f8c9b',
      },
      sideB: {
        source: 'Claim B · Observed kernel eBPF map readback (modeled)',
        claim: `${egressDrift.reality} (${egressDrift.status})`,
        window: 'Modeled node-03 readback cursor',
        population: 'us-east-cell07-node03 kernel eBPF map',
        identity: egressDrift.target,
        verificationMethod: 'Modeled kernel readback (synthetic fixture)',
        generation: 'Runtime kernel generation ≠ GitOps desired generation',
      },
    },
    ...customContradictions.map((entry, idx) => ({
      id: entry.id ?? `CUSTOM-CONFLICT-${idx + 1}`,
      title: entry.title ?? 'Supplied conflicting claims',
      tag: 'ADR-0019 Paraconsistent · Both claims preserved (never LWW)',
      join: evaluateRecordJoin(entry.left ?? {}, entry.right ?? {}),
      sideA: {
        source: entry.left?.source ?? 'Claim A',
        claim: entry.left?.claim ?? 'Unavailable',
        window: entry.left?.window ?? 'Unavailable',
        population: entry.left?.population ?? 'Unavailable',
        identity: entry.left?.identity ?? 'Unavailable',
        verificationMethod: entry.left?.verificationMethod ?? 'Unavailable',
        generation: entry.left?.generation ?? 'Unavailable',
      },
      sideB: {
        source: entry.right?.source ?? 'Claim B',
        claim: entry.right?.claim ?? 'Unavailable',
        window: entry.right?.window ?? 'Unavailable',
        population: entry.right?.population ?? 'Unavailable',
        identity: entry.right?.identity ?? 'Unavailable',
        verificationMethod: entry.right?.verificationMethod ?? 'Unavailable',
        generation: entry.right?.generation ?? 'Unavailable',
      },
    })),
  ];

  const renderConflictCard = (conflict) => `<article class="dest-section card conflict-card" data-conflict-id="${html(conflict.id)}" aria-label="${html(conflict.title)}">
    <header>
      <div>
        <h3>${html(conflict.title)}</h3>
        <p class="dest-source">${html(conflict.tag)}</p>
      </div>
      <span class="status-tag badge status-warn">Unresolved · ${html(conflict.join.label)}</span>
    </header>
    <div class="truth-note" role="status"><span class="status-tag badge status-warn">Unresolved</span> ${html(conflict.join.reason ?? 'Contradictory assertions retained side-by-side without LWW resolution.')}</div>
    <div class="dest-table-scroll" role="region" aria-label="${html(conflict.title)} side-by-side claims" tabindex="0">
      <table class="dest-table data-table">
        <thead>
          <tr>
            <th scope="col">Dimension</th>
            <th scope="col">${html(conflict.sideA.source)}</th>
            <th scope="col">${html(conflict.sideB.source)}</th>
          </tr>
        </thead>
        <tbody>
          <tr class="kg-diff-row" data-diff="true"><th scope="row">Asserted claim</th><td><strong>${html(conflict.sideA.claim)}</strong></td><td><strong>${html(conflict.sideB.claim)}</strong></td></tr>
          <tr class="kg-diff-row" data-diff="true"><th scope="row">Identity</th><td class="mono">${html(conflict.sideA.identity)}</td><td class="mono">${html(conflict.sideB.identity)}</td></tr>
          <tr class="kg-diff-row" data-diff="true"><th scope="row">Generation / boot</th><td>${html(conflict.sideA.generation)}</td><td>${html(conflict.sideB.generation)}</td></tr>
          <tr><th scope="row">Window</th><td>${html(conflict.sideA.window)}</td><td>${html(conflict.sideB.window)}</td></tr>
          <tr><th scope="row">Population</th><td>${html(conflict.sideA.population)}</td><td>${html(conflict.sideB.population)}</td></tr>
          <tr><th scope="row">Verification method</th><td>${html(conflict.sideA.verificationMethod)}</td><td>${html(conflict.sideB.verificationMethod)}</td></tr>
        </tbody>
      </table>
    </div>
  </article>`;

  const primaryConflicts = collapseSecondary ? conflicts.filter(c => c.id !== 'ADR0019-POLICY-DRIFT') : conflicts;
  const secondaryConflicts = collapseSecondary ? conflicts.filter(c => c.id === 'ADR0019-POLICY-DRIFT') : [];

  return `<section class="dest-section frame-panel panel compare-contradictions" aria-labelledby="compare-contradictions-title" data-testid="paraconsistent-contradictions">
    <header>
      <div>
        <h2 id="compare-contradictions-title">Paraconsistent Contradiction Ledger (ADR-0019)</h2>
        <p class="dest-source">Conflicting claims are preserved in parallel columns, never collapsed by Last-Write-Wins (LWW)</p>
      </div>
      <span class="status-tag badge status-warn">ADR-0019 · Non-LWW</span>
    </header>
    <p class="fine-print">Under paraconsistent display rules, contradictory evidence from incompatible scopes or failed joins keeps both assertions inspectable with explicit <strong>Unresolved</strong> join tags.</p>
    ${primaryConflicts.map(renderConflictCard).join('')}
    ${secondaryConflicts.length ? `<details class="recorded-source disclosure" data-disclosure="compare-secondary-contradictions">
      <summary>Synthetic policy drift conflict (${secondaryConflicts.length} example)</summary>
      ${secondaryConflicts.map(renderConflictCard).join('')}
    </details>` : ''}
  </section>`;
}

export function compareView(state = {}) {
  const mode = COMPARE_MODES.some(([id]) => id === state?.compareMode) ? state.compareMode : 'all';
  const query = (state?.destinationQuery ?? '').trim().toLowerCase();
  const show = target => mode === 'all' || mode === target;

  const sections = [];
  if (show('contradictions')) {
    sections.push({
      id: 'contradictions',
      text: 'paraconsistent contradiction ledger adr-0019 claim a claim b admitted_and_enforced sampled_unfrozen strict_drop_unauth permit_all unresolved',
      html: renderParaconsistentContradictions(state, mode === 'all'),
    });
  }
  if (show('fleet')) {
    sections.push({
      id: 'fleet',
      text: `nominal vs burst fleet comparison d07/m3 ${FLEET_CAPTURE.runs.nominal.runId} ${FLEET_CAPTURE.runs.burst.runId} 240 1308 1,308 212 gaps`,
      html: renderNominalVsBurst(),
    });
  }
  if (show('paths')) {
    sections.push({
      id: 'paths',
      text: 'd12/m2 vs arm64 custody cross-architecture not_verified projection 64,455,385,988',
      html: renderD12VsArm64(mode === 'all'),
    });
  }
  if (show('cases')) {
    sections.push({
      id: 'cases',
      text: 'd26 refusal vs freeze/thaw rejected_presenter_mismatch sampled_unfrozen freeze_and_same_incarnation_thaw',
      html: renderD26RefusalVsRecovery(mode === 'all'),
    });
  }

  const visibleSections = query
    ? sections.filter(sec => sec.text.includes(query) || sec.html.toLowerCase().includes(query))
    : sections;

  return `<section class="console-page compare-destination" data-testid="compare-destination" aria-labelledby="compare-heading">
    <header class="dest-section panel">
      <div>
        <h2 id="compare-heading">Scope Comparison &amp; Contradictions</h2>
        <p class="dest-source">Incompatible scopes remain in separate columns; conflicting claims are never collapsed.</p>
        ${specRefsDetails([
          ['Feature & requirements', 'Feature 15 (R-01 / R-03)'],
          ['Conflict invariant', 'ADR-0019 paraconsistent display (never LWW)'],
          ['Scope axes', 'Window, population, identity, verificationMethod, generation'],
          ['Join policy', 'Strict run, target SHA-256, and 5-tuple checks; failures tagged Unresolved'],
        ])}
      </div>
      <div class="perspective-switch" role="group" aria-label="Comparison focus">
        ${COMPARE_MODES.map(([id, label]) => `<button type="button" class="outline-button" data-action="COMPARE_MODE" data-value="${id}" aria-pressed="${id === mode}">${html(label)}</button>`).join('')}
      </div>
    </header>

    <div class="dest-toolbar">
      <label class="dest-search" for="compare-query">Filter comparisons <input id="compare-query" type="search" data-action="DESTINATION_QUERY" value="${html(state?.destinationQuery ?? '')}" maxlength="128" autocomplete="off" placeholder="Run, scope, claim or verdict"></label>
      ${query ? '<button type="button" class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Reset filter</button>' : ''}
      <span class="dest-count" role="status">${visibleSections.length} of ${sections.length} comparison sections</span>
    </div>

    ${visibleSections.length
      ? visibleSections.map(sec => sec.html).join('')
      : '<p class="dest-empty">No comparison sections match this filter. <button type="button" class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Reset filter</button></p>'}
  </section>`;
}
