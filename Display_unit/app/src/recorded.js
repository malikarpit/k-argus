import { RECORDED_EVIDENCE, FLEET_CAPTURE, EVIDENCE_PATH_CAPTURE, OBSERVATION_CAPTURE } from './recorded-evidence.js';
import { copyHashMarkup, html } from './helpers.js';
import { recordedAccess, recordedLibrary, recordedNodeObservations } from './recorded-access.js';
import { formatBigIntCount, formatNsAsMs, parseUnsigned64 } from './telemetry-contract.js';
import { evaluateRecordJoin, hasSyntheticProposalPrefix } from './join-guard.js';

const UI_ICON_PATHS = {
  'arrow-down': '<path d="M8 3v10M4 9l4 4 4-4"/>',
  'arrow-up-right': '<path d="M5 11L11 5M6 5h5v5"/>',
  'arrow-left': '<path d="M13 8H3M7 4L3 8l4 4"/>',
  'arrow-right': '<path d="M3 8h10M9 4l4 4-4 4"/>',
  swap: '<path d="M3 5h10M10 2l3 3-3 3M13 11H3M6 8l-3 3 3 3"/>',
  close: '<path d="M4 4l8 8M12 4l-8 8"/>',
  play: '<path d="M5 3.5l8 4.5-8 4.5z"/>',
  pause: '<path d="M5 3.5v9M11 3.5v9"/>',
  copy: '<rect x="5.5" y="5.5" width="7.5" height="7.5" rx="1.2"/><path d="M3 10.5V4a1 1 0 0 1 1-1h6.5"/>',
  check: '<path d="M3.5 8.5l3 3 6-6.5"/>',
};

export function uiIcon(name, size = 14) {
  const paths = UI_ICON_PATHS[name];
  if (!paths) return '';
  return `<svg class="kg-icon" width="${size}" height="${size}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
}

export function copyButtonContent(defaultLabel, copiedLabel = 'Copied') {
  return `<span class="copy-btn-stack"><span class="copy-btn-default">${uiIcon('copy')}<span>${html(defaultLabel)}</span></span><span class="copy-btn-done" aria-hidden="true">${uiIcon('check')}<span>${html(copiedLabel)}</span></span></span>`;
}

const casePerspectives=[['overview','Overview'],['decision','Target decision'],['impact','Workload impact'],['audit','Audit trail']];

function fleetDelivery(state){
  const run=FLEET_CAPTURE.runs[state.fleetRun];
  const nodes=run.kernels.flatMap(kernel=>kernel.nodes);
  const kernel=run.kernels.find(item=>item.nodes.some(node=>node.id===state.fleetNode));
  const selected=kernel.nodes.find(node=>node.id===state.fleetNode);
  const count=key=>nodes.reduce((total,node)=>total+node[key],0);
  const affected=nodes.filter(node=>node.gaps>0).length;
  const kernelName=kernel.id.toUpperCase();
  const d06MatchedTotal=OBSERVATION_CAPTURE.nodes.reduce((sum,node)=>sum+node.cases.reduce((s,c)=>s+c.references.length,0),0);
  const burstOpsTotal=state.fleetRun==='burst'?nodes.reduce((sum,n)=>sum+(n.burstOperations??0),0):null;
  const accountingRows=[
    ['Kernel ring','Records received',kernel.kernelReceived],
    ['Kernel ring','Records dropped',kernel.kernelDrops],
    ['Observation broker','Records validated',kernel.brokerValidated],
    ['Observation broker','Records rejected',kernel.brokerRejected],
    ['Routed egress queues','Signed record gaps',kernel.routedLoss],
  ];
  return `<section class="delivery-study" aria-label="Recorded fleet delivery">
    <header class="delivery-heading"><div><h2>Where did evidence stop reaching assessors?</h2>
    <p>Signed observations and assessor receipts from the selected run.</p></div>
    <div class="perspective-switch" role="group" aria-label="Capture workload">${['nominal','burst'].map(mode=>
      `<button data-action="FLEET_RUN" data-value="${mode}" aria-pressed="${mode===state.fleetRun}">${mode==='nominal'?'Nominal':'Burst'}</button>`).join('')}</div></header>
    <div class="delivery-summary"><div><strong>${count('gaps')}</strong><span>delivery gaps</span></div>
    <div><strong>${affected} / ${nodes.length}</strong><span>nodes with gaps</span></div>
    <div><strong>${count('admitted')} / ${count('signed')}</strong><span>signed records admitted</span></div></div>
    <div class="delivery-layout"><section class="delivery-map" aria-label="Nodes by Linux kernel">
    ${run.kernels.map(group=>`<section><h3>Kernel ${html(group.id.toUpperCase())}</h3><div class="delivery-nodes">${group.nodes.map(node=>
      `<button data-action="FLEET_CAPTURE_NODE" data-id="${node.id}" aria-pressed="${node.id===selected.id}" data-gap-state="${node.gaps?'gap':'clear'}"><strong>Node ${node.id}</strong><small>${node.gaps} gaps</small></button>`).join('')}</div></section>`).join('')}
    </section><aside class="delivery-detail" id="recorded-node-transfers"><h3>Node ${selected.id} · Kernel ${html(kernelName)}</h3>
    <dl><div><dt>Signed records</dt><dd>${selected.signed}</dd></div><div><dt>Assessor receipts</dt><dd>${selected.admitted}</dd></div>
    <div><dt>Missing receipts</dt><dd>${selected.gaps}</dd></div>
    <div><dt>Recorded source health</dt><dd>${selected.sourceHealth==='COMPLETE'?'Complete':selected.sourceHealth==='DEGRADED'?'Degraded':'Unavailable'}</dd></div>
    ${state.fleetRun==='burst'?`<div><dt>Bounded burst operations</dt><dd>${selected.burstOperations}</dd></div>`:''}</dl>
    ${state.fleetRun==='burst'?'<p>Workload operations and signed observations have different counts in this capture.</p>':''}
    <p>Aggregate capture. Individual peer ACKs, custody records and effects are unavailable for these totals.</p>
    <div class="data-access">
      <button class="outline-button" data-action="OPEN_DATA_SECTION" data-id="recorded-node-observations">Node ${selected.id} hook records ${uiIcon('arrow-down')}</button>
      <button class="outline-button" data-action="OPEN_DATA_SECTION" data-id="recorded-kernel-accounting">Kernel ${html(kernelName)} accounting ${uiIcon('arrow-down')}</button>
      <button class="outline-button" data-action="OPEN_DATA_SECTION" data-id="recorded-fleet-matrix">All node counts ${uiIcon('arrow-down')}</button>
      <button class="outline-button" data-action="OPEN_DATA_SECTION" data-id="fleet-source">Delivery source ${uiIcon('arrow-down')}</button>
    </div></aside></div>
    <section class="frame-panel" id="recorded-kernel-accounting">
      <div class="flow-panel-head"><div><h2>Kernel ${html(kernelName)} accounting</h2>
      <p>D07/M3 ${html(state.fleetRun)} · Kernel-wide counters for the shard with ${kernel.nodes.length} logical nodes</p></div></div>
      <div class="flow-table-wrap" tabindex="0" role="region" aria-label="Recorded kernel and broker accounting">
        <table class="flow-table"><thead><tr><th scope="col">Boundary</th><th scope="col">Measured counter</th><th scope="col" class="num">Count</th></tr></thead>
        <tbody>${accountingRows.map(([component,metric,quantity])=>`<tr><td>${component}</td><th scope="row">${metric}</th>
          <td class="flow-quantity num">${quantity.toLocaleString('en-US')}</td></tr>`).join('')}</tbody></table>
      </div>
      <p>Broker rejections, kernel drops, and signed records without an assessor receipt are separate counters. Kernel-wide counters have no per-node attribution in this capture.</p>
    </section>
    <section class="frame-panel recorded-fleet-matrix" id="recorded-fleet-matrix">
      <div class="flow-panel-head"><div><h2>Node delivery and hook coverage</h2><p>D07/M3 ${html(state.fleetRun)} capture · D06/M3 hook matches in a separate run</p></div></div>
      <div class="flow-table-wrap" tabindex="0" role="region" aria-label="All retained node counts">
        <table class="flow-table"><thead><tr><th scope="col">Logical node</th><th scope="col">D07 kernel</th>
          <th scope="col" class="num">D07 signed</th><th scope="col" class="num">D07 assessor receipts</th><th scope="col" class="num">D07 gaps</th><th scope="col" class="num">D06 hook matches</th></tr></thead>
        <tbody>${run.kernels.flatMap(group=>group.nodes.map(node=>{
          const observation=OBSERVATION_CAPTURE.nodes.find(record=>record.id===node.id);
          const matches=observation?.cases.reduce((sum,record)=>sum+record.references.length,0);
          return `<tr data-node="${node.id}"><th scope="row"><a class="data-link" href="#/delivery/${state.fleetRun}/${node.id}/transfers"${node.id===selected.id?' aria-current="true"':''}>Node ${node.id}</a></th>
            <td>${html(group.id.toUpperCase())}</td><td class="num">${node.signed}</td><td class="num">${node.admitted}</td><td class="num">${node.gaps}</td><td class="num">${matches ?? 'Unavailable'}</td></tr>`;
        })).join('')}</tbody></table></div>
      <p>Rows align logical node labels across captures. Counts and event references stay within their own run.</p>
      <p class="fine-print">Reconciliation: D06/M3 ${d06MatchedTotal} matched hook references across ${OBSERVATION_CAPTURE.nodes.length} nodes · D07/M3 ${html(state.fleetRun)} ${count('admitted').toLocaleString('en-US')}/${count('signed').toLocaleString('en-US')} assessor receipts (${count('gaps').toLocaleString('en-US')} gaps across ${affected}/${nodes.length} nodes)${burstOpsTotal!==null?` · ${burstOpsTotal.toLocaleString('en-US')} bounded workload operations (distinct population)`:''}.</p></section>
    <section class="frame-panel recorded-node-comparison">
      <div class="flow-panel-head"><div><h2>Node ${selected.id} delivery across runs</h2><p>D07/M3 · separate nominal and burst captures</p></div></div>
      <div class="flow-table-wrap" tabindex="0" role="region" aria-label="Selected node delivery across runs">
        <table class="flow-table"><thead><tr><th scope="col">Run</th><th scope="col" class="num">Signed</th><th scope="col" class="num">Assessor receipts</th><th scope="col" class="num">Missing receipts</th></tr></thead>
        <tbody>${Object.entries(FLEET_CAPTURE.runs).map(([mode,capture])=>{
          const node=capture.kernels.flatMap(group=>group.nodes).find(entry=>entry.id===selected.id);
          return `<tr><th scope="row"><a class="data-link" href="#/delivery/${mode}/${node.id}">${mode==='nominal'?'Nominal':'Burst'}</a>
            <small>${html(capture.runId)}</small></th><td class="num">${node.signed}</td><td class="num">${node.admitted}</td><td class="num">${node.gaps}</td></tr>`;
        }).join('')}</tbody></table></div>
      </section>
      ${recordedNodeObservations(selected.id)}
      <p>D06/M3 and D07/M3 share a logical node label. Each run retains its own event and timing scope.</p>
    <details id="fleet-source" class="recorded-source" data-disclosure="fleet-source"><summary>Capture source and limits</summary>
    <p>D07/M3 independent verification · Run <code>${html(run.runId)}</code></p>
    <p>Gaps count signed observations without a matching assessor receipt during this run. Kernel counters cover all five nodes on that kernel.</p>

    <p>Verifier output SHA-256 ${copyHashMarkup(FLEET_CAPTURE.verificationSha256, { head: 16, tail: 8, label: 'D07/M3 verifier SHA-256' })}</p></details></section>`;
}

function validHeartbeatPair(pair) {
  if (!Array.isArray(pair) || pair.length !== 2) return false;
  const a = parseUnsigned64(pair[0], { allowSafeNumber: true });
  const b = parseUnsigned64(pair[1], { allowSafeNumber: true });
  return a !== null && b !== null && b > a;
}

export function retainedDecisionFacts(record) {
  const joinIssues = [];
  const proposalId = record.proposalId ?? record.proposal_id;
  if (hasSyntheticProposalPrefix(proposalId)) {
    joinIssues.push({ target: 'proposal', ...evaluateRecordJoin(record, { proposalId }) });
  }
  const checkJoin = (name, value) => {
    if (!value || typeof value !== 'object') return null;
    const res = evaluateRecordJoin(record, value);
    if (!res.joined) {
      joinIssues.push({ target: name, ...res });
      return null;
    }
    return value;
  };
  const receipt = checkJoin('decisionReceipt', record.decisionReceipt);
  const observation = checkJoin('observation', record.observation);
  const commitCandidate = checkJoin('kernelCommit', record.kernelCommit);
  const commit = commitCandidate && commitCandidate.status === 'COMMITTED' &&
    /^[0-9a-f]{64}$/.test(commitCandidate.receiptSha256) ? commitCandidate : null;
  const refused = record.outcome === 'REJECTED_PRESENTER_MISMATCH';
  const windowNs = parseUnsigned64(observation?.windowNs, { allowSafeNumber: true });
  const sampled = observation?.kind === 'SAMPLED_UNFROZEN' && windowNs !== null && windowNs > 0n;
  const frozen = observation?.kind === 'FREEZE_AND_SAME_INCARNATION_THAW';
  const changedIncarnation = frozen && Boolean(observation.recoveryTargetReference) && observation.recoveryTargetReference !== record.targetReference;
  const recovered = frozen && observation.recoveryTargetReference === record.targetReference &&
    [observation.targetHeartbeat, observation.bystanderHeartbeat].every(validHeartbeatPair);
  return {receipt,observation,commit,refused,sampled,frozen,recovered,changedIncarnation,joinIssues};
}

function renderJoinWarning(joinIssues) {
  if (!joinIssues?.length) return '';
  return `<div class="truth-note" role="status"><span class="status-tag status-warn">Provisional / unjoined</span> ${joinIssues.map(issue => html(issue.reason)).join(' · ')}</div>`;
}

function caseDetail(perspective,record,facts,observations){
  const {receipt,refused,sampled,observation,commit,joinIssues}=facts;
  const joinNotice = renderJoinWarning(joinIssues);
  const actuationMs = receipt?.reportedActuationNs ? formatNsAsMs(receipt.reportedActuationNs, 6, { trimTrailingZeros: true }) : null;
  const windowMs = sampled ? formatNsAsMs(observation.windowNs, 3) : null;
  switch(perspective){
    case 'decision': {
      return `<h2>What did the target decide?</h2>${joinNotice}<dl class="perspective-facts">
        <div><dt>Target verdict</dt><dd>${html(record.outcome)}</dd></div>
        <div><dt>Configured capability lease</dt><dd>${record.leaseMs} ms</dd></div>
        <div><dt>Issuer decision</dt><dd>Separate grant receipt unavailable</dd></div>
        ${actuationMs ? `<div><dt>Target-reported actuation</dt><dd>${html(actuationMs)} ms · ${html(receipt.scope)}</dd></div>` : ''}
        <div><dt>Kernel commitment</dt><dd>${commit?'Kernel commit recorded':refused?'Request refused before actuation':'Standalone kernel receipt unavailable'}</dd></div></dl>
        <p>${refused?'The target rejected the request because its presenter binding did not match.':'The target reported admission and enforcement.'}</p>`;
    }
    case 'impact':
      return `<h2>What happened to the workload?</h2>${joinNotice}${refused?
        sampled?`<p>Independent samples found the target unfrozen over ${html(windowMs)} ms after refusal.</p><p>Bystander heartbeats were not reported for this case.</p>`:'<p>Independent observation unavailable for this run and target.</p>':observations}`;
    case 'audit':
      return `<h2>What can be verified?</h2>${joinNotice}<dl class="perspective-facts">
        <div><dt>Cleanup verdict</dt><dd>${html(record.cleanup)}</dd></div>
        <div><dt>Stage failures / aborts</dt><dd>${record.stageFailures} / ${record.aborts}</dd></div>
        <div><dt>Event loss</dt><dd>${html(record.eventLoss)}</dd></div></dl>
        <p>The capture identifies this run and its independent observation. The packet fingerprint is under Source and limits.</p>`;
    default:
      return `<h2>What was observed</h2>${joinNotice}${observations}`;
  }
}

export function recordedDecisionStages(record,facts=retainedDecisionFacts(record)) {
  const {receipt,observation,commit,refused,sampled,frozen,recovered,changedIncarnation,joinIssues}=facts;
  const proposalSynthetic = hasSyntheticProposalPrefix(record.proposalId ?? record.proposal_id);
  const windowMs = sampled ? formatNsAsMs(observation.windowNs, 3) : null;
  const steps=[
    ['Assessment','Assessment revision unavailable','No scoped hypothesis in this export'],
    ['Proposal',proposalSynthetic ? 'Provisional / unjoined' : 'Proposal record unavailable',
      proposalSynthetic ? 'Synthetic prop- identifier derived from capability_id; no authoritative proposal_id binding' : 'No consequence certificate in this export'],
    ['Authorization','Grant receipt unavailable',`Configured lease ${record.leaseMs} ms`],
    ['Target admission',record.outcome,receipt?`Target result verified in ${receipt.scope}`:'Target-reported result'],
    ['Kernel commitment',commit?'Kernel commit recorded':refused?'Request refused before actuation':'Separate kernel receipt unavailable',
      commit?`Commit receipt SHA-256 ${commit.receiptSha256}`:'Target verdict and kernel receipt are distinct'],
    ['Independent effect',sampled?'Sampled unfrozen':frozen?'Freeze observed':'Observation unavailable',
      sampled?`Sample window ${windowMs} ms`:frozen?'Scoped freeze witness':'No matching physical witness'],
    ['Recovery authorization','Separate recovery grant unavailable','Recovery observation has its own source'],
    ['Target recovery status',receipt?.recoveryStatus ?? 'Unavailable',receipt?.recoveryStatus ? `Target result verified in ${receipt.scope}` : 'No separate target recovery status in this case'],
    ['Independent recovery',recovered?'Same process resumed':refused && sampled?'No thaw required for this refused attempt':'Recovery unconfirmed',
      recovered?`Target heartbeat ${observation.targetHeartbeat.join(' → ')}`:changedIncarnation?'Witness refers to a different process incarnation':'No matching recovery witness'],
  ];
  return `<section id="recorded-stages" class="case-chain"><h2>Evidence by stage</h2>
    ${renderJoinWarning(joinIssues)}
    <table><caption class="sr-only">Available records in the selected native case, in lifecycle order</caption><thead><tr><th scope="col">Stage</th><th scope="col">Recorded finding</th><th scope="col">Basis</th></tr></thead>
    <tbody>${steps.map(([stage,finding,basis])=>`<tr><th scope="row">${html(stage)}</th><td>${html(finding)}</td><td>${html(basis)}</td></tr>`).join('')}</tbody></table></section>`;
}

function caseHandoff(record,scope,decision,pack) {
  const {receipt,observation,commit,sampled,recovered,changedIncarnation}=decision;
  const facts=[
    `Recorded native evidence · ${scope}`, `Run ID: ${record.runId}`,
    `Target reference SHA-256: ${record.targetReference}`,
    `Target verdict: ${record.outcome}`,
    `Independent observation: ${sampled||recovered ? observation.kind : decision.frozen?'FREEZE_OBSERVED':'Unavailable for this scope'}`,
    `Event loss: ${record.eventLoss}`,
    'Assessment and separate issuer grant: unavailable in this export',
    commit?`Kernel commit receipt SHA-256: ${commit.receiptSha256}`:'Separate kernel receipt: unavailable in this export',
    'Separate recovery grant: unavailable in this export',
    `Sanitized packet bytes: ${pack.packetBytes}`,
    `Packet SHA-256: ${pack.packetSha256}`,
    `Manifest SHA-256: ${pack.manifestSha256}`,
  ];
  if(receipt){
    facts.push(`Verified target result · ${receipt.scope}: ${receipt.targetVerdict}`,
      `Decision verifier SHA-256: ${receipt.verificationSha256}`);
    if(receipt.recoveryStatus)facts.push(`Target recovery status: ${receipt.recoveryStatus}`);
    if(receipt.reportedActuationNs)facts.push(`Target-reported actuation (ns): ${String(receipt.reportedActuationNs)}`);
  }
  if(sampled) facts.push(`Observation window (ns): ${String(observation.windowNs)}`);
  if(recovered) facts.push(`Target heartbeat after thaw: ${observation.targetHeartbeat.join(' → ')}`);
  if(changedIncarnation) facts.push('Recovery witness refers to a different process incarnation.');
  return `<details id="recorded-handoff" class="case-handoff" data-disclosure="handoff-${html(record.scenario)}"><summary>Operator handoff</summary>
    <label>Recorded case summary<textarea readonly rows="7" id="case-handoff-text">${html(facts.join('\n'))}</textarea></label>
    <button type="button" class="outline-button kg-copy-btn" data-action="COPY_HANDOFF">${copyButtonContent('Copy summary', 'Copied')}</button> <span role="status" aria-live="polite" id="handoff-result"></span></details>`;
}

function recordedEvidencePath(state) {
  const path=EVIDENCE_PATH_CAPTURE.paths[state.evidencePath];
  const projected=path.revisionTimeNs!=null;
  const pathJoinIssues=[];
  const hasExplicitJoinMetadata=Boolean(
    path.joinBase ||
    path.proposalId !== undefined ||
    path.proposal_id !== undefined ||
    path.observedRunId !== undefined ||
    path.expectedTargetReference !== undefined ||
    (path.processAnchor && typeof path.processAnchor === 'object')
  );
  if (hasExplicitJoinMetadata) {
    const pathJoinBase = path.joinBase ?? {
      runId: path.runId,
      targetReference: path.expectedTargetReference ?? path.processReference ?? path.eventReference,
      processAnchor: path.expectedProcessAnchor,
    };
    const pathJoinCheck = evaluateRecordJoin(pathJoinBase, {
      proposalId: path.proposalId ?? path.proposal_id,
      runId: path.observedRunId ?? path.runId,
      targetReference: path.processReference ?? path.eventReference,
      processAnchor: path.processAnchor,
    });
    if (!pathJoinCheck.joined) pathJoinIssues.push({ target: 'path', ...pathJoinCheck });
  }
  const stages=[
    ['observation','Signed exec observation',path.from,'Original DSSE envelope matched to the exec marker.','Original envelope SHA-256',path.envelopeSha256],
    ['ack','Peer admission acknowledged',path.to,'Peer ACK matched the outbound frame.','Peer ACK SHA-256',path.ackReceiptSha256],
    ['custody','Receiver custody verified',path.to,'The durable mesh journal contained the exact received frame.','Receiver work ID',path.workId],
    ['assessor','Assessor receipt verified',path.to,'The KMR2 receipt matched the committed assessor request and receiver work ID.','Assessor KMR2 SHA-256',path.assessorReceiptSha256],
  ];
  if(projected)stages.push(['projection','Remote exec revision committed',path.to,'The process revision matches the original signed observation and receiver work.','Process reference SHA-256',path.processReference]);
  const [active,title,kernel,description,proofLabel,proof]=stages.find(stage=>stage[0]===state.custodyStage) ?? stages[0];
  const stageLink=(id,label)=>`<a class="data-link" href="#/evidence/path/${state.evidencePath}/${id}" data-custody-stage="${id}"${id===active?' aria-current="true"':''}>${html(label)}</a>`;
  const returnControl=state.nativeOrigin
    ? '<button class="outline-button native-return" data-action="SCREEN" data-value="live">Return to evidence index</button>'
    : '<a class="ana-entry" href="#/evidence">Back to evidence index</a>';
  return `<section class="console-page recorded-page evidence-path-page" aria-labelledby="evidence-path-title">
    <nav class="display-breadcrumb" aria-label="Breadcrumbs"><ol><li><a href="#/recorded">Evidence library</a></li><li><a href="#/evidence/path/${html(state.evidencePath)}" aria-current="page">Cross-kernel path</a></li></ol></nav>
    <div class="console-title"><div><h1 id="evidence-path-title">${html(path.title??`Exec evidence · Kernel ${path.from} → ${path.to}`)}</h1>
    <p>Retained Linux trace · ${html(path.scope??EVIDENCE_PATH_CAPTURE.scope)} · One signed observation${!projected?' · <span class="status-tag status-warn" data-projection-status="NOT_VERIFIED">projection: NOT_VERIFIED</span>':''}</p></div>${returnControl}</div>
    ${renderJoinWarning(pathJoinIssues)}
    ${recordedAccess(state)}
    <div class="data-access"><button class="outline-button" data-action="OPEN_DATA_SECTION" data-id="evidence-path-source">Open source references ${uiIcon('arrow-down')}</button></div>
    <div class="evidence-path-layout">
      <section class="dest-section" aria-labelledby="evidence-handoffs-title">
        <header><div><h2 id="evidence-handoffs-title">Confirmed handoffs</h2><p class="dest-source">Order follows the source join</p></div></header>
        <ol class="evidence-path-stages">
          ${stages.map(([id,label,stageKernel,detail])=>`<li><div><h3>${stageLink(id,label)}</h3><p>Kernel ${html(stageKernel)} · ${html(detail)}</p></div></li>`).join('')}
        </ol>
      </section>
      <section class="dest-section evidence-path-scope" aria-labelledby="evidence-process-title">
        <header><div><h2 id="evidence-process-title">Process and scope</h2></div></header>
        <dl class="perspective-facts">
          <div><dt>Process label</dt><dd>${html(path.process)}</dd></div>
          ${path.windowUtc?`<div><dt>Capture UTC window</dt><dd><time datetime="${html(path.windowUtc.start)}">${html(path.windowUtc.start)}</time> → <time datetime="${html(path.windowUtc.end)}">${html(path.windowUtc.end)}</time></dd></div>`:''}
          ${projected?`<div><dt>Observed exec revision</dt><dd>${BigInt(path.revisionTimeNs).toLocaleString('en-US')} ns · <code class="mono">${html(String(path.revisionTimeNs))}</code> · origin clock</dd></div>`:
            '<div><dt>Remote exec projection</dt><dd>Unverified · <code>projection: NOT_VERIFIED</code></dd></div>'}
          <div><dt>Parent lineage</dt><dd>Unconfirmed</dd></div>
          <div><dt>Assessment, authority and effect</dt><dd>Unavailable in this trace</dd></div>
          <div><dt>Live listener and peer session</dt><dd>Unavailable in this trace</dd></div>
        </dl>
      </section>
    </div>
    <section class="dest-section evidence-stage-proof" id="evidence-stage-proof">
      <header><div><h2>${html(title)}</h2><p class="dest-source">Selected handoff · Kernel ${html(kernel)} · ${html(path.scope ?? EVIDENCE_PATH_CAPTURE.scope)}</p></div></header>
      <p>${html(description)}</p>
      <dl class="perspective-facts">${path.runId?`<div><dt>Run</dt><dd><code>${html(path.runId)}</code></dd></div>`:''}
        <div><dt>${html(proofLabel)}</dt><dd><code>${html(proof ?? 'Unavailable')}</code></dd></div>
        <div><dt>Verification evidence SHA-256</dt><dd><code>${html(path.verificationSha256 ?? EVIDENCE_PATH_CAPTURE.verificationSha256)}</code></dd></div></dl>
    </section>
    <section class="frame-panel evidence-path-stage-table">
      <div class="flow-panel-head"><div><h2>Exact custody records</h2><p>One signed observation · independently checked handoffs</p></div></div>
      <div class="flow-table-wrap" tabindex="0" role="region" aria-label="Exact custody records">
        <table class="flow-table"><thead><tr><th scope="col">Stage</th><th scope="col">Kernel</th><th scope="col">Matching reference</th></tr></thead>
        <tbody>${stages.map(([id,label,stageKernel,,refLabel,ref])=>`<tr${id===active?' data-current':''}>
          <th scope="row">${stageLink(id,label)}</th><td>${html(stageKernel)}</td><td><small>${html(refLabel)}</small><code>${html(ref ?? 'Unavailable')}</code></td></tr>`).join('')}</tbody></table>
      </div>
    </section>
    <details id="evidence-path-source" class="recorded-source" data-disclosure="evidence-path-source">
      <summary>Source references</summary>
      <dl class="perspective-facts evidence-path-references">
        <div><dt>Event reference SHA-256</dt><dd><code>${html(path.eventReference)}</code></dd></div>
        ${projected?`<div><dt>Process reference SHA-256</dt><dd><code>${html(path.processReference)}</code></dd></div>`:''}
        <div><dt>Original envelope SHA-256</dt><dd><code>${html(path.envelopeSha256)}</code></dd></div>
        <div><dt>Receiver work ID</dt><dd><code>${html(path.workId)}</code></dd></div>
        <div><dt>Receiver request SHA-256</dt><dd><code>${html(path.requestSha256)}</code></dd></div>
        <div><dt>Verification evidence SHA-256</dt><dd><code>${html(path.verificationSha256??EVIDENCE_PATH_CAPTURE.verificationSha256)}</code></dd></div>
      </dl>
    </details>
  </section>`;
}

export function recordedView(state){
  if(state.recordedIndex)return recordedLibrary(state);
  if(state.evidencePath)return recordedEvidencePath(state);
  if(state.actionScenario){
    const raw=state.displayAction?._scenario===state.actionScenario?state.displayAction:null;
    const isIncarnation=state.actionScenario==='changed-incarnation';
    const headline=isIncarnation?'Recovery unconfirmed · incarnation changed':'Observation unavailable · effect unproven';
    const detail=isIncarnation
      ?'Recovery witness refers to a different process incarnation; same-process thaw is unconfirmed.'
      :(raw?.kernelCommit?.status==='COMMITTED'
        ?'Kernel commit recorded, but physical effect observation is unavailable (effect unproven).'
        :'Action effect observation is unavailable (effect unproven).');
    return `<section class="console-page recorded-page" aria-label="Action audit state">
      <nav class="display-breadcrumb" aria-label="Breadcrumbs"><ol><li><a href="#/recorded">Evidence library</a></li><li><a href="#/decisions/action/${html(state.actionScenario)}" aria-current="page">${html(state.actionScenario)}</a></li></ol></nav>
      <div class="console-title"><div><h1>Recorded evidence · ${html(state.actionScenario)}</h1><p>Display action state · strict effect separation</p></div></div>
      <div class="recorded-proof" data-verdict="${isIncarnation?'changed-incarnation':'commit-only'}" role="status">
        <h2>${html(headline)}</h2>
        <p>${html(detail)}</p>
      </div>
      <dl class="recorded-facts">
        <div><dt>Scenario</dt><dd class="mono">${html(state.actionScenario)}</dd></div>
        <div><dt>Independent effect</dt><dd>${raw?.observation?html(JSON.stringify(raw.observation)):'Observation unavailable'}</dd></div>
        <div><dt>Recovery verdict</dt><dd>${isIncarnation?'Recovery unconfirmed (different process incarnation)':'Recovery unconfirmed'}</dd></div>
      </dl>
    </section>`;
  }
  const {cases,scope,topology,demoReadiness,researchValidity,packetSha256,manifestSha256}=RECORDED_EVIDENCE;
  const record=cases[state.recordedCase];
  const decision=retainedDecisionFacts(record);
  const {receipt,observation,commit,refused,sampled,frozen,recovered,changedIncarnation}=decision;
  const name={'missing-proof':'Target refusal',normal:'Containment and recovery'};
  const proof=sampled
    ? ['Target sampled unfrozen',`Samples span ${formatNsAsMs(observation.windowNs,3)} ms after refusal`]
    : recovered ? ['Freeze and same-process recovery observed','The same process resumed after thaw.']
    : changedIncarnation ? ['Freeze observed · incarnation changed','Recovery witness refers to a different process incarnation; same-process thaw is unconfirmed.']
    : frozen ? ['Freeze observed','Same-process recovery remains unconfirmed.']
    : commit && !observation ? ['Kernel commit recorded · effect unknown','Kernel commit receipt is present, while an independent physical effect witness is absent.']
    : [refused?'Target refusal reported':'Target verdict recorded','An independent effect witness is unavailable for this run and target.'];
  const verdictTag = refused ? 'refused' : recovered ? 'restored' : changedIncarnation ? 'changed-incarnation' : commit && !observation ? 'commit-only' : 'unconfirmed';
  const summary=refused
    ? '<p>The presenter binding did not match. The target refused the request.</p>'
    : recovered ? `<dl class="recorded-heartbeats">
        <div><dt>Target heartbeat after thaw</dt><dd>${observation.targetHeartbeat.join(' → ')}</dd><small>The same process resumed.</small></div>
        <div><dt>Bystander heartbeat during containment</dt><dd>${observation.bystanderHeartbeat.join(' → ')}</dd><small>The bystander continued to make progress.</small></div>
      </dl>` : `<p>${html(proof[1])}</p>`;
  const returnButton=state.nativeOrigin?'<button class="outline-button native-return" data-action="SCREEN" data-value="live">Return to inspection</button>':'';
  const currentBreadcrumbHref=state.fleetCapture?`#/delivery/${state.fleetRun}/${state.fleetNode}`:`#/case/${record.scenario}/${state.casePerspective}`;
  return `<section class="console-page recorded-page" aria-label="Recorded evidence">
    <nav class="display-breadcrumb" aria-label="Breadcrumbs"><ol><li><a href="#/recorded">Evidence library</a></li><li><a href="${html(currentBreadcrumbHref)}" aria-current="page">${state.fleetCapture?'Node delivery':'Native case'}</a></li></ol></nav>
    <div class="console-title"><div><h1>${state.fleetCapture?`Recorded node data · Node ${state.fleetNode}`:'Recorded evidence'}</h1><p>${state.fleetCapture?'D07/M3 · 10 logical nodes · 2 Linux kernels':`${html(scope)} · ${topology.nodes} logical node · ${topology.kernels} Linux kernel`}</p></div></div>
    ${recordedAccess(state)}
    <div class="console-tabs" role="tablist" aria-label="Recorded cases">${cases.map((entry,index)=>{const selected=!state.fleetCapture&&index===state.recordedCase;return `<button type="button" role="tab" data-action="RECORDED_CASE" data-index="${index}" aria-selected="${selected}" tabindex="${selected?'0':'-1'}">${html(name[entry.scenario])}</button>`;}).join('')}<button type="button" role="tab" data-action="OPEN_FLEET_CAPTURE" aria-selected="${Boolean(state.fleetCapture)}" tabindex="${state.fleetCapture?'0':'-1'}">Fleet delivery</button></div>
    ${state.fleetCapture?fleetDelivery(state):`
    <nav class="data-access case-data-access" aria-label="Selected case records">
      <button type="button" class="outline-button" data-action="OPEN_DATA_SECTION" data-id="recorded-stages">Evidence by stage ${uiIcon('arrow-down')}</button>
      <button type="button" class="outline-button" data-action="OPEN_DATA_SECTION" data-id="recorded-source">Provenance ${uiIcon('arrow-down')}</button>
      <button type="button" class="outline-button" data-action="OPEN_DATA_SECTION" data-id="recorded-comparison">Compare outcomes ${uiIcon('arrow-down')}</button>
      <button type="button" class="outline-button" data-action="OPEN_DATA_SECTION" data-id="recorded-handoff">Operator handoff ${uiIcon('arrow-down')}</button>
    </nav>
    <div class="case-layout"><div class="case-findings"><div class="recorded-proof" data-verdict="${verdictTag}">
      <h2>${html(proof[0])}</h2>
      <p>${html(proof[1])}</p>
    </div>
    <div class="perspective-switch case-switch" role="tablist" aria-label="Investigation perspective">${casePerspectives.map(([id,label])=>{const selected=id===state.casePerspective;return `<button type="button" role="tab" data-action="CASE_PERSPECTIVE" data-value="${id}" aria-controls="case-perspective" aria-selected="${selected}" aria-pressed="${selected}" tabindex="${selected?'0':'-1'}">${label}</button>`;}).join('')}</div>
    <section id="case-perspective">${state.casePerspective==='overview'?`<dl class="recorded-facts">
      <div><dt>Target decision</dt><dd>${refused?'Refused · presenter mismatch':'Admitted and enforced'}</dd></div>
      <div><dt>Recovery</dt><dd>${refused&&sampled?'No thaw required in this case':recovered?'Thaw on the same process':'Unconfirmed'}</dd></div>
      <div><dt>Event loss</dt><dd>${record.eventLoss==='UNKNOWN'?'Unknown · count unavailable':html(record.eventLoss)}</dd></div>
      <div><dt>Cleanup</dt><dd>${record.cleanup==='VERIFIED_RESTORED'?'Restoration verified':html(record.cleanup)}</dd></div>
    </dl>` : ''}${caseDetail(state.casePerspective,record,decision,summary)}</section>
    ${recordedDecisionStages(record,decision)}</div><aside class="case-context"><h2>Capture scope</h2>
    <dl><div><dt>Export</dt><dd>${html(scope)}</dd></div><div><dt>Topology</dt><dd>${topology.nodes} node · ${topology.kernels} kernel</dd></div>
    <div><dt>Run ID</dt><dd><code>${html(record.runId)}</code></dd></div>
    <div><dt>Target reference SHA-256</dt><dd>${copyHashMarkup(record.targetReference, { head: 16, tail: 8, label: 'Target reference SHA-256' })}</dd></div></dl>
    <details id="recorded-source" class="recorded-source" data-disclosure="recorded-source">
      <summary>Source and limits</summary>
      <p>Sanitized D26/M1 native export. The two cases share one Linux boot.</p>
      <p>Demo readiness ${demoReadiness==='NOT_ASSESSED'?'unassessed':html(demoReadiness)} · Research validation ${researchValidity==='PENDING'?'pending':html(researchValidity)}</p>

      <p>Configured lease ${record.leaseMs} ms · Recorded stage failures ${record.stageFailures} · Aborts ${record.aborts}</p>
      <p>Packet SHA-256 ${copyHashMarkup(packetSha256, { head: 16, tail: 8, label: 'D26/M1 packet SHA-256' })}</p>
      <p>Manifest SHA-256 ${copyHashMarkup(manifestSha256, { head: 16, tail: 8, label: 'D26/M1 manifest SHA-256' })}</p>
      ${receipt ? `<p>Decision verifier · ${html(receipt.scope)} · matched run and target</p><p>Verifier SHA-256 ${copyHashMarkup(receipt.verificationSha256, { head: 16, tail: 8, label: 'Decision verifier SHA-256' })}</p>` : ''}
    </details>${caseHandoff(record,scope,decision,RECORDED_EVIDENCE)}</aside></div>
    <details id="recorded-comparison" class="case-comparison" data-disclosure="case-comparison"><summary>Compare the two recorded outcomes</summary>
      <table><thead><tr><th scope="col">Native case</th><th scope="col">Decision</th><th scope="col">Independent observation</th></tr></thead>
      <tbody>${cases.map(entry=>{
        const {sampled,recovered,observation}=retainedDecisionFacts(entry);
        const result=sampled?`Sampled unfrozen over ${formatNsAsMs(observation.windowNs,2)} ms`:
          recovered?`After thaw, target heartbeat ${observation.targetHeartbeat.join(' → ')}`:'No matching recovery or refusal witness';
        return `<tr><th scope="row">${html(name[entry.scenario])}</th><td>${html(entry.outcome)}</td><td>${html(result)}</td></tr>`;
      }).join('')}</tbody></table>
    </details>`}
    ${returnButton}
  </section>`;
}
