import { observedAnalytics } from './observed-analytics.js';
import { html } from './helpers.js';
import { RECORDED_EVIDENCE, FLEET_CAPTURE, ACTUATION_CAPTURE, EVIDENCE_PATH_CAPTURE } from './recorded-evidence.js';
import { ANALYTICS_FIXTURE } from './analytics-data.js';
import { securityAnalytics } from './security-analytics.js';
import { workloadsDestinationView } from './workloads-destination.js';
import { evidenceDestinationView } from './evidence-destination.js';
import { coverageDestinationView, policyDestinationView, decisionsDestinationView } from './coverage-destination.js';
import { overviewDestinationView } from './overview-destination.js';
import { formatNsAsMs, parseUnsigned64 } from './telemetry-contract.js';
import { hasSyntheticProposalPrefix } from './join-guard.js';

export const destinations = [
  ['overview', 'Overview'], ['analytics', 'Analytics'], ['workloads', 'Workloads & nodes'], ['evidence', 'Evidence'],
  ['assessments', 'Assessments'], ['decisions', 'Decisions & recovery'], ['coverage', 'Coverage & health'],
];

export const destinationGroups = [
  { id: 'monitor', label: 'Monitor', items: ['overview', 'workloads', 'evidence', 'coverage'] },
  { id: 'analyze', label: 'Analyze', items: ['analytics', 'assessments', 'decisions'] },
];

const caseNames = { 'missing-proof': 'Presenter mismatch', normal: 'Containment and recovery' };

function caseLink(index, perspective, label) {
  return `<button class="dest-link" data-action="OPEN_NATIVE_CASE" data-index="${index}" data-value="${perspective}">${html(label)}</button>`;
}

function fleetLink(mode, label, node) {
  return `<button class="dest-link" data-action="OPEN_FLEET_CAPTURE" data-value="${mode}"${node ? ` data-id="${node}"` : ''}>${html(label)}</button>`;
}

function deliveryTotals(run) {
  const nodes = run.kernels.flatMap(kernel => kernel.nodes);
  return {
    gaps: nodes.reduce((sum, node) => sum + node.gaps, 0),
    receipts: nodes.reduce((sum, node) => sum + node.admitted, 0),
    signed: nodes.reduce((sum, node) => sum + node.signed, 0),
    nodes: nodes.length,
  };
}

function observationLabel(record) {
  if (record.observation.kind === 'SAMPLED_UNFROZEN') return 'Target sampled unfrozen';
  if (record.observation.kind === 'FREEZE_AND_SAME_INCARNATION_THAW') return 'Freeze and same-process recovery observed';
  return 'Observation unavailable';
}

export function worklist(id, state) {
  const cases = RECORDED_EVIDENCE.cases;
  const runs = Object.entries(FLEET_CAPTURE.runs);
  if (id === 'workloads') {
    const mode = state.fleetRun ?? 'burst';
    const run = FLEET_CAPTURE.runs[mode];
    return {title:'Node inventory', source:`D07/M3 · ${mode} capture`, headers:['Logical node','Linux kernel','Signed records','Assessor receipts','Missing receipts'],
      rows:run.kernels.flatMap(kernel => kernel.nodes.map(node => ({
        name:`Node ${node.id}`, link:fleetLink(mode, `Node ${node.id}`, node.id),
        cells:[`Kernel ${kernel.id.toUpperCase()}`, node.signed, node.admitted, node.gaps], ref:run.runId,
      })))};
  }
  if (id === 'evidence') {
    return {title:'Evidence index', source:'Retained Linux captures', headers:['Record set','Producer / scope','Available evidence','Reference'],
      rows:[
        ...Object.entries(EVIDENCE_PATH_CAPTURE.paths).map(([direction,path]) => {
          const name=path.title??`Exec evidence · Kernel ${path.from} → ${path.to}`;
          const checkpoint=path.revisionTimeNs!=null?'Committed remote exec revision':'Assessor custody receipt';
          return {name,
            link:`<button class="dest-link" data-action="OPEN_EVIDENCE_PATH" data-value="${direction}">${html(name)}</button>`,
            cells:[`${path.scope??EVIDENCE_PATH_CAPTURE.scope} · Cross-kernel exec`,checkpoint,path.eventReference],ref:path.workId,
          };
        }),
        ...cases.map((record,index) => ({name:caseNames[record.scenario], link:caseLink(index,'audit',caseNames[record.scenario]),
          cells:['D26/M1 · Native case',observationLabel(record),record.runId], ref:RECORDED_EVIDENCE.packetSha256})),
        ...runs.map(([mode,run]) => ({name:`${mode} delivery`, link:fleetLink(mode,`${mode === 'burst' ? 'Burst' : 'Nominal'} delivery`),
          cells:['D07/M3 · Independent verifier',`${deliveryTotals(run).receipts} assessor receipts`,run.runId], ref:FLEET_CAPTURE.verificationSha256})),
      ]};
  }
  if (id === 'decisions') {
    return {title:'Decision history', source:`${RECORDED_EVIDENCE.scope} · Retained native cases`, headers:['Investigation','Target verdict','Independent observation','Recovery'],
      rows:cases.map((record,index) => {
        const refused=record.outcome==='REJECTED_PRESENTER_MISMATCH';
        const recovered=record.observation.kind==='FREEZE_AND_SAME_INCARNATION_THAW';
        const sampledUnfrozen=record.observation.kind==='SAMPLED_UNFROZEN';
        const verdict=refused?'Refused · presenter mismatch':record.outcome==='ADMITTED_AND_ENFORCED'?'Admitted and enforced':record.outcome;
        return {
          name:caseNames[record.scenario], link:caseLink(index,'decision',caseNames[record.scenario]),
          cells:[verdict, observationLabel(record), recovered?'Same process resumed':refused&&sampledUnfrozen?'No thaw required for this refused attempt':'Recovery unconfirmed'],
          ref:`${record.runId} ${record.outcome}`,
        };
      })};
  }
  const burst = FLEET_CAPTURE.runs.burst;
  return {title:'Investigations', source:'Retained Linux captures', headers:['Investigation','Source','Finding','Inspect'],
    rows:[
      {name:'Burst delivery gaps',link:fleetLink('burst','Burst delivery gaps'),cells:['D07/M3',`${deliveryTotals(burst).gaps} missing assessor receipts`,'Node delivery'],ref:burst.runId},
      ...cases.map((record,index) => ({
        name:caseNames[record.scenario],link:caseLink(index,'overview',caseNames[record.scenario]),
        cells:[RECORDED_EVIDENCE.scope,observationLabel(record),'Target and workload'],ref:record.runId,
      })),
    ]};
}

export function destinationResults(id, state) {
  const table = worklist(id, state);
  const query = (state.destinationQuery ?? '').trim().toLowerCase();
  const rows = table.rows.filter(row => [row.name,row.ref,...row.cells].some(value => String(value).toLowerCase().includes(query)));
  const sort = state.destinationSort?.[id];
  if(sort){
    const value=row=>sort.column===0 ? row.name : row.cells[sort.column-1];
    rows.sort((left,right)=>{
      const a=value(left), b=value(right);
      const comparison=typeof a==='number' && typeof b==='number' ? a-b : String(a).localeCompare(String(b),'en',{numeric:true});
      return sort.descending ? -comparison : comparison;
    });
  }
  const count = `<p class="dest-count" role="status">${rows.length} of ${table.rows.length} records</p>`;
  if (!rows.length) return `${count}<p class="dest-empty">No matching records in this source. <button data-action="CLEAR_DESTINATION_QUERY" class="dest-link">Clear search</button></p>`;
  // Explicit roles keep table semantics when the decision rows reflow on narrow screens.
  const role = name => id === 'decisions' ? ` role="${name}"` : '';
  return `${count}<div class="dest-table-scroll" role="region" aria-label="${html(table.title)}" tabindex="0"><table class="dest-table"${role('table')}>
    <caption class="sr-only">${html(table.title)} · ${html(table.source)}</caption><thead${role('rowgroup')}><tr${role('row')}>${table.headers.map((label,column)=>{
      const selected=sort?.column===column;
      return `<th scope="col"${role('columnheader')}${selected ? ` aria-sort="${sort.descending?'descending':'ascending'}"` : ''}><button class="dest-sort" data-action="DESTINATION_SORT" data-id="${column}" aria-label="Sort by ${html(label)}">${html(label)} <span aria-hidden="true">${selected ? sort.descending?'↓':'↑' : '↕'}</span></button></th>`;
    }).join('')}</tr></thead>
    <tbody${role('rowgroup')}>${rows.map(row => `<tr${role('row')}><th scope="row"${role('rowheader')}>${row.link}</th>${row.cells.map((cell,index) => `<td${role('cell')}${id==='evidence' && index===2 ? ' class="mono evidence-reference"' : ''}${id==='decisions' ? ` data-label="${html(table.headers[index+1])}"` : ''}>${id==='decisions' ? `<span class="decision-cell-label" aria-hidden="true">${html(table.headers[index+1])}</span>` : ''}${html(String(cell))}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}

const sourceRequirements = {
  workloads:['Live process identity unavailable','The collector reads service units. Tracking a workload across events requires its boot, cgroup, birth time, PID and mount namespace.'],
  decisions:['Live target receipts unavailable','Issuer decisions, target verdicts and effect observations require separately sourced records.'],
};

const receiptLabels={
  peer_ack:'Peer ACK recorded',
  mesh_custody:'Durable mesh custody',
  assessor_receipt:'Assessor custody receipt',
};

export function liveReceiptRows(feed) {
  if(!feed)return '<div class="display-empty"><strong>Live evidence feed unavailable</strong><p>The local collector has no current mesh receipt sample.</p><div class="data-access"><a class="outline-button" href="#/coverage/endpoints">Inspect local endpoint paths</a><a class="outline-button" href="#/recorded">Retained evidence library</a><a class="outline-button" href="#/demo/evidence">Open demo evidence</a></div></div>';
  if(!feed.rows.length)return '<div class="display-empty"><strong>No receipt checkpoints sampled</strong><p>The current sample covers the last 30 seconds.</p></div>';
  return `<p>Recent local mesh observations · up to 16 checkpoints</p><dl class="perspective-facts">
    ${feed.rows.map(row=>`<div><dt>${receiptLabels[row.stage]}</dt><dd><code class="live-receipt-digest">${html(row.frame)}</code></dd></div>`).join('')}
    </dl><p>References are exact-frame BLAKE3 digests. The same digest can appear at multiple stages.</p>`;
}

export { policyDestinationView };
export { decisionsDestinationView };

function authorizationTrace() {
  const trace=ACTUATION_CAPTURE;
  const freezer=trace.freezerTransitions.map(state=>state==='1'?'Frozen':'Unfrozen').join(' → ');
  const spanNs=parseUnsigned64(trace.spanNs,{allowSafeNumber:true}) ?? 0n;
  const budgetNs=parseUnsigned64(trace.budgetNs,{allowSafeNumber:true}) ?? 0n;
  const overrunNs=spanNs>budgetNs ? spanNs-budgetNs : 0n;
  const spanMs=formatNsAsMs(spanNs,6,{trimTrailingZeros:true});
  const budgetMs=formatNsAsMs(budgetNs,6,{trimTrailingZeros:true});
  const overrunMs=formatNsAsMs(overrunNs,6,{trimTrailingZeros:true});
  const proposalSynthetic=hasSyntheticProposalPrefix(trace.proposalId ?? trace.proposal_id);
  return `<div class="authorization-trace">
    <p class="overview-source-nav"><a class="ana-entry" href="#/decisions">Back to retained decisions</a></p>
    ${proposalSynthetic ? '<div class="truth-note" role="status"><span class="status-tag status-warn">Provisional / unjoined</span> Synthetic prop- identifier derived from capability_id; no authoritative proposal_id binding</div>' : ''}
    <nav class="data-access" aria-label="D17 trace details">
      <button class="outline-button" data-action="OPEN_DATA_SECTION" data-id="authorization-witness">Physical witness ↓</button>
      <button class="outline-button" data-action="OPEN_DATA_SECTION" data-id="authorization-recovery">Recovery proof ↓</button>
      <button class="outline-button" data-action="OPEN_DATA_SECTION" data-id="authorization-source">Source references ↓</button>
    </nav>
    <div class="evidence-path-layout">
      <section class="dest-section" aria-labelledby="authorization-stage-title">
        <header><div><h2 id="authorization-stage-title">Authorization and recovery trace</h2><p class="dest-source">Retained native evidence · ${html(trace.scope)}</p></div></header>
        <ol class="evidence-path-stages">
          <li><h3>Evidence and custody</h3><p>${trace.custodyFrames} original signed frames matched their assessor custody records.</p></li>
          <li><h3>Approved proposal</h3><p>The verifier reconstructed approval from the retained acknowledgement and matched the proposal and certificate to the evidence.</p></li>
          <li><h3>Authority path</h3><p>${trace.freshChallenges} fresh target challenge. Authority records matched the forwarded proposal. ${trace.authorityRefusals} other requests were refused by the authority.</p></li>
          <li><h3>Target admission</h3><p>${trace.admissions} recorded target-local admission.</p></li>
          <li><h3>Kernel commit</h3><p>Commit status is unconfirmed in this export.</p></li>
          <li id="authorization-witness"><h3>Independent physical observation</h3><p>${html(freezer)}. The original target heartbeat advanced from ${html(String(trace.heartbeat[0]))} to ${html(String(trace.heartbeat[1]))} after thaw.</p></li>
          <li id="authorization-recovery"><h3>Same-lease recovery</h3><p>${trace.recoveries} target recovery record, matched to the admission and to the observed thaw.</p></li>
        </ol>
      </section>
      <section class="dest-section" aria-labelledby="authorization-timing-title authorization-limits-title">
        <header><div><h2 id="authorization-timing-title">Target-reported actuation</h2><p class="dest-source">D17/M1 actuation stage</p></div>
        <span class="status-tag ${overrunNs>0n?'status-warn':'status-good'}">${overrunNs>0n?'Stage budget exceeded':'Within stage budget'}</span></header>
        <p id="authorization-timing">${html(spanMs)} ms against a ${html(budgetMs)} ms stage budget${overrunNs>0n?` · ${html(overrunMs)} ms over the stage budget`:''}.</p>
        <header><div><h2 id="authorization-limits-title">Receipt coverage</h2><p class="dest-source">One historical Linux run</p></div></header>
        <dl class="perspective-facts">
          <div><dt>Standalone issuer grant</dt><dd>Unavailable</dd></div>
          <div><dt>Independent capability signature check</dt><dd>Unavailable</dd></div>
          <div><dt>Separate kernel commit receipt</dt><dd>Unavailable</dd></div>
          <div><dt>Separate recovery grant</dt><dd>Unavailable</dd></div>
        </dl>
        <section id="authorization-source" aria-labelledby="authorization-source-title">
          <h3 id="authorization-source-title">Source references</h3>
          <dl class="perspective-facts evidence-path-references">
            <div><dt>Run ID</dt><dd><code>${html(trace.run)}</code></dd></div>
            <div><dt>Original proposal SHA-256</dt><dd><code>${html(trace.proposalSha256)}</code></dd></div>
            <div><dt>Independent verifier SHA-256</dt><dd><code>${html(trace.verificationSha256)}</code></dd></div>
          </dl>
        </section>
      </section>
    </div>
  </div>`;
}

function retainedDecisionIndex(state) {
  const [title,limit]=sourceRequirements.decisions;
  return `<section class="dest-section decision-index" aria-labelledby="decision-index-title">
    <header><div><h2 id="decision-index-title">Target decisions and recovery</h2>
    <p class="dest-source">Retained Linux cases · ${html(RECORDED_EVIDENCE.scope)}</p></div>
    <a class="dest-link" href="#/decisions/example">Open synthetic admission example</a></header>
    <div class="dest-toolbar">
      <label class="dest-search" for="decision-query">Filter decisions <input id="decision-query" type="search" data-action="DESTINATION_QUERY" value="${html(state.destinationQuery)}" maxlength="128" autocomplete="off" placeholder="Case, verdict, recovery or run ID"></label>
      <button class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Clear filter</button>
    </div>
    <div id="destination-results">${destinationResults('decisions',state)}</div>
  </section>
  <section class="dest-section" aria-labelledby="authorization-entry-title">
    <header><div><h2 id="authorization-entry-title">Authorization and recovery trace</h2>
    <p class="dest-source">${html(ACTUATION_CAPTURE.scope)} · One separately verified Linux run</p></div>
    <a class="dest-link" href="#/decisions/authorization">Inspect authorization trace</a></header>
  </section>
  <section class="dest-notice" aria-labelledby="decision-source-limit">
    <h2 id="decision-source-limit">${title}</h2><p>${limit}</p>
    <p><a class="dest-link" href="#/demo/decisions">Open demo decisions</a></p>
    <p>Separate issuer grants, kernel commit receipts and event-loss totals are unavailable in these retained cases.</p>
  </section>`;
}

export function destinationRecords(id, state = {}, survey = null) {
  if (id === 'overview') {
    return overviewDestinationView(state, survey);
  }

  if (id === 'workloads') {
    if (state.workloadsMode === 'example') {
      return `<p class="overview-source-nav"><a class="ana-entry" href="#/workloads">Back to retained node inventory</a></p>${workloadsDestinationView(state)}`;
    }
    const run = state.fleetRun ?? 'burst';
    const [title, detail] = sourceRequirements.workloads;
    return `<section class="dest-section workload-inventory" aria-labelledby="workload-inventory-title">
      <header><div><h2 id="workload-inventory-title">Node inventory</h2><p class="dest-source">D07/M3 · Retained node delivery · ${run === 'nominal' ? 'Nominal' : 'Burst'} capture</p></div>
      <a class="dest-link" href="#/workloads/example">Open synthetic topology</a></header>
      <div class="dest-toolbar">
        <label class="dest-search" for="workload-query">Filter nodes <input id="workload-query" type="search" data-action="DESTINATION_QUERY" value="${html(state.destinationQuery)}" maxlength="128" autocomplete="off" placeholder="Node, kernel or run ID"></label>
        <div class="run-picker" role="group" aria-label="Recorded workload capture">${['nominal','burst'].map(mode =>
          `<button class="outline-button" data-action="DESTINATION_RUN" data-value="${mode}" aria-pressed="${run===mode}">${mode === 'nominal' ? 'Nominal' : 'Burst'}</button>`).join('')}</div>
      </div>
      <div id="destination-results">${destinationResults(id,state)}</div>
    </section>
    <section class="dest-notice"><h2>${title}</h2><p>${detail}</p></section>`;
  }

  if (id === 'evidence') {
    if(state.evidenceMode==='receipts'){
      return `<section class="dest-section" aria-labelledby="live-receipts-title">
        <header><div><h2 id="live-receipts-title">Local mesh receipts</h2><p class="dest-source">Current collector · bounded exact-frame references</p></div>
          <a class="data-link" href="#/evidence">Retained evidence index</a></header>
        <div id="live-receipts">${liveReceiptRows(state.archive ? null : survey?.meshReceipts)}</div>
      </section>`;
    }
    if(state.evidenceMode==='example'){
      return `<p class="overview-source-nav"><a class="ana-entry" href="#/evidence">Back to the evidence index</a></p>${evidenceDestinationView(state)}`;
    }
    return `<section class="dest-section evidence-index" aria-labelledby="evidence-index-title">
      <header><div><h2 id="evidence-index-title">Evidence index</h2><p class="dest-source">Retained Linux captures</p></div>
      <a class="dest-link" href="#/evidence/example">Open synthetic DSSE ledger</a></header>
      <div class="dest-toolbar">
        <label class="dest-search" for="evidence-query">Filter evidence <input id="evidence-query" type="search" data-action="DESTINATION_QUERY" value="${html(state.destinationQuery)}" maxlength="128" autocomplete="off" placeholder="Record, scope, run or reference"></label>
        <button class="outline-button" data-action="CLEAR_DESTINATION_QUERY">Clear filter</button>
      </div>
      <p class="dest-source evidence-scroll-hint">Scroll the table to see all columns.</p>
      <div id="destination-results">${destinationResults(id,state)}</div>
    </section>
    <section class="dest-notice" aria-labelledby="live-receipts-title"><h2 id="live-receipts-title">Live mesh receipts</h2>
      <div id="live-receipts">${liveReceiptRows(state.archive ? null : survey?.meshReceipts)}</div></section>`;
  }

  if (id === 'assessments') {
    return `<div class="assessment-notice assessment-assessment-notice-text">
      <span class="assessment-empty assessment-assessment-empty-panel-6px-12px-panel">Zone 2 Threat Reasoning &amp; Causal Assessment Workspace <span class="assessment-text">Synthetic replay. No live assessment feed is connected.</span></span>
    </div>${securityAnalytics('assessment', ANALYTICS_FIXTURE)}`;
  }

  if (id === 'policy' || (id === 'analytics' && state?.analyticsLens === 'policy')) {
    return policyDestinationView(state);
  }

  if (id === 'decisions') {
    if(state.decisionsMode==='authorization')return authorizationTrace();
    return state.decisionsMode==='example'
      ? `<p class="overview-source-nav"><a class="ana-entry" href="#/decisions">Back to retained decisions</a></p>${decisionsDestinationView(state)}`
      : retainedDecisionIndex(state);
  }

  if (id === 'coverage') {
    return coverageDestinationView(state, survey);
  }

  if (id === 'analytics') {
    return '';
  }

  return '';
}
