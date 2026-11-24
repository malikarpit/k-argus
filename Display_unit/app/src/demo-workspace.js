import { html, rowChevronSvg } from './helpers.js';
import { DEMO_DECISION, DEMO_ENDPOINTS, DEMO_EVIDENCE, DEMO_METHODS, DEMO_NODES, DEMO_SCENARIO, DEMO_SERVICES, DEMO_STAGES } from './demo-data.js';
import { analyticBars, analyticFacts, analyticPanel, analyticTable, metricCards } from './analytics-ui.js';

function demoLink(destination, label) {
  return `<a class="dest-link" href="#/demo/${destination}">${html(label)}</a>`;
}

function numericTable(caption, headers, rows, numericCols = []) {
  const isNum = new Set(numericCols);
  return `<div class="ana-scroll" role="region" aria-label="${html(caption)}" tabindex="0"><table class="ana-table"><caption class="sr-only">${html(caption)}</caption><thead><tr>${headers.map((label, idx) => `<th scope="col"${isNum.has(idx) ? ' class="num"' : ''}>${html(label)}</th>`).join('')}</tr></thead><tbody>${rows.map(cells => `<tr><th scope="row">${html(cells[0])}</th>${cells.slice(1).map((cell, idx) => `<td${isNum.has(idx + 1) ? ' class="num"' : ''}>${html(cell)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}

function overview() {
  const reporting = DEMO_NODES.filter(node => node.reporting === 'Reporting').length;
  const gaps = DEMO_NODES.reduce((total, node) => total + (node.signed === null ? 0 : node.signed - node.receipts), 0);
  const gapsPanel = analyticPanel('Coverage to review', `<ul class="demo-worklist">
    <li class="kg-linked-row">${demoLink('workloads/demo-node-09','Inspect stale node')} ${rowChevronSvg()}<span>The last collector sample expired.</span></li>
    <li class="kg-linked-row">${demoLink('analytics',`Inspect ${gaps} missing receipts`)} ${rowChevronSvg()}<span>Signed count and assessor count differ at the receiver.</span></li>
    <li class="kg-linked-row">${demoLink('coverage','Review service and endpoint coverage')} ${rowChevronSvg()}<span>Service readings, socket observations and missing sensor evidence.</span></li>
  </ul>`);
  return `<div class="demo-dashboard demo-overview-grid">
    <div class="demo-section-stack">
    <section class="demo-incident" aria-labelledby="demo-incident-heading">
      <div class="demo-incident-head"><h2 id="demo-incident-heading">Demo investigation</h2><span class="status-tag status-good">Worker resumed</span></div>
      <p>A thumbnail worker attempted to connect outside its expected service boundary. In this scenario, the target temporarily froze the worker and the same process resumed.</p>
      <div class="demo-pivots"><a class="demo-primary" href="#/demo/evidence">Inspect evidence path</a>${demoLink('decisions','Review decision and recovery')}</div>
    </section>
    ${gapsPanel}</div>
    <div class="demo-section-stack">
    ${analyticPanel('Investigation scope',analyticFacts([
      ['Workload', DEMO_SCENARIO.workload], ['Target', DEMO_SCENARIO.target],
      ['Origin observer', DEMO_SCENARIO.observer], ['Assessor', DEMO_SCENARIO.assessor],
    ])+`<div class="demo-pivots">${demoLink('workloads','Find the workload')}${demoLink('assessments','Review the assessment')}</div>`)}
    ${metricCards([
      ['Reporting nodes', reporting + ' / ' + DEMO_NODES.length, 'One sample expired'],
      ['Missing receipts', gaps, 'Across reporting nodes'],
      ['Decision outcomes', '2', 'One recovery and one independent refusal'],
    ])}
    </div>
  </div>`;
}

function evidence(state) {
  const selected = DEMO_EVIDENCE.find(row => row.id === state.demoSelection) ?? DEMO_EVIDENCE[0];
  const checkpoints = DEMO_EVIDENCE.map(row => `<li${row===selected ? ' class="demo-selected-checkpoint"' : ''}>
    <a class="dest-link" href="#/demo/evidence/${row.id}"${row===selected ? ' aria-current="true"' : ''}>${html(row.stage)}</a>
    <span class="demo-event-time">${html(row.actor)} · +${row.offsetMs.toFixed(2)} ms</span>
  </li>`).join('');
  return `<div class="demo-dashboard">
    ${analyticPanel('Evidence path', `<ol class="evidence-path-stages demo-checkpoints">${checkpoints}</ol>`, 'Sample checkpoints in custody order')}
    <section class="ana-panel demo-detail" aria-labelledby="demo-selection-heading">
      <header><h2 id="demo-selection-heading" tabindex="-1">${html(selected.stage)}</h2><p>${html(selected.detail)}</p></header>
      ${analyticFacts([
      ['Origin observer', DEMO_SCENARIO.observer], ['Authenticated transport peer', DEMO_SCENARIO.relay],
      ['Receiving assessor', DEMO_SCENARIO.assessor], ['Scope', DEMO_SCENARIO.workload],
      ['Frame reference', 'demo-frame-001'], ['Origin boot', DEMO_SCENARIO.process.boot],
    ])+`<p class="ana-note">Network connection completion is unknown. Signature, transport, and custody are separate sample records.</p>
    <div class="demo-pivots">${demoLink('assessments','Read the associated assessment')}${demoLink('workloads','Inspect the process identity')}</div>`}
    </section>
  </div>`;
}

function assessments() {
  const process = DEMO_SCENARIO.process;
  return `<div class="demo-section-stack"><div class="demo-dashboard">
    ${analyticPanel('Assessment basis', `<p>The scenario raises an outbound-policy concern for the thumbnail worker because the attempted destination is outside its expected service boundary.</p>
      <ol class="evidence-path-stages">
        <li><h3>Observed in the scenario</h3><p>One source observed the attempt. Peer custody and assessor receipt corroborate delivery of that record.</p></li>
        <li><h3>Assessment</h3><p>The action proposal uses the local policy and the workload identity. The remote claim does not expand authority.</p></li>
        <li><h3>Predicted impact</h3><p>A reversible freeze may pause one worker. The queue can grow while it is frozen. This is a modeled consequence.</p></li>
      </ol>`, 'Sample assessment · demo-assessment-001')}
    ${analyticPanel('Scope and uncertainty', analyticFacts([
      ['Workload', DEMO_SCENARIO.workload], ['Evidence', 'demo-frame-001'],
      ['Observed activity', 'One outbound connection attempt'], ['Completed connection', 'Unknown'],
      ['Proposed action', 'Short, target-scoped freeze'], ['Action authority', 'Separate target admission'],
    ])+`<div class="demo-pivots">${demoLink('evidence','Check the evidence')}${demoLink('decisions','Compare the target outcomes')}</div>`)}
  </div>
  ${analyticPanel('Sample process ancestry', `<ol class="demo-lineage">
    <li>${html(process.parentName)} · PID ${process.parentPid}</li>
    <li>${html(process.name)} · PID ${process.pid}</li>
  </ol><p class="ana-note">Ancestry does not establish causal support.</p>`, 'Parent and child on the same simulated boot')}
  ${analyticPanel('Modeled alternatives', analyticTable('Demo consequence comparison',
    ['Candidate', 'Expected workload impact', 'Scope', 'Status'], [
      ['Continue observation', 'No planned pause. An additional observation could change the assessment.', 'Selected worker', 'Prediction row'],
      ['Scoped reversible freeze', 'Brief pause. The worker queue could grow during the lease.', 'One worker cgroup', 'Prediction row'],
    ]), 'Both options use the same sample evidence. The example verdict and effect are available in Decisions & recovery.')}
  ${analyticPanel('Comparison methods', analyticTable('Demo comparison methods',
    ['Method', 'Scope', 'Input available in this scenario'], DEMO_METHODS),
    'Method examples for demo-frame-001. Execution outputs unavailable.')}
  </div>`;
}

function decisions() {
  const scenario = DEMO_DECISION;
  const handoff = [
    'Demo data — simulated investigation', DEMO_SCENARIO.id + ' · ' + DEMO_SCENARIO.title,
    'Target: ' + DEMO_SCENARIO.target + ' · ' + DEMO_SCENARIO.workload,
    'Evidence reference: demo-frame-001',
    'Decision: ' + scenario.id + ' · target admitted',
    'Recovery: same process resumed at +' + scenario.recoveredMs + ' ms',
    'Separate request: demo-decision-002 · expired lease refused',
  ].join('\n');
  return `<div class="demo-section-stack"><div class="demo-dashboard">
    ${analyticPanel('Decision and recovery', analyticFacts([
      ['Proposal', 'Freeze the selected worker temporarily'],
      ['Issuer decision', `Example authority granted a ${scenario.leaseMs} ms lease`],
      ['Target admission', 'Admitted within the simulated lease'],
      ['Kernel commitment', 'Sample receipt records a freeze request applied to the target cgroup'],
      ['Independent effect', `Target frozen at +${scenario.observedFrozenMs.toFixed(2)} ms in the sample monitor`],
      ['Recovery', `Same process resumed at +${scenario.recoveredMs} ms`],
      ['Target heartbeat', scenario.heartbeat.join(' → ')],
    ])+`<div class="demo-pivots">${demoLink('assessments','Review the proposal basis')}${demoLink('workloads','Check the process identity')}</div>`, scenario.id)}
    ${analyticPanel('Expired lease refused', `<p>The target independently refused a later example request because its lease had expired. No commit was made for the refused attempt.</p>`+
      analyticFacts([['Target verdict', 'Refused · expired lease'], ['Separate refusal window', 'Sampled unfrozen'],
      ['Recovery for refused request', 'No thaw required']]), 'Separate simulated request · demo-decision-002')}
  </div>
  <details class="case-handoff ana-panel" data-disclosure="demo-handoff"><summary>Share demo investigation</summary>
    <label for="case-handoff-text">Read-only handoff</label>
    <textarea id="case-handoff-text" rows="7" readonly>${html(handoff)}</textarea>
    <div class="demo-pivots"><button type="button" class="outline-button" data-action="COPY_HANDOFF">Copy demo summary</button>
    <span id="handoff-result" role="status"></span></div>
  </details>
  </div>`;
}

function workloads(state) {
  const { process, target } = DEMO_SCENARIO;
  const query = (state.demoWorkloadQuery ?? '').trim().toLowerCase();
  const nodes = DEMO_NODES.filter(node => [node.id, `Kernel ${node.kernel}`, node.role, node.reporting].some(field => field.toLowerCase().includes(query)));
  const selected = nodes.find(node => node.id === (state.demoSelection ?? target)) ?? nodes[0];
  const filter = `<div class="demo-filter">
    <label class="dest-search" for="demo-node-query">Filter demo nodes <input id="demo-node-query" type="search" maxlength="64" autocomplete="off" data-action="DEMO_NODE_QUERY" value="${html(state.demoWorkloadQuery ?? '')}" placeholder="Node, kernel, role or state"></label>
    ${query ? '<button type="button" class="outline-button" data-action="DEMO_NODE_CLEAR">Reset filter</button>' : ''}
  </div><p class="dest-count" role="status">${nodes.length} of ${DEMO_NODES.length} nodes</p>`;
  const inventory = filter + (nodes.length ? `<div class="ana-scroll" role="region" tabindex="0" aria-label="Demo workload inventory">
    <table class="ana-table"><thead><tr><th scope="col">Node</th><th scope="col">Kernel</th><th scope="col">Role</th><th scope="col">Telemetry</th></tr></thead>
    <tbody>${nodes.map(node => `<tr class="${node===selected ? 'demo-selected-row kg-linked-row' : 'kg-linked-row'}"><th scope="row"><a class="dest-link" href="#/demo/workloads/${html(node.id)}"${node===selected ? ' aria-current="true"' : ''}>${html(node.id)} ${rowChevronSvg()}</a></th><td>Kernel ${node.kernel}</td><td>${html(node.role)}</td><td>${html(node.reporting)}</td></tr>`).join('')}</tbody></table>
  </div>` : '<p class="dest-empty">No demo nodes match this filter. <button type="button" class="outline-button" data-action="DEMO_NODE_CLEAR">Reset filter</button></p>');
  if (!selected) return analyticPanel('Demo workload inventory', inventory, '10 logical nodes across 2 kernels');
  const identity = selected.id === target ? analyticFacts([
    ['Node', target], ['PID', process.pid], ['Parent PID', process.parentPid],
    ['Boot', process.boot], ['Cgroup', process.cgroup],
    ['Process birth', process.birthNs + ' ns · origin clock'], ['Mount namespace', process.mountNamespace],
  ])+`<div class="demo-pivots">${demoLink('evidence','Follow the process evidence')}${demoLink('decisions','Inspect the outcome')}</div>`
    : analyticFacts([['Node', selected.id], ['Role', selected.role], ['Boot', selected.boot],
      ['Reporting', selected.reporting === 'Stale' ? 'Last sample expired' : 'Reporting'],
      ['Sample age', (selected.sampleAgeMs / 1000).toFixed(1) + ' s'],
      ['Last seen (UTC)', new Date(Date.parse(DEMO_SCENARIO.capturedAt) - selected.sampleAgeMs).toISOString()],
      ['Selected incident', 'No process in this scenario is anchored to this node']])+
      '<p class="ana-note">A demo sample expires after 30 seconds.</p>';
  return `<div class="demo-dashboard">
    ${analyticPanel('Demo workload inventory', inventory, '10 logical nodes across 2 kernels')}
    <section class="ana-panel demo-detail" aria-labelledby="demo-selection-heading">
      <header><h2 id="demo-selection-heading" tabindex="-1">Selected node · ${html(selected.id)}</h2>
      <p>${html(selected.id === target ? process.name : selected.role)}</p></header>${identity}
    </section>
  </div>`;
}

function analytics() {
  const reported = DEMO_NODES.filter(node => node.signed !== null);
  const signed = reported.reduce((total, node) => total + node.signed, 0);
  const receipts = reported.reduce((total, node) => total + node.receipts, 0);
  const missing = DEMO_NODES.length - reported.length;
  const gaps = reported.filter(node => node.signed > node.receipts);
  const duration = DEMO_STAGES.reduce((total, [, elapsed]) => total + elapsed, 0);
  const memory = DEMO_SERVICES.reduce((total, service) => total + service.memoryMiB, 0);
  return `<div class="demo-section-stack">
    ${metricCards([
      ['Reporting nodes', reported.length + ' / ' + DEMO_NODES.length, 'Demo capture scope'],
      ['Signed records', signed, 'Nodes with a usable sample'],
      ['Assessor receipts', receipts, 'Same reporting nodes and sample window'],
      ['Missing receipts', signed - receipts, 'Difference at the selected receiver boundary'],
    ])}
    ${analyticPanel('Where assessor receipts are missing', analyticBars('Known differences by reporting node',
      gaps.map(node => [node.id, node.signed - node.receipts]), 'receipts')+
      `<div class="demo-pivots">${gaps.map(node => demoLink('workloads/' + node.id, 'Inspect ' + node.id)).join('')}</div>`,
      'Drop location unknown. The comparison ends at assessor admission.')}
    ${analyticPanel('Sample delivery accounting', numericTable('Demo delivery by node',
      ['Node', 'Signed', 'Assessor receipts', 'Missing receipts'], DEMO_NODES.map(node => [
        node.id, node.signed ?? 'Unknown', node.receipts ?? 'Unknown',
        node.signed === null ? 'Unknown' : node.signed - node.receipts,
      ]), [1, 2, 3]), `Unknown source totals · ${missing} node excluded from the aggregate`)}
    ${analyticPanel('Mesh delivery scope', analyticFacts([
      ['Directed link', DEMO_SCENARIO.observer + ' → ' + DEMO_SCENARIO.relay],
      ['Transport', 'TCP/TLS · authenticated session in the sample'],
      ['Session state', 'Authenticated session in the sample'],
      ['Queue snapshot', '2 pending frames · 1.6 KiB retained'],
      ['Oldest pending frame', '26 ms at capture'],
      ['Wire byte totals', 'Unknown'],
    ])+`<div class="demo-pivots">${demoLink('evidence/ack','Inspect the peer acknowledgment')}${demoLink('evidence/receipt','Inspect the assessor receipt')}</div>`, 'Single demo transport link. Queue and receipt records have different scopes.')}
    <div class="demo-dashboard">
      ${analyticPanel('Stage timing budget', numericTable('Simulated stage timings',
        ['Stage', 'Example duration (µs)', 'Stage budget (µs)'], DEMO_STAGES, [1, 2]),
        `Sum of stage durations: ${(duration / 1000).toFixed(3)} ms · illustrative 10 ms path budget`)}
      ${analyticPanel('Service resource accounting', analyticBars('Charged memory history', [
        ['10:03:59', 26.4], ['10:04:00', 26.7], ['10:04:01', 27.3], ['10:04:02', Number(memory.toFixed(1))],
      ], 'MiB') + analyticFacts([
        ['Charged memory', memory.toFixed(1) + ' MiB'],
        ['Accounting scope', 'Six sampled service cgroups on demo-node-07'],
        ['Nominal target', '32 MB aggregate host resident memory'],
        ['Host resource comparison', 'Unknown · cgroup charged memory and host RSS use different accounting'],
      ])+'<p class="ana-note">Inspection renderer and browser resource use are unavailable.</p>',
        'Four one-second sample points · same six service cgroups · UTC')}
    </div>
  </div>`;
}

function coverage() {
  return `<div class="demo-section-stack"><div class="demo-dashboard">
    ${analyticPanel('Service inspection', numericTable('Demo service inventory',
      ['Unit', 'State', 'Charged memory', 'Restarts'], DEMO_SERVICES.map(service => [
        service.unit, service.state, service.memoryMiB + ' MiB', service.restarts,
      ]), [2, 3]), 'Example service readings · demo-node-07')}
    ${analyticPanel('Kernel coverage', analyticFacts([
      ['BPF LSM membership', 'Enabled in this sample'], ['Attachment inventory', 'Attachment inventory unavailable'],
      ['Reported hardware drops', '0 in this sample'], ['End-to-end event loss', 'Unknown'],
    ])+`<div class="demo-pivots">${demoLink('analytics','Review sample delivery accounting')}</div>`)}
  </div>
  ${analyticPanel('Endpoint inspection', analyticTable('Demo endpoints',
    ['Configured path', 'Purpose', 'Filesystem observation', 'Linked receipt'], DEMO_ENDPOINTS),
    'Listening and client authentication require separate readings.')}
  ${analyticPanel('Policy and adaptation history', analyticFacts([
    ['Active sample revision', 'demo-policy-r17'],
    ['Candidate', 'demo-policy-r18 · collect additional evidence'],
    ['Dwell window', '3 s elapsed of 30 s required'],
    ['Sample decision', 'Candidate held'],
  ])+analyticTable('Demo policy history', ['Revision', 'Event', 'Result'], [
    ['demo-policy-r17', 'Existing scope and lease policy', 'Active in this scenario'],
    ['demo-policy-r18', 'Candidate evaluated in dry-run mode', 'Held by the dwell guard'],
  ]), 'Simulated planning history. The active authorization policy stays at revision r17.')}
  </div>`;
}

export function demoWorkspace(id, state) {
  return `<div class="demo-workspace" data-demo-view="${html(id)}" data-demo-selection="${html(state.demoSelection ?? '')}"><div class="demo-scope">
    <strong>${html(DEMO_SCENARIO.title)}</strong>
    <span>${html(DEMO_SCENARIO.id)}</span>
    <time datetime="${html(DEMO_SCENARIO.capturedAt)}">18 Nov 2026 · 10:04:02 UTC</time>
  </div>${({evidence, assessments, decisions, workloads, analytics, coverage}[id] ?? overview)(state)}</div>`;
}
