import { ACTUATION_CAPTURE, EVIDENCE_PATH_CAPTURE, FLEET_CAPTURE, OBSERVATION_CAPTURE, RECORDED_EVIDENCE } from './recorded-evidence.js';
import { html } from './helpers.js';

export function recordedAccess(state, {consoleView=false}={}) {
  const node = state.fleetNode ?? 1;
  const run = state.fleetRun ?? 'burst';
  const nodeRoute = `#/delivery/${run}/${node}`;
  return `<nav class="data-access" aria-label="Direct data access">
    ${consoleView?'<span class="data-access-scope">Retained &amp; synthetic pivots (changes source)</span>':''}
    <a class="outline-button" data-direct-access="library" href="#/recorded" data-source-pivot="retained" title="Opens retained native evidence library (switches source from live console)" ${state.recordedIndex&&!consoleView?'aria-current="page"':''}>Recorded evidence library</a>
    <a class="outline-button" data-direct-access="node" href="${nodeRoute}" data-source-pivot="retained" title="Opens retained node details for Node ${node} (switches source)" ${state.screen==='recorded'&&state.fleetCapture&&!state.deliverySection?'aria-current="page"':''}>Recorded node data</a>
    <a class="outline-button" data-direct-access="transfers" href="${nodeRoute}/transfers" data-source-pivot="retained" title="Opens retained node transfers for Node ${node} (switches source)" ${state.screen==='recorded'&&state.fleetCapture&&state.deliverySection?'aria-current="page"':''}>Recorded node transfers</a>
    <a class="outline-button" data-direct-access="path" href="#/evidence/path/a-to-b" data-source-pivot="retained" title="Opens retained cross-kernel evidence path (switches source)" ${state.screen==='recorded'&&state.evidencePath==='a-to-b'?'aria-current="page"':''}>Recorded evidence path</a>
    <a class="outline-button" data-direct-access="decisions" href="#/decisions" data-source-pivot="retained" title="Opens retained admission decisions (switches view)" ${state.screen==='live'&&state.destination==='decisions'&&state.decisionsMode!=='example'&&state.decisionsMode!=='authorization'?'aria-current="page"':''}>Recorded decisions</a>
    <a class="outline-button" data-direct-access="coverage" href="#/coverage/kernel" data-source-pivot="live" title="Opens local host collector coverage" ${state.screen==='live'&&state.destination==='coverage'&&state.workspace==='kernel'?'aria-current="page"':''}>Local coverage</a>
    ${consoleView?`<a class="outline-button" data-direct-access="services" href="#/coverage/services" data-source-pivot="live">Service readings</a>
      <a class="outline-button" data-direct-access="receipts" href="#/evidence/receipts" data-source-pivot="live" ${state.evidenceMode==='receipts'&&state.destination==='evidence'?'aria-current="page"':''}>Local mesh receipts</a>
      <a class="outline-button" data-direct-access="replay" href="#/replay/node/node-03" data-source-pivot="synthetic" title="Opens modeled synthetic replay node view (changes source to synthetic fixture)">Replay node data <small>Synthetic</small></a>`:''}
  </nav>`;
}

export function recordedLibrary(state) {
  const node = state.fleetNode ?? 1;
  const signedMatches = OBSERVATION_CAPTURE.nodes.reduce((total,entry)=>
    total + entry.cases.reduce((sum,record)=>sum + record.references.length,0),0);
  const paths = Object.entries(EVIDENCE_PATH_CAPTURE.paths);
  const cases = RECORDED_EVIDENCE.cases;
  const groups = [
    ['Node observations and delivery','D06/M3 · D07/M3',
      `${signedMatches} matched fixture observations across ten logical nodes on Linux. Compare nominal and burst delivery per node.`,
      [['#/delivery/burst/'+node,'Open node records'],['#/delivery/nominal/'+node,'Open nominal capture']]],
    ['Cross-kernel evidence and custody','D12/M2 · ARM64 custody',
      'Follow signed observations, durable custody and assessor receipts. Each path states which stages the verifier confirmed.',
      paths.map(([id,path])=>['#/evidence/path/'+id,path.title ?? `Kernel ${path.from} → ${path.to}`])],
    ['Target decisions and recovery','D25/M1 · D26/M1',
      `${cases.length} native cases with target verdicts and independent workload observations.`,
      cases.map(entry=>[`#/case/${entry.scenario}/overview`,entry.scenario==='missing-proof'?'Target refusal':'Containment and recovery'])],
    ['Authorization and independent effect','D17/M1',
      `${ACTUATION_CAPTURE.custodyFrames} custody frames and a separately verified freeze and thaw trace.`,
      [['#/decisions/authorization','Open authorization trace']]],
  ];
  return `<section class="console-page recorded-page evidence-library" aria-labelledby="evidence-library-title">
    <div class="console-title"><div><h1 id="evidence-library-title">Recorded evidence library</h1>
      <p>Retained Linux runs · observation, custody, decisions and effects</p></div></div>
    ${recordedAccess(state)}
    <div class="library-toolbar"><label for="library-query">Filter evidence groups</label>
      <input id="library-query" type="search" value="${html(state.libraryQuery)}" autocomplete="off" maxlength="96" placeholder="Capture ID, node, decision…">
      <button class="outline-button" type="button" data-action="CLEAR_LIBRARY_FILTER">Clear filter</button>
      <p id="library-count" role="status">${groups.length} of ${groups.length} evidence groups</p></div>
    <div class="display-empty" id="library-empty" hidden><strong>No matching evidence groups</strong><p>Clear the filter or search for a capture ID.</p></div>
    <div class="evidence-library-grid">${groups.map(([title,scope,summary,links])=>`
      <section class="frame-panel evidence-library-card">
        <span class="capture-chip">${html(scope)}</span><h2>${html(title)}</h2><p>${html(summary)}</p>
        <div class="data-access">${links.map(([url,label])=>`<a class="outline-button" href="${html(url)}">${html(label)} ↗</a>`).join('')}</div>
      </section>`).join('')}</div>
  </section>`;
}

const observationLabels = {
  parent_exec:'Parent exec', child_exec:'Child exec', fixture_file:'File open attempt',
  fixture_mapping:'File-backed executable mapping', anonymous_mapping:'Anonymous executable mapping',
  non_executable_mapping_filtered:'Non-executable mapping filtered', loopback_attempts:'Loopback connect attempts',
  fork:'Fork', parent_exit:'Parent exit', child_exit:'Child exit',
};

export function recordedNodeObservations(nodeId) {
  const node = OBSERVATION_CAPTURE.nodes.find(entry=>entry.id===nodeId);
  if (!node) return '';
  const matched = node.cases.reduce((total,entry)=>total + entry.references.length,0);
  return `<section id="recorded-node-observations" class="frame-panel recorded-node-observations">
    <div class="flow-panel-head"><div><h2>Kernel hook observations · Node ${node.id}</h2>
      <p>D06/M3 · fixed native fixture on ten logical nodes</p></div>
      <strong>${matched} matched to assessor receipts · ${node.signedObservations} signed observations in this capture</strong></div>
    <div class="flow-table-wrap" role="region" aria-label="Matched hook observations" tabindex="0">
      <table class="flow-table"><thead><tr><th scope="col">Verified case</th><th scope="col" class="num">Expected</th>
      <th scope="col" class="num">Signed</th><th scope="col" class="num">Matched</th><th scope="col">Event reference SHA-256</th></tr></thead>
      <tbody>${node.cases.map(entry=>`<tr><th scope="row">${observationLabels[entry.id]}</th><td class="num">${entry.expected}</td>
        <td class="num">${entry.signed}</td><td class="num">${entry.references.length}</td><td class="recorded-event-refs">${entry.references.length?
          entry.references.map(reference=>`<code>${html(reference)}</code>`).join(''):'Filtered by the executable mapping probe'}</td></tr>`).join('')}</tbody></table>
    </div>
    <p>File and connect rows show hook attempts. Separate fixture witnesses checked the read byte, accepted loopback byte, refused connection, mappings and exit.</p>
    <p>Unavailable from this source: ${OBSERVATION_CAPTURE.unavailable.map(html).join(', ')}.</p>
    <p>Independent verifier SHA-256 <code>${html(OBSERVATION_CAPTURE.verificationSha256)}</code></p>
  </section>`;
}
