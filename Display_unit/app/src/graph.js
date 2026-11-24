import { lifecycleAt, receiptTitle } from './lifecycle.js';
import { FIXTURE, LINKS, NODES, STAGES, nodeDetail, relayAt, TRACE } from './fixtures.js';
import { clock, html, kargusMeter } from './helpers.js';
import { replayBoundaries, replayElapsed, replayEndpoints, replayNodeTransfers, replayRecord, replayRecords } from './replay-flow.js';
import { replayWorkspaceRoute } from './routes.js';
import { uiIcon } from './recorded.js';

export function svgGraph(state, {compact=false, trace=false}={}) {
  const selected=state.selectedNode;
  const showDeliveries=!compact||trace;
  const active=showDeliveries?replayRecord(state.traceStep,state.path)?.event.transport:null;
  const lens=compact?'peering':state.lens;
  const visibleEvents=TRACE.slice(0,state.traceStep+1);
  const hasCapability=visibleEvents.some(event=>event.id==='capability');
  const crosses=(edge,[from,to])=>(edge.a===from&&edge.b===to)||(edge.a===to&&edge.b===from);
  const visibleLinks=LINKS.filter(edge=>lens==='peering'||(
    lens==='evidence'&&relayAt(edge,state.traceStep)
  ));
  const selectedEdge=state.selection?.type==='edge'?LINKS.find(x=>x.id===state.selection.id):null;
  const focusNodes=new Set();
  if(!compact && selected){
    if(selectedEdge){
      focusNodes.add(selectedEdge.a);
      focusNodes.add(selectedEdge.b);
    }else{
      focusNodes.add(selected);
      for(const edge of visibleLinks){
        if(edge.a===selected)focusNodes.add(edge.b);
        else if(edge.b===selected)focusNodes.add(edge.a);
      }
    }
  }
  if(active){focusNodes.add(active[0]);focusNodes.add(active[1]);}
  const arrows=[];
  const edges=visibleLinks.map(edge=>{
    const a=NODES.find(n=>n.id===edge.a),b=NODES.find(n=>n.id===edge.b);
    const linked=selectedEdge?edge.id===selectedEdge.id:(edge.a===selected||edge.b===selected);
    const relay=showDeliveries && (lens==='evidence'||lens==='peering') ? relayAt(edge,state.traceStep) : null;
    const label=relay ? 'Inspect signed evidence relay '+relay.transport.join(' to ')+', 1 modeled delivery' :
      'Inspect peer link '+edge.a+' to '+edge.b+', '+(edge.status==='unknown'?'status unknown':'modeled authenticated');
    const hasTransport=active&&crosses(edge,active);
    const edgeDimmed=!compact && Boolean(selected) && !linked && !hasTransport;
    if(relay){
      const [from,to]=relay.transport[0]===a.id?[a,b]:[b,a];
      const index=TRACE.indexOf(relay);
      arrows.push(`<g class="flow-edge-marker${index===state.traceStep?' is-current':''}" transform="translate(${(from.x+to.x)/2} ${(from.y+to.y)/2})"
        data-action="TRACE_JUMP" data-index="${index}" data-interactive="true" role="button" tabindex="0" aria-label="Select ${html(relay.title)} from ${html(from.id)} to ${html(to.id)}"${index===state.traceStep?' aria-current="step"':''}>
        <title>${html(relay.title)}: ${html(from.id)} to ${html(to.id)}</title>
        <circle r="19"/><path transform="rotate(${Math.atan2(to.y-from.y,to.x-from.x)*180/Math.PI})" d="M-7 -6L4 0L-7 6"/>
      </g>`);
    }
    return `<g class="mesh-link ${linked?'related':''} ${relay?'has-delivery':''} ${hasTransport?'evidence-relay':''} ${edge.status==='unknown'?'unknown-link':''}${edgeDimmed?' is-dimmed':''}"${edgeDimmed?' data-dimmed="true"':''} data-interactive="true" data-action="EDGE" data-id="${edge.id}" role="button" tabindex="0" aria-label="${html(label)}">
      <title>${html(label)}</title>
      <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke-width="17" stroke="transparent"/>
      <line class="visible-link" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" />
    </g>`;
  }).join('');
  const nodes=NODES.map(n=>{
    const current=n.id===selected;
    const transportDest=active?.[1]===n.id;
    const localEvent=n.id===FIXTURE.originNode&&(lens==='workload'||lens==='authority'&&hasCapability);
    const nodeDimmed=!compact && Boolean(selected) && !focusNodes.has(n.id) && !localEvent;
    return `<g class="mesh-node ${current?'selected':''} ${n.status==='stale'?'stale':''} ${transportDest?'transport-destination':''} ${localEvent?'local-event':''}${nodeDimmed?' is-dimmed':''}"${nodeDimmed?' data-dimmed="true"':''} data-interactive="true" data-action="NODE" data-id="${n.id}" tabindex="0" role="button" aria-label="Inspect ${n.id} ${n.service}, ${n.status}${localEvent?', source-local record at this step':''}">
      <title>${html(n.id)} · ${html(n.service)} (${html(n.status)})</title>
      ${current?`<circle class="node-halo" cx="${n.x}" cy="${n.y}" r="35"/>`:''}
      <circle class="node-disc" cx="${n.x}" cy="${n.y}" r="26"/>
      <text class="node-number" x="${n.x}" y="${n.y+4}" text-anchor="middle">${n.id.slice(-2)}</text>
      ${!compact?`<text class="node-label" x="${n.x}" y="${n.y+47}" text-anchor="middle">${html(n.name)}</text>`:''}
      ${n.status==='stale'?`<path d="M${n.x+19},${n.y-17} l8,-8 m-8,0 l8,8" stroke="var(--warning)" stroke-width="2"/>`:''}
    </g>`;
  }).join('');
  return `<svg class="mesh-svg ${compact?'compact':''}" viewBox="60 66 858 500" role="group" aria-label="Synthetic ten-node topology, ${lens} lens"><defs><pattern id="grid" patternUnits="userSpaceOnUse" width="33" height="33"><path d="M33 0H0V33" fill="none" stroke="var(--grid)" stroke-width="1"/></pattern></defs><rect x="60" y="66" width="858" height="500" fill="url(#grid)"/>${edges}${arrows.join('')}${nodes}</svg>`;
}

function pipelineStages(state,{small=false}={}){
  const selected=state.stage;
  return `<div class="pipeline ${small?'pipeline-small':''}" role="group" aria-label="K-ARGUS source-local trust boundary pipeline">${STAGES.map((s,i)=>`<button class="pipeline-stage ${selected===s.id?'is-active':''}" data-action="STAGE" data-value="${s.id}" aria-pressed="${selected===s.id}" title="${html(s.description)}"><span class="stage-top">${s.zone} / ${s.id}</span><strong>${s.name}</strong><small>${s.detail}</small></button>`).join('<span class="pipe-arrow" aria-hidden="true">→</span>')}</div>`;
}
export { pipelineStages };

function replayTransferRows(records, state) {
  return records.map(record => {
    const picked = record.index === state.traceStep;
    const parent = replayRecord(record.parent, state.path);
    const [from,to] = replayEndpoints(record);
    const quality = record.joinStatus === 'unresolved' ? 'Unresolved' : record.joinQuality;
    return `<tr class="flow-${record.lane}" ${picked?'data-current':''}>
      <td><button class="flow-record-button" data-action="INSPECT_TRANSFER" data-index="${record.index}"
        aria-controls="record-inspector" aria-label="Inspect ${html(record.kind)} at ${clock(record.event.time)} UTC" ${picked?'aria-current="step"':''}>
        <strong>${html(record.kind)}</strong><small>${clock(record.event.time)} UTC · ${record.event.receipt}</small></button></td>
      <td><strong>${html(from)} <span aria-label="to">→</span> ${html(to)}</strong>
        <small>${html(record.zones.map(zone=>zone ?? 'Zone unspecified').join(' → '))}</small>
        <small>${html(record.payloadType)} · ${html(record.fields)}</small></td>
      <td class="flow-quantity">${record.count} ${record.event.transport?'delivery':'record'}<small>${html(record.unit)}${record.direction?` · ${record.direction}`:''}</small></td>
      <td><small>${html(record.relation)} · Fixture model</small><small>Join: ${html(quality)}</small><code>${html(record.key)}</code>
        ${record.envelope?`<small>Envelope <code>${html(record.envelope)}</code></small>`:''}
        ${parent?`<small>From ${html(parent.key)} · +${replayElapsed(parent,record)} s in replay</small>`:''}</td>
    </tr>`;
  }).join('');
}

function flowQuantityBreakdown(records) {
  const byDirection = { Local: new Map(), In: new Map(), Out: new Map() };
  for (const {direction, relation, count} of records) {
    const types = byDirection[direction];
    types.set(relation, (types.get(relation) ?? 0) + count);
  }
  const headings = [['Local','Local records'],['In','Incoming deliveries'],['Out','Outgoing deliveries']];
  return `<dl class="flow-breakdown" aria-label="Modeled quantities by direction and type">
    ${headings.filter(([direction])=>byDirection[direction].size).map(([direction,label])=>
      `<div data-direction="${direction}"><dt>${label}</dt><dd><ul>${
        [...byDirection[direction]].map(([type,count])=>`<li><strong>${count}</strong> <span>${html(type)}</span></li>`).join('')
      }</ul></dd></div>`).join('')}
    </dl>`;
}

export function replayFlowTable(state, node) {
  const records = node ? replayNodeTransfers(state,node) : replayRecords(state).filter(record=>record.event.transport);
  const envelopeCount = new Set(records.filter(record=>record.envelope).map(record=>record.envelope)).size;
  const local = records.filter(record=>!record.event.transport).length;
  const inbound = records.filter(record=>record.direction==='In').length;
  const outbound = records.filter(record=>record.direction==='Out').length;
  const deliveryTotal = inbound + outbound;
  const envelopeSummary = `${envelopeCount} unique ${envelopeCount===1?'envelope':'envelopes'}`;
  const summary = node ? `${local} local · ${inbound} in · ${outbound} out` :
    `${records.length} ${records.length===1?'delivery':'deliveries'} · ${envelopeSummary}`;
  const heading = node ? `Component transfers · ${node}` : 'Mesh evidence deliveries';
  const lanes = node ? records : [];
  const components = lanes.length ? `<ol class="component-flows" aria-label="Reached component handoffs">
    ${lanes.map(record=>{
      const [from,to] = replayEndpoints(record);
      const [producerZone,consumerZone] = record.zones;
      return `<li class="flow-${record.lane}" data-direction="${record.direction}">
      <button data-action="TRACE_JUMP" data-index="${record.index}" ${record.index===state.traceStep?'aria-current="step"':''}>
        <span>${html(from)}<small>${html(producerZone ?? 'Zone unspecified')}</small></span>
        <span class="component-link"><b>${record.event.receipt} · ${html(record.kind)} · ${record.direction}</b><i aria-hidden="true"></i>
          <span>${record.count} ${record.event.transport?'delivery':'record'}</span></span>
        <span>${html(to)}<small>${html(consumerZone ?? 'Zone unspecified')}</small></span>
      </button></li>`;
    }).join('')}</ol>` : '';
  return `<section class="frame-panel replay-flows"${node?' id="node-transfers"':''}>
    <div class="flow-panel-head"><div><h3${node?'':' id="mesh-deliveries-title" tabindex="-1"'}>${heading}</h3><p>Through ${clock(state.time)} UTC · synthetic records</p></div><strong>${summary}</strong></div>
    ${lanes.length?flowQuantityBreakdown(lanes):''}
    ${node && deliveryTotal?`<p class="flow-envelope-summary">${deliveryTotal} modeled ${deliveryTotal===1?'delivery':'deliveries'} · ${envelopeSummary}</p>`:''}
    ${components}
    ${records.length ? `<div class="flow-table-wrap" tabindex="0" role="region" aria-label="${heading} table">
      <table class="flow-table"><thead><tr><th scope="col">Checkpoint</th><th scope="col">Producer → consumer · payload</th><th scope="col">Quantity &amp; unit</th><th scope="col">Relation · correlation · quality</th></tr></thead>
        <tbody>${replayTransferRows(records,state)}</tbody></table></div>`
      : `<p class="flow-empty">${node?'No fixture records for this node at the cursor. Its runtime traffic is unknown.':'No signed evidence deliveries yet at this checkpoint.'}</p>`}
    <p class="fine-print">${node?'Counts cover only modeled inputs, outputs and local records for this node.':'1 envelope, 2 deliveries across modeled peer hops. Peer links alone show connectivity.'} ${state.path==='veto'?'Veto branch leaves commit and physical effect absent.':'Absent effect witness leaves physical outcome unknown.'} Wire bytes and throughput are unavailable.</p></section>`;
}

function replayNodeCard(state, node) {
  const records = replayNodeTransfers(state,node.id);
  const active = records.find(record => record.index === state.traceStep);
  const local = records.filter(record=>record.direction==='Local').length;
  const inbound = records.filter(record=>record.direction==='In').length;
  const outbound = records.filter(record=>record.direction==='Out').length;
  return `<aside class="hole hole-circle replay-node-card" aria-label="Selected node flow preview">
    <div class="replay-node-id"><strong>${node.id}</strong><span>${html(node.service)}</span></div>
    <div class="replay-node-counts"><span><b>${local}</b> local</span><span><b>${inbound}</b> in</span><span><b>${outbound}</b> out</span></div>
    ${active?`<div class="replay-node-event flow-${active.lane}"><strong>${html(active.kind)}</strong><small>${html(active.from)} → ${html(active.to)}</small></div>`:
      '<small>No handoff for this node at this checkpoint</small>'}
    <button type="button" class="outline-button" data-action="EXPANSION" data-value="deep">Inspect components ${uiIcon('arrow-up-right')}</button>
  </aside>`;
}

function replayNodeCheckpoints(state, node) {
  const checkpoints=replayNodeTransfers({...state,traceStep:TRACE.length-1},node.id);
  if (!checkpoints.length) return `<p>No checkpoints for ${node.id} in this fixture branch. Runtime activity is unknown.</p>`;
  return `<ol class="node-checkpoints">${checkpoints.map(record=>{
    const stage=record.index===state.traceStep?'At cursor':record.index<state.traceStep?'Reached':'Later in replay';
    return `<li class="flow-${record.lane}">
      <button data-action="TRACE_JUMP" data-index="${record.index}" ${stage==='At cursor'?'aria-current="step"':''}>
        <time datetime="${record.event.time}">${clock(record.event.time)} UTC</time>
        <strong>${html(record.kind)} <small>${record.event.receipt} · ${record.direction}</small></strong>
        <span>${html(record.from)} → ${html(record.to)}</span>
        <span class="checkpoint-stage" data-stage="${stage}">${stage}</span>
      </button></li>`;
  }).join('')}</ol>`;
}

export function nodeView(state,health,modes) {
  const n=nodeDetail(state.selectedNode);
  if(!n) return '';
  const reached=replayNodeTransfers(state,n.id);
  const counts=['Local','In','Out'].map(direction=>reached.filter(record=>record.direction===direction).length);
  const neighbors=LINKS.filter(edge=>edge.a===n.id||edge.b===n.id);
  const omittedCount=Math.max(0,NODES.length - (neighbors.length + 1));
  const omittedEdges=Math.max(0,LINKS.length - neighbors.length);
  const reportingNodes=NODES.filter(node=>node.status==='fresh').length;
  const staleNodes=NODES.length - reportingNodes;
  const lineage=n.lineage? `<ol class="node-process-lineage">${n.lineage.map(p=>`<li><strong>${html(p.command)}</strong><code>${html(p.anchor)}</code></li>`).join('')}</ol>`:
    `<div class="unavailable"><strong>LOCAL ANCESTRY UNAVAILABLE</strong><p>${html(n.limitation)}</p></div>`;
  const stage=STAGES.find(x=>x.id===state.stage)||STAGES[0];
  const sections=[['node-identity-coverage','Identity & coverage'],['node-peer-context','Mesh relationships'],['node-transfers','Component transfers & records'],['node-checkpoints','Branch checkpoints'],['node-lineage','Process ancestry'],['node-contracts','Stage boundaries']];
  return `<section class="node-page" aria-labelledby="node-title">
    <nav class="display-breadcrumb" aria-label="Node location"><ol><li><a href="${html(replayWorkspaceRoute(state,'cell'))}">Cell 07 mesh</a></li><li aria-current="page">${html(n.id)}</li></ol></nav>
    <div class="node-data-head">
      <div><p class="mono muted">CELL-07 · ${html(n.region)} · Synthetic node</p><h1 id="node-title">${html(n.id)} <span class="muted">/ ${html(n.service)}</span></h1>
        <p>${html(n.confidence)} · ${html(n.name)}</p>
        ${n.lineage?`<p class="mono muted">Partial process identity · ${html(n.lineage.at(-1).anchor)}</p>`:''}</div>
      <div class="data-access"><button type="button" class="outline-button" data-action="SCREEN" data-value="cell">${uiIcon('arrow-left')} Back to mesh</button>
        <button type="button" class="outline-button" data-action="NODE" data-id="${n.id}">Inspect node record</button>
        <label class="node-picker">Switch node <select data-action="NODE_DETAIL_PICK">${NODES.map(node=>
          `<option value="${node.id}" ${node.id===n.id?'selected':''}>${node.id} · ${html(node.name)}</option>`).join('')}</select></label></div>
    </div>${modes}
    <dl class="node-data-metrics" aria-label="Records through the replay cursor">
      ${[['Local records',counts[0]],['Incoming deliveries',counts[1]],['Outgoing deliveries',counts[2]],['Logical peers',neighbors.length]].map(([label,value])=>
        `<div><dt>${label}</dt><dd>${value}</dd></div>`).join('')}
    </dl>
    <p class="node-data-cursor">Fixture counts through ${clock(state.time)} UTC. Peer links describe modeled connectivity.</p>
    <nav class="data-access" aria-label="Node data sections">${sections.map(([id,label])=>
      `<button type="button" class="outline-button" data-action="OPEN_DATA_SECTION" data-id="${id}">${label} ${uiIcon('arrow-down')}</button>`).join('')}</nav>
    <section id="node-identity-coverage" class="frame-panel">
      <div class="flow-panel-head"><div><h2>Identity &amp; coverage</h2><p>${html(n.service)} · ${html(n.region)} / ${html(n.cell)}</p></div><a class="outline-button" href="#/coverage/kernel">Open Coverage</a></div>
      <dl class="node-identity-grid">
        <div><dt>Role</dt><dd>${html(n.service)}</dd></div>
        <div><dt>Kernel / boot scope</dt><dd class="mono">Unavailable in fixture</dd></div>
        <div><dt>Freshness</dt><dd>${html(n.status)} · cursor ${clock(state.time)} UTC</dd></div>
        <div><dt>Supported types</dt><dd>Exec observation, connect attempt, signed evidence relay</dd></div>
        <div><dt>Cell completeness</dt><dd>${NODES.length} expected · ${reportingNodes} reported · ${staleNodes} missing/stale</dd></div>
      </dl>
      <details class="why-unavailable" data-disclosure="node-why-unavailable"><summary>Why unavailable?</summary>
        <p>Synthetic cell replay omits live host boot UUIDs and real kernel cookie attachments; only modeled process ancestry for Node 03 is embedded. Open <a href="#/coverage/kernel">Local coverage</a> for collector-backed host coverage.</p>
      </details>
    </section>
    ${replayFlowTable(state,n.id)}
    <section id="node-checkpoints" class="frame-panel">
      <div class="flow-panel-head"><div><h2>Branch checkpoints</h2><p>${state.path==='veto'?'Veto':'Admitted'} branch · later checkpoints are outside the current cursor</p></div></div>
      ${replayNodeCheckpoints(state,n)}
    </section>
    <div class="node-detail-grid">
      <section id="node-lineage" class="frame-panel"><h2>Execution ancestry</h2>${lineage}
        <p class="fine-print">Complete five-field process anchors are unavailable. The lineage is illustrative.</p></section>
      <section id="node-peer-context" class="frame-panel"><h2>Mesh relationships</h2>
        <p class="fine-print">${omittedCount} non-adjacent fixture nodes omitted (${omittedEdges} non-adjacent peer links omitted from local peer focus).</p>
        <div class="mini-graph">${svgGraph(state,{compact:true})}</div>
        <div class="flow-table-wrap" tabindex="0" role="region" aria-label="Focused peer relationships table">
          <table class="flow-table"><thead><tr><th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Type</th><th scope="col">Direction</th><th scope="col">Status</th><th scope="col">Proof</th></tr></thead>
            <tbody>${neighbors.map(edge=>{
              const peer=edge.a===n.id?edge.b:edge.a;
              const delivery=relayAt(edge,state.traceStep);
              const direction=delivery?(delivery.transport[0]===n.id?'Out':'In'):'Bidirectional link';
              return `<tr><td>${html(delivery?delivery.transport[0]:n.id)}</td><td><a href="${html(replayWorkspaceRoute(state,'node',peer))}" class="data-link">${html(peer)}</a></td><td>${delivery?'Signed evidence relay':'Logical peer link'}</td><td>${direction}</td><td>${edge.status==='unknown'?'Unconfirmed':'Modeled authenticated'}</td><td>${delivery?`<button class="outline-button" data-action="INSPECT_TRANSFER" data-index="${TRACE.indexOf(delivery)}">${html(delivery.receipt)} proof</button>`:'No transfer'}</td></tr>`;
            }).join('')}</tbody>
          </table>
        </div>
        <ul class="node-peer-list">${neighbors.map(edge=>{
          const peer=edge.a===n.id?edge.b:edge.a;
          const delivery=relayAt(edge,state.traceStep);
          return `<li><a href="${html(replayWorkspaceRoute(state,'node',peer))}" class="data-link">${peer}</a><span>${
            edge.status==='unknown'?'Unconfirmed':'Modeled authenticated'}${delivery?` · ${html(delivery.transport.join(' → '))} · 1 delivery`:''}</span></li>`;
        }).join('')}</ul></section>
    </div>
    <section id="node-contracts" class="frame-panel"><h2>Stage contracts &amp; five boundaries</h2>${pipelineStages(state)}
      <p class="pipeline-detail">${html(stage.zone)} / ${html(stage.id)} · ${html(stage.description)}</p>
      <ul class="node-peer-list">${replayBoundaries.map(b=>`<li><strong>${html(b.label)}</strong><span>${html(b.rule)}</span></li>`).join('')}</ul>
      <p>${html(n.limitation)}</p></section>
  </section>`;
}

export function meshView(state,health,modes) {
  const n=nodeDetail(state.selectedNode);
  const edge=LINKS.find(x=>x.id===state.selection.id);
  const graph=svgGraph(state);
  const deliveryCount=replayRecords(state).filter(record=>record.event.transport).length;
  const lifecycle=lifecycleAt(state.path,state.time);
  const decision={ 'NOT ISSUED':'No capability issued', ISSUED:'Capability issued · target decision pending',
    ADMITTED:'Target admitted', 'LOCALLY VETOED':'Target vetoed', COMMITTED:'Committed · effect unproven',
    'EFFECT OBSERVED':'Effect observed' }[lifecycle.label];
  const caption={workload:'Workload · Source-local attempt (Workload attempts path)', evidence:'Evidence · Modeled delivery through cursor (Evidence distribution path)',
    authority:'Authority · '+decision+' (Security control path)', peering:'Peering · Directional evidence overlay'};
  const isNode=state.selection.type==='node';
  const receipt=state.selection.type==='receipt'?TRACE[state.selection.id]:null;
  let overlay='';
  if(state.expansion==='aperture' && isNode) {
    overlay=replayNodeCard(state,n);
  } else if(state.expansion==='section' && isNode) {
    overlay=`<div class="hole hole-section" aria-label="Node trust boundary section"><div class="hole-title">SECTION CUT / ${html(n.id.toUpperCase())}</div>${pipelineStages(state,{small:true})}<button type="button" class="hole-action" data-action="EXPANSION" data-value="deep">FULL NODE VIEW ${uiIcon('arrow-up-right')}</button></div>`;
  } else if(state.expansion==='seam') {
    overlay=`<div class="hole hole-seam" aria-label="Observed evidence and edge semantics"><div class="hole-title">${edge?`CONNECTION SEAM / ${html(edge.a)} — ${html(edge.b)}`:'CONNECTION SEAM'}</div><div class="seam-row"><span>CONNECT ATTEMPT</span><span>≠</span><span>DELIVERED SESSION</span></div><p>${edge?html(edge.status):'Select a peer link to see its fixture status.'}</p><button type="button" class="hole-action" data-action="TRACE_START">OPEN INVESTIGATION TRACE ${uiIcon('arrow-up-right')}</button></div>`;
  }
  return `<section class="mesh-page" aria-label="Cell mesh visualization">
    <div class="dashboard-title">
      <div><h1>Cell 07 dashboard</h1><p>US East · ${NODES.length} logical nodes</p></div>
      <div class="mesh-actions"><button type="button" class="outline-button" data-action="SCREEN" data-value="fleet">Fleet</button><button type="button" class="primary-button" data-action="TRACE_START">Run trace</button></div>
    </div>
    <section class="dashboard-health" aria-label="System health">
      <div><h2>${health.issues.length?'Attention required':'Reporting normally'}</h2>
        <p>${health.stale.length?health.stale.map(node=>`<button type="button" class="console-record issue-source" data-action="NODE" data-id="${html(node.id)}">${html(node.id)} stale</button>`).join(' · '):'All sources reporting'}
          ${health.unknown.length?` · ${health.unknown.length} unconfirmed peer links`:''}</p></div>
      <div class="dashboard-coverage"><strong>${health.fresh}/${NODES.length}</strong><span>Sources reporting</span>
        ${kargusMeter({ value: health.fresh, max: NODES.length, label: `${health.fresh} of ${NODES.length} sources reporting`, variant: 'segments', className: 'dashboard-coverage-meter' })}</div>
      <button type="button" class="outline-button" data-action="OPEN_ISSUES">Open issues · ${health.issues.length}</button>
    </section>
    <div class="mesh-topology-controls">
      <div class="mesh-heading">
        <h2>Mesh topology</h2>
        <div class="topology-control-group topology-group-depth" role="group" aria-label="Zoom depth">
          <span class="topology-control-label">Depth</span>
          ${modes}
        </div>
      </div>
      <div class="graph-controls">
        <div class="topology-control-group topology-group-lens">
          <span class="topology-control-label" id="lens-tablist-label">Lens</span>
          <div class="lens-row" role="tablist" aria-labelledby="lens-tablist-label">${[['peering','Peering'],['evidence','Evidence'],['workload','Workload'],['authority','Authority']].map(([x,label])=>`<button type="button" role="tab" class="lens-btn ${state.lens===x?'selected active':''}" data-action="LENS" data-value="${x}" aria-selected="${state.lens===x}" aria-pressed="${state.lens===x}" tabindex="${state.lens===x?'0':'-1'}" aria-controls="graph-stage-panel">${label}</button>`).join('')}</div>
        </div>
        <div class="topology-control-group topology-group-picker">
          <label class="node-picker">Node <select data-action="NODE_PICK" aria-label="Inspect node"><option value="" disabled selected>Pick node</option>${NODES.map(node=>`<option value="${node.id}">${node.id}</option>`).join('')}</select></label>
        </div>
      </div>
    </div>
    <div class="graph-stage" id="graph-stage-panel" role="tabpanel" aria-label="Topology graph, ${html(state.lens)} lens">
      <div class="graph-caption">${caption[state.lens]}</div>
      <div class="graph-composition ${overlay&&state.expansion==='aperture'?'has-aperture':''}">
        <div class="graph-canvas">${graph}</div>${overlay}
      </div>
      <div class="graph-legend">○ Fresh <span>◌ Stale</span> <span>${state.lens==='peering'?'— Peer link · dashed if unknown · arrow: 1 evidence delivery':state.lens==='evidence'?'→ 1 modeled signed evidence delivery per arrow':'◎ Source-local record'}</span> <button type="button" class="mesh-delivery-link" data-action="VIEW_MESH_DELIVERIES">Deliveries · ${deliveryCount} ${uiIcon('arrow-down')}</button></div>
    </div>
    <div class="view-caption"><strong>Selected:</strong> ${edge?`${html(edge.a)} ↔ ${html(edge.b)} · ${html(edge.status)}`:receipt?html(receiptTitle(receipt,state.path)):`${html(n.id.toUpperCase())} · ${html(n.confidence)} <span>${html(n.limitation)}</span>`}</div>
    ${replayFlowTable(state)}
  </section>`;
}
