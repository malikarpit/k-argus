import { FIXTURE, TRACE, STAGES } from './fixtures.js';
import { html, clock } from './helpers.js';
import { replayFlowTable, svgGraph } from './graph.js';
import { validTraceLast } from './state.js';
import { lifecycleAt, receiptTitle } from './lifecycle.js';
import { uiIcon } from './recorded.js';
import { stepInternals, traceNodeMatrix, traceSequenceLanes } from './trace-internals.js';

function renderInternalsPanel(internals, state) {
  const cards = internals.primaryCards.map(card => `<article>
    <h3>${html(card.title)}</h3>
    <dl>${card.rows.map(row => `<div><dt>${html(row.key)}</dt><dd${row.mono ? ' class="mono"' : ''}>${html(row.value)}${row.badge ? ` <span class="badge">${html(row.badge)}</span>` : ''}</dd></div>`).join('')}</dl>
  </article>`).join('');

  const gatesHtml = internals.gates?.length ? `<h3>${html(internals.gatesTitle)}</h3>
    <ul class="trace-gate-list">${internals.gates.map(gate => `<li class="trace-gate-item" data-status="${html(gate.status)}">
      <strong>${html(gate.id)} · ${html(gate.label)}</strong>
      <span>${html(gate.detail)}</span>
      <small class="meta-kicker">${html(gate.status.toUpperCase())}</small>
    </li>`).join('')}</ul>` : '';

  const diffHtml = internals.diffRows?.length ? `<h3>${html(internals.diffTitle)}</h3>
    <div class="trace-node-matrix-wrap" tabindex="0" role="region" aria-label="${html(internals.diffTitle)}">
      <table class="trace-diff-table">
        <thead><tr><th scope="col">Field</th><th scope="col">Origin value</th><th scope="col">At this hop</th><th scope="col">State</th></tr></thead>
        <tbody>${internals.diffRows.map(row => `<tr data-state="${html(row.state)}">
          <th scope="row"><code>${html(row.field)}</code></th>
          <td>${html(row.originValue)}</td>
          <td>${html(row.currentValue)}</td>
          <td><span class="badge">${row.state === 'mutated' ? 'Mutated at hop' : 'Immutable DSSE'}</span></td>
        </tr>`).join('')}</tbody>
      </table>
    </div>` : '';

  const vetoNote = internals.vetoNote ? `<p class="truth-note" role="status">${html(internals.vetoNote)}</p>` : '';
  const refs = internals.moduleRefs?.length
    ? `<p class="fine-print">Modeled contracts (${html(state.path)} · step ${internals.stepIndex + 1}): ${internals.moduleRefs.map(ref => `<code>${html(ref)}</code>`).join(' · ')}</p>`
    : '';

  return `${vetoNote}<div class="trace-internals-grid">${cards}</div>${gatesHtml}${diffHtml}${refs}`;
}

function renderNodeMatrixPanel(nodes, selectedNode) {
  return `<div class="trace-node-matrix-wrap" tabindex="0" role="region" aria-label="Multi-node state across 10 fixture nodes">
    <table class="trace-node-matrix">
      <thead><tr><th scope="col">Node</th><th scope="col">Role</th><th scope="col">Link status</th><th scope="col">Zone state &amp; custody</th><th scope="col">Artifacts held</th><th scope="col">Authority</th><th scope="col">Delta at step</th></tr></thead>
      <tbody>${nodes.map(node => {
        const active = node.isActiveAtStep || node.id === selectedNode;
        const roleSlug = node.role.toLowerCase().split(/[^a-z]+/)[0] || 'bystander';
        return `<tr data-role="${html(roleSlug)}"${active ? ' class="is-active" data-active="true"' : ''}${node.id === selectedNode ? ' aria-current="true"' : ''}>
          <th scope="row"><button type="button" data-action="NODE" data-id="${html(node.id)}">${html(node.id)}</button><small class="muted"> ${html(node.name)}</small></th>
          <td>${html(node.role)}</td>
          <td>${html(node.linkStatus)}</td>
          <td>${html(node.custodySummary)}</td>
          <td>${node.artifacts.length ? node.artifacts.map(item => `<span class="badge">${html(item)}</span>`).join(' ') : '<span class="muted">None</span>'}</td>
          <td>${html(node.authority)}</td>
          <td>${html(node.deltaAtStep)}</td>
        </tr>`;
      }).join('')}</tbody>
    </table>
  </div>`;
}

function renderSequenceLanesPanel(sequence, currentStep) {
  const laneMeta = {
    'node-03': 'node-03 · Origin & Target',
    'node-05': 'node-05 · Relay',
    'node-07': 'node-07 · Assessor Peer',
    'node-09': 'node-09 · Stale / Peers',
  };
  const byLane = new Map(sequence.lanes.map(id => [id, []]));
  for (const ev of sequence.events) {
    const targetLane = byLane.has(ev.toNode) ? ev.toNode : 'node-03';
    byLane.get(targetLane).push(ev);
  }
  return `<div class="trace-swimlanes" role="region" aria-label="Four-node causal sequence swimlanes">
    ${sequence.lanes.map(laneId => {
      const items = byLane.get(laneId) ?? [];
      const body = items.length
        ? items.map(ev => {
            const current = ev.index === currentStep;
            const hopText = ev.fromNode === ev.toNode ? `${ev.fromNode} internal` : `${ev.fromNode} → ${ev.toNode}`;
            return `<button type="button" class="kind-${html(ev.kind)}${current ? ' is-current' : ''}" data-action="TRACE_JUMP" data-index="${ev.index}" data-kind="${html(ev.kind)}"${current ? ' aria-current="step"' : ''}>
              <span class="meta-kicker">${ev.index + 1}. ${html(ev.receipt)} · ${html(hopText)}</span>
              <strong>${html(ev.label)}</strong>
              <span>${html(ev.protocolNote)}</span>
              ${ev.ackNote ? `<small class="muted">${html(ev.ackNote)}</small>` : ''}
            </button>`;
          }).join('')
        : `<div class="fine-print">${laneId === 'node-09' ? 'Stale sensor · excluded from corroboration; standby peers hold no INC-2048 custody.' : 'No frames delivered to this lane through the current cursor.'}</div>`;
      return `<div class="trace-swimlane-col"><div class="trace-swimlane-head">${html(laneMeta[laneId] ?? laneId)}</div>${body}</div>`;
    }).join('')}
  </div>`;
}

export function traceView(state) {
  const s=TRACE[state.traceStep];
  const last=validTraceLast(state.path);
  const veto=state.path==='veto'&&state.traceStep>=6;
  const phase=s.phase;
  const liveStep=phase==='mesh'?-1:STAGES.findIndex(stage=>stage.id===s.receipt);
  const reached=[0,1,4,5,6];
  const lifecycle=lifecycleAt(state.path,state.time);
  const internals=stepInternals(state.traceStep,state.path);
  const activeDetailTab=['internals','nodes','sequence'].includes(state.traceDetailTab)?state.traceDetailTab:'internals';
  const nodes=activeDetailTab==='nodes'?traceNodeMatrix(state.traceStep,state.path):[];
  const sequence=activeDetailTab==='sequence'?traceSequenceLanes(state.traceStep,state.path):null;
  const detailTabs=[
    ['internals','Step internals & wire diff'],
    ['nodes','Multi-node state (10)'],
    ['sequence','Sequence swimlanes'],
  ];
  const detailContent=activeDetailTab==='nodes'
    ? renderNodeMatrixPanel(nodes,state.selectedNode)
    : activeDetailTab==='sequence'
      ? renderSequenceLanesPanel(sequence,state.traceStep)
      : renderInternalsPanel(internals,state);
  return `<section class="trace-page" aria-label="Synthetic guided trace theater">
    <div class="section-header"><span>INC-2048 / GUIDED INVESTIGATION / SYNTHETIC</span><button type="button" class="outline-button" data-action="CLOSE_TRACE">Close trace ${uiIcon('close')}</button></div>
    <div class="trace-heading"><div><h1>Data journey <span class="muted">/ source to receipt</span></h1><p class="muted">Mesh arrows trace the modeled evidence envelope. The observed connect attempt remains source-local.</p></div><div class="segment-toggle trace-path-toggle" role="group" aria-label="Replay branch"><button type="button" class="segment-btn ${state.path==='admitted'?'is-active':''}" data-action="TRACE_PATH" data-value="admitted" aria-pressed="${state.path==='admitted'}">Admitted</button><button type="button" class="segment-btn ${state.path==='veto'?'is-active':''}" data-action="TRACE_PATH" data-value="veto" aria-pressed="${state.path==='veto'}">Veto</button></div></div>
    <div class="trace-controls"><button type="button" class="primary-button" data-action="TRACE_PLAY">${state.playing?`${uiIcon('pause')} PAUSE`:`${uiIcon('play')} PLAY`}</button><button type="button" class="outline-button" data-action="TRACE_PREV" ${state.traceStep===0?'disabled title="At first stage (Stage 1)" aria-label="Previous stage (at first stage)"':'title="Previous stage (Left arrow)" aria-label="Previous stage"'}>${uiIcon('arrow-left')} Step</button><button type="button" class="outline-button" data-action="TRACE_NEXT" ${state.traceStep>=last?'disabled title="At final stage" aria-label="Next stage (at final stage)"':'title="Next stage (Right arrow)" aria-label="Next stage"'}>Step ${uiIcon('arrow-right')}</button><label>Speed <select data-action="TRACE_SPEED" aria-label="Playback speed">${[0.5,1,1.5,2].map(x=>`<option value="${x}" ${state.speed===x?'selected':''}>${x}×</option>`).join('')}</select></label><span class="mono muted">STAGE ${state.traceStep+1}/${last+1} · ${clock(state.time)} UTC</span></div>
    <div class="trace-scene-grid"><div class="frame-panel scene-mesh"><div class="panel-top"><span class="meta-kicker">DISTRIBUTED SPACE / MESH</span><span class="small-tag">${s.transport?'SIGNED EVIDENCE RELAY':'LOCAL STAGE'}</span></div>${svgGraph(state,{compact:true,trace:true})}<p class="fine-print">The mesh shows logical peer context. Highlighted links carry the modeled signed evidence frame.</p></div>
    <div class="frame-panel scene-local"><div class="panel-top"><span class="meta-kicker eyebrow">${s.transport?html(s.transport.join(' → '))+' / EVIDENCE RELAY':html(s.node.toUpperCase())+' / LOCAL CONTRACTS'}</span><span class="small-tag">${html(s.receipt)} / ${html(phase.toUpperCase())}</span></div> <!-- taste-skill-ignore -->
    ${s.transport?`<p class="fine-print">Original observer and local pipeline · ${html(FIXTURE.originNode)}</p>`:''}<div class="trace-local-stages">${STAGES.map((x,i)=>`<div class="trace-local-stage ${i===liveStep?'lit':reached[i]<=state.traceStep?'complete':''}"><span>${x.zone}</span><strong>${x.name}</strong><span>${x.id}</span></div>`).join('')}</div>
    <p class="trace-zone-caption">${html(internals.zoneCaption)}</p>
    <div class="result-state ${veto?'veto':''}"><strong>${html(lifecycle.label)}</strong><span>${html(lifecycle.description)}</span></div></div></div>
    <div class="trace-step-panel"><div class="trace-step-title"><span class="meta-kicker">CURRENT RECEIPT / ${html(s.receipt)}</span><strong>${html(receiptTitle(s,state.path))}</strong></div><p>${veto?'Local admission refused the capability. The replay ends at this decision.':html(s.text)}</p>
      <div class="trace-hop-ribbon" aria-label="Active trust boundary and hop"><span>${html(internals.hopBadge)}</span><span>${html(internals.boundaryLabel)}</span><span>${html(internals.subtitle)}</span></div>
    </div>
    <div class="trace-step-row" aria-label="Replay stages">${TRACE.slice(0,last+1).map((e,i)=>`<button data-action="TRACE_JUMP" data-index="${i}" class="step-chip ${i===state.traceStep?'selected':''}" ${i===state.traceStep?'aria-current="step"':''} aria-label="${html(receiptTitle(e,state.path))} at ${clock(e.time)} UTC"><span>${i+1}</span><strong>${html(e.receipt)}</strong><small>${clock(e.time)}</small></button>`).join('')}</div>
    <div class="trace-detail-tabs" role="tablist" aria-label="Trace step inspection">${detailTabs.map(([id,label])=>{const selected=activeDetailTab===id;return `<button type="button" role="tab" class="trace-detail-tab" id="trace-tab-${id}" data-action="TRACE_DETAIL_TAB" data-value="${id}" aria-selected="${selected}" aria-controls="trace-detail-panel" tabindex="${selected?'0':'-1'}">${html(label)}</button>`;}).join('')}<button type="button" class="outline-button" data-action="RECEIPT" data-index="${state.traceStep}" aria-controls="record-inspector">Inspect record</button></div>
    <section class="trace-detail-panel" id="trace-detail-panel" role="tabpanel" aria-labelledby="trace-tab-${activeDetailTab}">${detailContent}</section>
    ${replayFlowTable(state,s.node)}
  </section>`;
}
