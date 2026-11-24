import { FIXTURE, LINKS, NODES, OPS, TRACE } from './fixtures.js';
import { CONSOLE_TABS } from './state.js';
import { clock, html } from './helpers.js';
import { lifecycleAt, receiptTitle } from './lifecycle.js';

export function cellHealth() {
  const stale=NODES.filter(node=>node.status==='stale');
  const unknown=LINKS.filter(link=>link.status==='unknown');
  const issues=[
    ...stale.map(node=>({title:'Observation feed stale',status:'Stale',nodes:[node.id],
      source:node.id,detail:'Current local activity is unknown. Last sample time is unavailable.',action:'NODE',id:node.id})),
    ...unknown.map(link=>({title:'Peer authentication unconfirmed',status:'Unconfirmed',nodes:[link.a,link.b],
      source:link.a+' ↔ '+link.b,detail:'Peer authentication is unconfirmed. This link touches a stale source.',action:'EDGE',id:link.id})),
  ];
  return {fresh:NODES.length-stale.length,stale,unknown,issues};
}

const consoleDescriptions={
  issues:'Review reporting gaps and unconfirmed peer links in Cell 07.',
  paths:'Follow observed stage and delivery records through the selected replay time.',
  evidence:'Inspect source-local observations and the recorded evidence relay.',
  actions:'Review proposal, issuance, admission, commit, and independent effect.',
  endpoints:'Inspect modeled peer pairs and their recorded authentication state.',
  resources:'Review the available resource records and their measurement limits.',
};

function traceRows(state){
  const notes={
    observed:'Observed attempt',sealed:'Sealed evidence',proposal:'Proposed',
    capability:'Issued',admission:state.path==='veto'?'Locally vetoed':'Admitted',
    commit:'Committed',effect:'Effect observed',
  };
  return TRACE.slice(0,state.traceStep+1).map((record,index)=>({
    title:receiptTitle(record,state.path),
    nodes:record.transport||[record.node],
    source:record.transport?record.transport.join(' → '):record.node,
    detail:record.transport?'Signed evidence only · '+record.receipt:record.receipt+' · '+record.phase,
    status:notes[record.id]||'Evidence relayed',
    time:clock(record.time)+' UTC',index,action:'RECEIPT',
  }));
}

function consoleRows(state){
  if(state.consoleTab==='issues')return cellHealth().issues;
  if(state.consoleTab==='endpoints')return LINKS.map(link=>({
    title:link.a+' ↔ '+link.b,
    nodes:[link.a,link.b],source:'Logical peer pair',
    status:link.status==='unknown'?'Unconfirmed':'Authenticated in fixture',
    detail:'Workload session unconfirmed',action:'EDGE',id:link.id,
  }));
  if(state.consoleTab==='resources')return OPS.resources.map(record=>({
    title:record.name,nodes:[record.node],source:record.source,detail:record.detail,status:'Measurement unavailable',
  }));
  const rows=traceRows(state);
  if(state.consoleTab==='evidence')return rows.filter((_,index)=>['O0','O1','O2'].includes(TRACE[index].receipt));
  if(state.consoleTab==='actions')return rows.filter((_,index)=>['O4','O5','O6'].includes(TRACE[index].receipt));
  return rows;
}

function matchingConsoleRows(state){
  const query=state.consoleQuery.trim().toLowerCase();
  return consoleRows(state).filter(row=>(state.consoleScope==='all'||row.nodes.includes(state.consoleScope))
    &&[row.title,row.source,row.status,row.detail,row.time].some(field=>field?.toLowerCase().includes(query)));
}

export function consoleSelectionVisible(state){
  const actions={node:'NODE',edge:'EDGE',receipt:'RECEIPT'};
  return matchingConsoleRows(state).some(row=>row.action===actions[state.selection.type]
    &&(row.id??row.index)===state.selection.id);
}

export function consoleResults(state){
  const rows=matchingConsoleRows(state);
  const timed=['paths','evidence','actions'].includes(state.consoleTab);
  const empty=state.consoleTab==='actions'&&!state.consoleQuery.trim()&&state.consoleScope==='all'
    ? 'No action records at this replay time.' : 'No records match this scope and search.';
  return `<p class="console-count" role="status">${rows.length} ${rows.length===1?'record':'records'} in scope</p>
      ${rows.length?`<div class="console-records">
      <table role="table" aria-label="${html(CONSOLE_TABS.find(([id])=>id===state.consoleTab)[1])}">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Record</th><th role="columnheader" scope="col">Source</th><th role="columnheader" scope="col">Status</th>${timed?'<th role="columnheader" scope="col" class="num">Time</th>':''}</tr></thead>
        <tbody role="rowgroup">${rows.map(row=>`<tr role="row">
          <td role="cell">${row.action?`<button class="console-record" data-action="${row.action}" ${row.id?`data-id="${html(row.id)}"`:`data-index="${row.index}"`}
            ${state.inspectorOpen&&(row.id??row.index)===state.selection.id?'aria-expanded="true"':'aria-expanded="false"'} aria-controls="record-inspector">${html(row.title)}</button>`:`<strong>${html(row.title)}</strong>`}
            <small>${html(row.detail)}</small></td>
          <td role="cell" class="console-source">${html(row.source)}</td><td role="cell"><span class="console-status ${['Stale','Unconfirmed','Locally vetoed','Measurement unavailable'].includes(row.status)?'needs-attention':''}">${html(row.status)}</span></td>
          ${timed?`<td role="cell" class="console-time num">${html(row.time)}</td>`:''}</tr>`).join('')}</tbody>
      </table></div>`:`<p class="console-empty">${empty}</p>`}`;
}

export function operationsConsole(state){
  const health=cellHealth();
  const lifecycle=lifecycleAt(state.path,state.time);
  const caseInScope=state.consoleScope==='all'||state.consoleScope===FIXTURE.originNode;
  return `<section class="console-page" aria-label="Operations console">
    <div class="console-title"><div><h1>Operations console</h1><p>Cell 07 · ${health.fresh} of ${NODES.length} sources reporting</p></div>
      <button class="outline-button" data-action="SCREEN" data-value="trace">Open replay</button></div>
    <nav class="console-tabs" aria-label="Console workspaces">${CONSOLE_TABS.map(([id,label])=>`
      <button data-action="CONSOLE_TAB" data-value="${id}" ${id===state.consoleTab?'aria-current="page"':''}>${label}</button>`).join('')}</nav>
    <div class="console-context">
      <p>${consoleDescriptions[state.consoleTab]}</p>
      ${['paths','evidence','actions'].includes(state.consoleTab)?`<p class="console-asof">Replay through <time datetime="${html(state.time)}">${clock(state.time)} UTC</time></p>`:''}
      ${state.consoleTab==='actions'?(caseInScope?`<p class="console-outcome"><strong>${html(FIXTURE.originNode)} · ${html(lifecycle.label)}</strong> · ${html(lifecycle.description)}. ${state.path==='veto'&&lifecycle.label==='LOCALLY VETOED'?'Recovery was unnecessary for this refusal.':'Recovery receipt unavailable in this replay.'}</p>`
        :'<p class="console-outcome">No action case for the selected node.</p>'):''}
    </div>
    <div class="console-filters">
      <label>Node scope <select data-action="CONSOLE_SCOPE">
        <option value="all" ${state.consoleScope==='all'?'selected':''}>All nodes</option>
        ${NODES.map(node=>`<option value="${node.id}" ${node.id===state.consoleScope?'selected':''}>${node.id}</option>`).join('')}
      </select></label>
      <label>Search records <input type="search" maxlength="80" data-action="CONSOLE_QUERY" value="${html(state.consoleQuery)}"></label>
      <button class="outline-button" data-action="CONSOLE_CLEAR">Clear filters</button>
    </div>
    <div id="console-results">${consoleResults(state)}</div>
  </section>`;
}
