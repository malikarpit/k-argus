import test from 'node:test';
import assert from 'node:assert/strict';
import { initialState, transition } from '../src/state.js';
import { render } from '../src/views.js';
import { svgGraph } from '../src/graph.js';
import { cellHealth, consoleResults } from '../src/console.js';
import { lifecycleAt,availableAudits } from '../src/lifecycle.js';
import { TRACE } from '../src/fixtures.js';
import { readFile } from 'node:fs/promises';

const make=(screen)=>render(transition(initialState(),{type:'SCREEN',value:screen}));
test('every screen renders meaningful, inspectable HTML',()=>{
  for(const screen of ['cell','node','trace','fleet','region','operations','console']){
    const h=make(screen);
    assert(h.includes('K—ARGUS'),screen);
    assert(h.includes('Synthetic replay'),screen);
    assert(h.includes('<main'),screen);
    assert(h.includes('Cursor · UTC'),screen);
    assert(!h.includes('undefined'),screen);
  }
});
test('dark theme and lens buttons render',()=>{
  let s=transition(initialState(),{type:'THEME'});
  s=transition(s,{type:'LENS',value:'evidence'});
  const h=render(s);
  assert.match(h,/theme-dark/);
  assert.match(h,/Evidence · Modeled delivery through cursor/);
});
test('node 07 full view explicitly states missing local ancestry',()=>{
  let s=transition(initialState(),{type:'NODE',id:'node-07'});
  s=transition(s,{type:'EXPANSION',value:'deep'});
  const h=render(s);
  assert.match(h,/LOCAL ANCESTRY UNAVAILABLE/);
  assert.doesNotMatch(h,/miner.elf/);
});
test('historical capability status is never retroactive',()=>{
  assert.equal(lifecycleAt('admitted','2026-10-27T16:22:41Z').label,'NOT ISSUED');
  assert.equal(lifecycleAt('admitted','2026-10-27T16:24:07Z').label,'ISSUED');
  assert.equal(lifecycleAt('admitted','2026-10-27T16:24:10Z').label,'ADMITTED');
  assert.equal(lifecycleAt('admitted','2026-10-27T16:24:14Z').label,'COMMITTED');
  assert.equal(lifecycleAt('admitted','2026-10-27T16:24:15Z').label,'EFFECT OBSERVED');
  assert.equal(lifecycleAt('veto','2026-10-27T16:24:15Z').label,'LOCALLY VETOED');
  assert(!availableAudits('veto',TRACE[8].time).some(e=>['commit','effect'].includes(e.id)));
});
test('trace starts at the first observation and restores correct source-node context',()=>{
  let s=transition(initialState(),{type:'NODE',id:'node-07'});
  s=transition(s,{type:'TRACE_START'});
  assert.equal(s.time,TRACE[0].time);
  assert.equal(s.selectedNode,'node-03');
  assert.equal(s.selection.id,'node-03');
});
test('investigation lenses use different relationship sets',()=>{
  const state=initialState();
  const edgeCount=graph=>(graph.match(/data-action="EDGE"/g)||[]).length;
  assert.equal(edgeCount(svgGraph(state)),16);
  assert.equal(edgeCount(svgGraph({...state,lens:'evidence'})),2);
  assert.equal(edgeCount(svgGraph({...state,lens:'evidence',traceStep:1})),0);
  for(const lens of ['workload','authority']){
    const graph=svgGraph({...state,lens});
    assert.equal(edgeCount(graph),0,lens);
    assert.match(graph,/local-event/);
  }
});
test('trace and audit agree on the selected decision',()=>{
  const admitted=transition(makeTraceState(),{type:'TRACE_JUMP',index:6});
  assert.match(render(admitted),/<strong>ADMITTED<\/strong>/);
  const veto=transition(admitted,{type:'TRACE_PATH'});
  const audit=transition(veto,{type:'INSPECTOR',value:'audit'});
  assert.match(render(audit),/<strong>LOCALLY VETOED<\/strong>/);
  assert.match(render(audit),/Target-local veto/);
  assert.doesNotMatch(render(audit),/Kernel policy commit/);
});

function makeTraceState(){
  return transition(initialState(),{type:'SCREEN',value:'trace'});
}

test('dashboard coverage and issues come from the same cell records',()=>{
  const health=cellHealth();
  assert.equal(health.fresh,9);
  assert.equal(health.stale.length,1);
  assert.equal(health.unknown.length,2);
  assert.equal(health.issues.length,health.stale.length+health.unknown.length);
  assert.match(render(initialState()),/Open issues · 3/);
  const state=transition(initialState(),{type:'OPEN_ISSUES'});
  assert.match(consoleResults(state),/3 records in scope/);
});

test('console inspection preserves the replay cursor and returning preserves the workspace',()=>{
  let state=transition(initialState(),{type:'CONSOLE_TAB',value:'evidence'});
  state=transition(state,{type:'CONSOLE_SCOPE',value:'node-05'});
  state=transition(state,{type:'CONSOLE_QUERY',value:'relay'});
  state=transition(state,{type:'RECEIPT',index:2});
  assert.equal(state.time,TRACE[7].time);
  assert.match(render(state),/Go to replay stage/);
  state=transition(state,{type:'OPEN_TRACE_RECORD',index:2});
  assert.equal(state.time,TRACE[2].time);
  state=transition(state,{type:'CLOSE_TRACE'});
  assert.equal(state.screen,'console');
  assert.equal(state.consoleTab,'evidence');
  assert.equal(state.consoleScope,'node-05');
  assert.equal(state.consoleQuery,'relay');
  assert.match(consoleResults(state),/1 record in scope/);
});

test('veto removes commit and effect from the actual operations view',()=>{
  let state=transition(initialState(),{type:'CONSOLE_TAB',value:'actions'});
  state=transition(state,{type:'TRACE_JUMP',index:8});
  state=transition(state,{type:'TRACE_PATH'});
  assert.match(consoleResults(state),/Locally vetoed/);
  assert.doesNotMatch(consoleResults(state),/Kernel policy commit|Enforcement effect observed/);
});
test('proposed compatibility envelope is explicitly synthetic',async()=>{
  const p=new URL('../fixtures/display-envelope.example.json',import.meta.url);
  const doc=JSON.parse(await readFile(p,'utf-8'));
  assert.equal(doc.schema_version,1);
  assert.equal(doc.mode,'synthetic');
  assert.equal(doc.correlation.linkage_status,'synthetic');
  for(const req of ['schema_version','mode','record_id','source','received_at','availability','origin','quality','complete','summary']) assert(Object.hasOwn(doc,req),req);
});

test('object stages, target authority and identity follow the selected evidence',()=>{
  assert.equal(TRACE[0].receipt,'O0');
  for(const index of [0,5,6,7,8]){
    const step=transition(initialState(),{type:'TRACE_JUMP',index});
    const trace=render({...step,screen:'trace'});
    assert.match(trace,new RegExp('trace-local-stage lit[^>]*>[^<]*<span[^>]*>[^<]*</span><strong>[^<]*</strong><span>'+TRACE[index].receipt+'</span>'));
    const view=render({...step,screen:'cell',lens:'authority'});
    assert.equal(view.includes('class="mesh-node selected   local-event"'),index>=5);
    const expected={0:'No capability issued',5:'Capability issued · target decision pending',6:'Target admitted',7:'Committed · effect unproven',8:'Effect observed'};
    assert(view.includes('Authority · '+expected[index]));
  }
  assert.match(make('node'),/Partial process identity · pid=4892/);
  assert.doesNotMatch(make('node'),/4026532841|CANONICAL PROCESS ANCHOR/);
  assert.doesNotMatch(render({...initialState(),screen:'region',selectedRegion:'eu-west'}),/CELL-07 \/ 10 HOSTS/);
});

test('evidence lens joins only visible signed relays to the inspector',()=>{
  const state={...initialState(),screen:'cell',lens:'evidence',selection:{type:'edge',id:'node-05:node-07'},inspectorOpen:true};
  const before=render(transition(state,{type:'TRACE_JUMP',index:2}));
  assert.doesNotMatch(before,/class="inspector open"|Selected peer link/);
  assert.doesNotMatch(before,/Inspect signed evidence relay node-05 to node-07|SIGNED EVIDENCE <b>node-05/);
  const after=render(transition(state,{type:'TRACE_JUMP',index:3}));
  assert.match(after,/Inspect signed evidence relay node-05 to node-07/);
  assert.match(after,/SIGNED EVIDENCE <b>node-05 → node-07/);
});

test('node drilldown restores the prior mesh mode and can dismiss an inspector already on that node page',()=>{
  const section=transition(initialState(),{type:'EXPANSION',value:'section'});
  const deep=transition(section,{type:'EXPANSION',value:'deep'});
  const inspected=transition(deep,{type:'NODE',id:'node-07'});
  const reopened=transition(inspected,{type:'EXPANSION',value:'deep'});
  assert.equal(reopened.inspectorOpen,false);
  assert.equal(reopened.selectedNode,'node-07');
  const mesh=transition(reopened,{type:'SCREEN',value:'cell'});
  assert.equal(mesh.expansion,'section');
  assert.match(render(mesh),/class="hole hole-section"/);
  for(const mode of ['aperture','section']){
    const cutaway=transition({...mesh,selection:{type:'receipt',id:2}},{type:'EXPANSION',value:mode});
    assert.deepEqual(cutaway.selection,{type:'node',id:'node-07'});
  }
});

test('each relay receipt identifies the original observer and the actual transmitting and receiving peers',()=>{
  for(const index of [2,3]){
    const record=TRACE[index];
    const selected=transition({...initialState(),screen:'console'},{type:'RECEIPT',index});
    const inspector=render(selected);
    for(const [role,node] of [['Original observer','node-03'],['Sending peer',record.transport[0]],['Receiving peer',record.transport[1]]]){
      assert(inspector.includes(role+' <b>'+node+'</b>'));
    }
    const trace=render(transition({...selected,screen:'trace'},{type:'TRACE_JUMP',index}));
    assert(trace.includes(record.transport.join(' → ')));
    assert(!trace.includes('NODE-03 / LOCAL CONTRACTS'));
  }
});

test('selected-node five-panel composition, why-unavailable disclosures, and timeline scale/cues render cleanly', () => {
  const nodeHtml = render({ ...initialState(), screen: 'node', selectedNode: 'node-03', traceStep: 8 });
  for (const id of ['node-identity-coverage', 'node-peer-context', 'node-transfers', 'node-checkpoints', 'node-lineage', 'node-contracts']) {
    assert.ok(nodeHtml.includes(`id="${id}"`), `missing panel ${id}`);
  }
  assert.match(nodeHtml, /Open Coverage/);
  assert.match(nodeHtml, /Why unavailable\?/);
  assert.match(nodeHtml, /non-adjacent fixture nodes omitted/);
  assert.match(nodeHtml, /Kernel -&gt; broker/);

  const elapsedHtml = render({ ...initialState(), screen: 'cell', timelineScale: 'elapsed', path: 'veto', traceStep: 6, theme: 'system' });
  assert.match(elapsedHtml, /data-scale="elapsed"/);
  assert.match(elapsedHtml, /Illustrative ±2\.3 ms \(not measured\)/);
  assert.match(elapsedHtml, /event-dot-unavailable/);
  assert.match(elapsedHtml, /data-theme-mode="system"/);
});

test('trace detail tabs transition cleanly and render multi-node internals without fabricated secrets', () => {
  let s = transition(initialState(), { type: 'SCREEN', value: 'trace' });
  assert.equal(s.traceDetailTab, 'internals');
  s = transition(s, { type: 'TRACE_JUMP', index: 2 });
  const internalsHtml = render(s);
  assert.match(internalsHtml, /trace-internals-grid/);
  assert.match(internalsHtml, /Phi_rx-1/);
  assert.match(internalsHtml, /Mutated at hop/);

  s = transition(s, { type: 'TRACE_DETAIL_TAB', value: 'nodes' });
  assert.equal(s.traceDetailTab, 'nodes');
  const nodesHtml = render(s);
  for (const id of ['node-03', 'node-05', 'node-07', 'node-09']) {
    assert.ok(nodesHtml.includes(id), `missing ${id}`);
  }
  assert.match(nodesHtml, /trace-node-matrix/);

  s = transition(s, { type: 'TRACE_DETAIL_TAB', value: 'sequence' });
  assert.equal(s.traceDetailTab, 'sequence');
  const seqHtml = render(s);
  assert.match(seqHtml, /trace-swimlanes/);

  assert.equal(transition(s, { type: 'TRACE_DETAIL_TAB', value: 'invalid' }).traceDetailTab, 'sequence');
  assert.equal(transition(s, { type: 'RESET' }).traceDetailTab, 'internals');

  let vetoState = transition(initialState(), { type: 'SCREEN', value: 'trace' });
  vetoState = transition(vetoState, { type: 'TRACE_PATH', value: 'veto' });
  vetoState = transition(vetoState, { type: 'TRACE_JUMP', index: 6 });
  const vetoHtml = render(vetoState);
  assert.match(vetoHtml, /RejectedClockUncertain/);
  for (const sample of [internalsHtml, nodesHtml, seqHtml, vetoHtml]) {
    for (const forbidden of ['spiffe://', 'RFC 9562', 'ZERO MUTATIONS', '6h 17m remaining']) {
      assert.ok(!sample.includes(forbidden), `unexpected fabricated token: ${forbidden}`);
    }
  }
});
