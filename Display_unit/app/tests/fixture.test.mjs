import test from 'node:test';
import assert from 'node:assert/strict';
import { FIXTURE, REGIONS, NODES, TRACE, nodeDetail, coverageSummary } from '../src/fixtures.js';
import { initialState, transition, validateFixture, validTraceLast } from '../src/state.js';

test('synthetic source does not overclaim relationships or population',()=>{
  assert.deepEqual(validateFixture(), []);
  const total=coverageSummary();
  assert.deepEqual(total,{expected:5000,fresh:4996,stale:2,maintenance:2});
});
test('Node 07 never inherits Node 03 ancestry',()=>{
  assert.equal(nodeDetail('node-03').lineage.length,4);
  assert.equal(nodeDetail('node-07').lineage,null);
  assert.match(nodeDetail('node-07').limitation,/unavailable/i);
  assert.equal(nodeDetail('node-09').status,'stale');
});
test('trace animated network hops carry signed evidence only',()=>{
  const moved=TRACE.filter(x=>x.transport);
  assert.equal(moved.length,2);
  assert.deepEqual(moved.map(x=>x.transport),[['node-03','node-05'],['node-05','node-07']]);
  assert(moved.every(x=>/evidence/i.test(x.text)));
  assert.match(TRACE[0].text,/attempt observed/i);
  assert.doesNotMatch(TRACE[0].text,/session delivered/i);
});
test('veto has no kernel commit/effect step',()=>{
  let s=initialState();
  s=transition(s,{type:'TRACE_START'});
  s=transition(s,{type:'TRACE_PATH'});
  assert.equal(s.path,'veto');
  assert.equal(validTraceLast(s.path),6);
  for(let i=0;i<14;i++) s=transition(s,{type:'TRACE_NEXT'});
  assert.equal(s.traceStep,6);
  assert.notEqual(TRACE[s.traceStep].id,'commit');
});
test('admitted path preserves independent authority, admission, commit, effect',()=>{
  assert.equal(TRACE[5].receipt,'O5');
  assert.equal(TRACE[6].receipt,'O6');
  assert.equal(TRACE[7].id,'commit');
  assert.equal(TRACE[8].id,'effect');
  assert(Date.parse(TRACE[8].time)-Date.parse(TRACE[5].time) < 30_000);
});
test('lens, theme, node, and time transitions do not mutate input',()=>{
  const s=initialState();
  const changed=transition(s,{type:'NODE',id:'node-07'});
  assert.equal(s.selectedNode,'node-03');
  assert.equal(changed.selectedNode,'node-07');
  assert.equal(changed.selection.type,'node');
  assert.equal(transition(s,{type:'THEME'}).theme,'dark');
  assert.equal(transition(s,{type:'LENS',value:'evidence'}).lens,'evidence');
  assert.equal(transition(s,{type:'TIME',value:TRACE[2].time}).time,TRACE[2].time);
});
test('restart and timeline jumps synchronize the trace and shared clock',()=>{
  let s=initialState();
  assert.equal(s.time,TRACE[s.traceStep].time);
  s=transition(s,{type:'TRACE_JUMP',index:8});
  s=transition(s,{type:'TRACE_PLAY'});
  assert.equal(s.traceStep,0);
  assert.equal(s.time,TRACE[0].time);
  assert.equal(s.playing,true);
  s=transition(s,{type:'TIME',value:TRACE[3].time});
  assert.equal(s.traceStep,3);
  assert.equal(s.playing,false);
});
test('switching from effect to veto clamps the cursor to the refusal',()=>{
  let s=transition(initialState(),{type:'TRACE_JUMP',index:8});
  s=transition(s,{type:'TRACE_PATH'});
  assert.equal(s.traceStep,6);
  assert.equal(s.time,TRACE[6].time);
  assert.equal(transition(s,{type:'TRACE_JUMP',index:8}).traceStep,6);
  assert.equal(transition(s,{type:'TRACE_JUMP',index:2.5}).traceStep,6);
});
test('no direct actuation, hardware or live endpoint in modeled fixture',()=>{
  const serialized=JSON.stringify({FIXTURE,NODES,REGIONS,TRACE});
  assert.doesNotMatch(serialized,/password|secret.key|private.key|authorization.header|actuator.sock/i);
});
