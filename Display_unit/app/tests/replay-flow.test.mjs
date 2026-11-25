import assert from 'node:assert/strict';
import test from 'node:test';
import { TRACE } from '../src/fixtures.js';
import { replayBoundaries, replayClockDomain, replayEndpoints, replayRecords, replayNodeTransfers, replayRecord } from '../src/replay-flow.js';
import { stepInternals, traceNodeMatrix, traceSequenceLanes } from '../src/trace-internals.js';
import { replayFlowTable, svgGraph } from '../src/graph.js';
import { initialState, transition } from '../src/state.js';

test('every checkpoint has one unique modeled record and an explicit join', () => {
  const records = TRACE.map((_, index) => replayRecord(index, 'admitted'));
  assert.equal(new Set(records.map(record => record.key)).size, TRACE.length);
  assert.deepEqual(records.map(record => record.index), TRACE.map((_, index) => index));
  assert.equal(records[0].parent, null);
  assert.ok(records.slice(1).every(record => record.parent < record.index));
  assert.equal(records[4].parent, 1, 'local reasoning joins sealed evidence independently of relay custody');
});

test('two reached hops carry one envelope and no local authority', () => {
  const hops = replayRecords({ path: 'admitted', traceStep: 3 }).filter(record => record.event.transport);
  assert.deepEqual(hops.map(record => [record.from, record.to]), [['node-03','node-05'],['node-05','node-07']]);
  assert.equal(new Set(hops.map(record => record.envelope)).size, 1);
  assert.ok(hops.every(record => record.count === 1 && record.wireBytes === null));
  assert.equal(replayRecords({ path: 'admitted', traceStep: 1 }).filter(record => record.event.transport).length, 0);
});

test('veto excludes commit and effect and cursors exclude future checkpoints', () => {
  assert.deepEqual(replayRecords({path: 'veto', traceStep: 8}).map(record => record.index), [0,1,2,3,4,5,6]);
  assert.equal(replayRecord(6,'veto').kind,'Admission veto');
  assert.equal(replayRecord(7,'veto'),null);
  assert.deepEqual(replayRecords({path: 'admitted',traceStep: 0}).map(record => record.index),[0]);
});

test('node transfer projection preserves input, output and unavailable scope', () => {
  const state = {path:'admitted',traceStep:8};
  assert.deepEqual(replayNodeTransfers(state,'node-05').map(record => [record.index,record.direction]), [[2,'In'],[3,'Out']]);
  assert.deepEqual(replayNodeTransfers(state,'node-07').map(record => [record.index,record.direction]), [[3,'In']]);
  assert.deepEqual(replayNodeTransfers(state,'node-09'),[]);
  assert.equal(replayNodeTransfers(state,'node-03').filter(record => record.direction==='Local').length,7);
});

test('mesh arrows and node diagrams represent the same bounded transfer records without motion', () => {
  const state = {...initialState(),traceStep:3,playing:true};
  for (const options of [{},{compact:true,trace:true}]) {
    const graph = svgGraph(state,options);
    assert.equal((graph.match(/class="flow-edge-marker/g) ?? []).length,2);
    assert.match(graph,/flow-edge-marker is-current[^]*?data-action="TRACE_JUMP" data-index="3"/);
    assert.doesNotMatch(graph,/animateMotion|evidence-moving/);
  }
  const relay = replayRecord(2,'admitted');
  assert.deepEqual(replayEndpoints(relay),['node-03 · Mesh sender','node-05 · Mesh receiver']);
  const flow = replayFlowTable(state,'node-03');
  const diagram = flow.split('<table')[0];
  assert.match(diagram,/Relay 1 · Out/);
  assert.match(diagram,/node-03 · Mesh sender/);
  assert.match(flow,/Envelope delivery/);
  assert.match(flow,/INC-2048\/O2/);
});

test('relay accounting shows distinct hop references, shared envelope and directional types', () => {
  const state = transition(initialState(),{type:'TRACE_JUMP',index:3});
  const relay = replayFlowTable(state,'node-05');
  const summary = relay.match(/<dl class="flow-breakdown"[^>]*>([^]*?)<\/dl>/)[1];
  assert.match(summary,/data-direction="In"><dt>Incoming deliveries<\/dt>[^]*?<strong>1<\/strong> <span>Envelope delivery/);
  assert.match(summary,/data-direction="Out"><dt>Outgoing deliveries<\/dt>[^]*?<strong>1<\/strong> <span>Envelope delivery/);
  assert.doesNotMatch(summary,/data-direction="Local"/);
  assert.match(relay,/2 modeled deliveries · 1 unique envelope/);
  assert.match(relay,/<code>INC-2048\/relay-1<\/code>/);
  assert.match(relay,/<code>INC-2048\/relay-2<\/code>/);
  assert.equal(Array.from(relay.matchAll(/Envelope <code>INC-2048\/O2<\/code>/g)).length,2);
  assert.match(relay,/Zone 1 → Zone 1/);
  assert.doesNotMatch(replayFlowTable(state,'node-09'),/class="flow-breakdown"|unique envelope/);
});

test('local accounting keeps named zone crossings and missing assignments distinct', () => {
  const current = transition(initialState(),{type:'TRACE_JUMP',index:8});
  const admitted = replayFlowTable(current,'node-03');
  assert.match(admitted,/Zone 0 → Zone 1/);
  assert.match(admitted,/Zone 1 → Zone 2 \(assessment\) · Zone 1 \(mesh\)/);
  assert.match(admitted,/Zone 3A → Zone 3E/);
  assert.match(admitted,/Zone 3E → Zone unspecified/);
  assert.match(admitted,/Zone 3E → Zone 0/);
  assert.match(admitted,/Zone unspecified → Zone unspecified/);
  assert.match(admitted,/Independent witness · Fixture model/);
  const veto = replayFlowTable(transition(current,{type:'TRACE_PATH'}),'node-03');
  assert.match(veto,/Admission veto/);
  assert.doesNotMatch(veto,/Kernel commit|Independent witness|Policy commit/);
});

test('an open checkpoint inspector follows the shared cursor and safe veto bound', () => {
  let state=transition(initialState(),{type:'RECEIPT',index:2});
  assert.deepEqual(state.selection,{type:'receipt',id:2});
  state=transition(state,{type:'TRACE_JUMP',index:3});
  assert.deepEqual(state.selection,{type:'receipt',id:3});
  state=transition(state,{type:'TRACE_JUMP',index:8});
  state=transition(state,{type:'TRACE_PATH'});
  assert.equal(state.traceStep,6);
  assert.deepEqual(state.selection,{type:'receipt',id:6});
});

test('opening an exact transfer uses its reached checkpoint and respects the veto branch', () => {
  const reached = {...transition(initialState(),{type:'TRACE_JUMP',index:3}),screen:'node',selectedNode:'node-05'};
  const selected = transition(reached,{type:'INSPECT_TRANSFER',index:2});
  assert.equal(selected.traceStep,2);
  assert.deepEqual(selected.selection,{type:'receipt',id:2});
  assert.equal(selected.selectedNode,'node-05');
  assert.equal(selected.inspectorOpen,true);
  assert.equal(selected.playing,false);
  const veto = transition(reached,{type:'TRACE_PATH'});
  for (const index of [-1,4,7,8,2.5]) {
    const refused = transition(veto,{type:'INSPECT_TRANSFER',index});
    assert.equal(refused.traceStep,3);
    assert.equal(refused.inspectorOpen,false);
    assert.deepEqual(refused.selection,veto.selection);
  }
});

test('five boundaries, payload metadata, clock domain, and M2 state transitions stay bounded and distinct', () => {
  assert.equal(replayBoundaries.length, 5);
  const obs = replayRecord(0, 'admitted');
  assert.equal(obs.boundary, 'kernel-broker');
  assert.equal(obs.payloadType, 'Syscall observation');
  assert.equal(obs.unit, 'record');
  assert.equal(obs.joinQuality, 'Verified in fixture');

  const comparable = replayClockDomain(TRACE);
  assert.equal(comparable.comparable, true);
  assert.equal(comparable.domain, 'fixture-utc');
  assert.equal(comparable.spanSec, 94);
  assert.equal(replayClockDomain([TRACE[0]]).comparable, false);

  const sysTheme = transition(initialState(), { type: 'THEME_MODE', value: 'system' });
  assert.equal(sysTheme.theme, 'system');
  assert.equal(transition(sysTheme, { type: 'THEME_MODE', value: 'invalid' }).theme, 'system');
  const elapsed = transition(initialState(), { type: 'TIMELINE_SCALE', value: 'elapsed' });
  assert.equal(elapsed.timelineScale, 'elapsed');
  assert.equal(transition(elapsed, { type: 'TIMELINE_SCALE' }).timelineScale, 'sequence');
});

test('stepInternals models all 9 admitted steps, Phi_rx wire diff, and Phi_5 veto cutoff', () => {
  for (let i = 0; i <= 8; i += 1) {
    const info = stepInternals(i, 'admitted');
    assert.equal(info.stepIndex, i);
    assert.ok(info.boundaryLabel && info.zoneCaption && info.primaryCards.length >= 1);
    assert.ok(Array.isArray(info.moduleRefs) && info.moduleRefs.length >= 1);
  }
  const hop1 = stepInternals(2, 'admitted');
  assert.equal(hop1.gates.length, 8);
  assert.ok(hop1.gates.every(g => g.id.startsWith('Phi_rx-') && g.status === 'pass'));
  assert.equal(hop1.diffRows.filter(r => r.state === 'mutated').length, 4);
  assert.equal(hop1.diffRows.filter(r => r.state === 'immutable').length, 3);
  assert.equal(stepInternals(4, 'admitted').gates.length, 3);

  const admittedPep = stepInternals(6, 'admitted');
  assert.equal(admittedPep.gates.length, 10);
  assert.ok(admittedPep.gates.every(g => g.status === 'pass'));

  const vetoPep = stepInternals(8, 'veto');
  assert.equal(vetoPep.stepIndex, 6);
  assert.equal(vetoPep.gates.find(g => g.id === 'Phi_5')?.status, 'veto');
  assert.deepEqual(vetoPep.gates.slice(5).map(g => g.status), ['skipped', 'skipped', 'skipped', 'skipped', 'skipped']);
  assert.match(vetoPep.vetoNote, /RejectedClockUncertain/);
});

test('traceNodeMatrix and traceSequenceLanes cover all 10 fixture nodes and bounded 4-lane hops', () => {
  const step3 = traceNodeMatrix(3, 'admitted');
  assert.equal(step3.length, 10);
  assert.equal(step3.find(n => n.id === 'node-03')?.role, 'Origin & Target');
  assert.equal(step3.find(n => n.id === 'node-05')?.isActiveAtStep, true);
  assert.equal(step3.find(n => n.id === 'node-07')?.isActiveAtStep, true);
  assert.equal(step3.find(n => n.id === 'node-07')?.authority, 'RemoteObservationOnly (0 actuation authority)');
  const node09 = step3.find(n => n.id === 'node-09');
  assert.equal(node09?.role, 'Stale · Excluded');
  assert.equal(node09?.linkStatus, 'unknown (stale peer links)');
  assert.equal(node09?.isActiveAtStep, false);
  const bystanders = step3.filter(n => !['node-03', 'node-05', 'node-07', 'node-09'].includes(n.id));
  assert.equal(bystanders.length, 6);
  assert.ok(bystanders.every(n => n.role === 'Bystander' && n.artifacts.length === 0 && !n.isActiveAtStep));

  const vetoNode03 = traceNodeMatrix(6, 'veto').find(n => n.id === 'node-03');
  assert.ok(vetoNode03.artifacts.includes('Phi_5 Veto (SAFE_HOLD)'));

  const seq = traceSequenceLanes(8, 'admitted');
  assert.deepEqual(seq.lanes, ['node-03', 'node-05', 'node-07', 'node-09']);
  assert.equal(seq.events.length, 9);
  assert.deepEqual([seq.events[2].fromNode, seq.events[2].toNode], ['node-03', 'node-05']);
  assert.deepEqual([seq.events[3].fromNode, seq.events[3].toNode], ['node-05', 'node-07']);

  const vetoSeq = traceSequenceLanes(8, 'veto');
  assert.equal(vetoSeq.events.length, 7);
  assert.equal(vetoSeq.events[6].kind, 'veto');
});
