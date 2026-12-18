import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { buildRecorded, projectObservationCapture, projectRecorded, projectEvidencePaths, projectArmCustody, projectDecisionReceipts, projectActuationCapture } from '../scripts/prepare-recorded.mjs';
import { RECORDED_EVIDENCE, FLEET_CAPTURE, EVIDENCE_PATH_CAPTURE, ACTUATION_CAPTURE } from '../src/recorded-evidence.js';
import { initialState, transition } from '../src/state.js';
import { render } from '../src/views.js';
import { operatorRoute, readOperatorRoute } from '../src/routes.js';
import { recordedDecisionStages, recordedView, retainedDecisionFacts } from '../src/recorded.js';
import { formatBigIntCount, formatNsAsMs, parseUnsigned64, unsignedCounter } from '../src/telemetry-contract.js';
import { evaluateRecordJoin } from '../src/join-guard.js';
import { inspector } from '../src/inspector.js';

const execution=new URL('../../../docs/project-state/demo-phase-2-2026-11-02/execution/D26-M1/',import.meta.url);
const hasExecutionArchive=existsSync(new URL('native-export-1/packet/packet.json',execution));
const packet=hasExecutionArchive?await readFile(new URL('native-export-1/packet/packet.json',execution)):null;
const manifest=hasExecutionArchive?await readFile(new URL('native-export-1/packet/manifest.json',execution)):null;
const receipt=hasExecutionArchive?JSON.parse(await readFile(new URL('coordinator-closeout-1/acceptance-receipt.json',execution))):null;
const recorded=transition(initialState(),{type:'SCREEN',value:'recorded'});

test('served data is the exact allowlisted projection of the accepted packet',{ skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, async()=>{
  assert.equal(await readFile(new URL('../src/recorded-evidence.js',import.meta.url),'utf8'),await buildRecorded());
  assert.deepEqual(RECORDED_EVIDENCE.topology,{nodes:1,kernels:1});
  assert.equal(RECORDED_EVIDENCE.cases.length,2);
  assert(RECORDED_EVIDENCE.cases.every(entry=>entry.eventLoss==='UNKNOWN'));
  for(const [index,entry] of RECORDED_EVIDENCE.cases.entries()){
    const source=JSON.parse(packet).cases[index];
    const view=render(transition(recorded,{type:'RECORDED_CASE',index}));
    for(const fact of [source.run_id,'Configured lease '+source.provenance.lease_duration_ms+' ms',
      'Recorded stage failures '+source.stage_failures,'Aborts '+source.aborts])assert(view.includes(fact));
    assert(!view.includes(JSON.parse(packet).cases[1-index].run_id));
  }
  const values=JSON.stringify(RECORDED_EVIDENCE);
  assert.doesNotMatch(values,/boot_sha256|target_anchor_sha256|workload_ack_sha256|raw_manifest_sha256|evidence_sha256/);
});

test('changed source, changed binding, and unaccepted receipt cannot populate the view', { skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, ()=>{
  assert.throws(()=>projectRecorded(Buffer.concat([packet,Buffer.from('\n')]),manifest,receipt),/accepted D26/);
  const modified=structuredClone(receipt);
  modified.evidence.find(row=>row.kind==='sanitized_native_packet').sha256='0'.repeat(64);
  assert.throws(()=>projectRecorded(packet,manifest,modified),/accepted D26/);
  assert.throws(()=>projectRecorded(packet,manifest,{...receipt,outcome:'NOT_RUN'}),/accepted D26/);
});

test('recorded refusal and recovery render with distinct bounds and without the synthetic clock',()=>{
  const refusal=render(recorded);
  assert.match(refusal,/Target sampled unfrozen/);
  assert.match(refusal,/100\.820 ms/);
  assert.match(refusal,/Unknown · count unavailable/);
  assert.doesNotMatch(refusal,/Cell 07|9 of 10|Investigation clock|<strong>Synthetic replay/);
  const recovery=render(transition(recorded,{type:'RECORDED_CASE',index:1}));
  assert.match(recovery,/Freeze and same-process recovery observed/);
  assert.match(recovery,/Target heartbeat after thaw<\/dt><dd>2 → 3/);
  assert.match(recovery,/Bystander heartbeat during containment<\/dt><dd>107 → 122/);
  assert.doesNotMatch(recovery,/100\.820 ms/);
});

test('decision stage display distinguishes a negative witness, commit-only record and changed incarnation',()=>{
  const [refusal, normal]=RECORDED_EVIDENCE.cases;
  assert.match(recordedDecisionStages(refusal),/Independent effect<\/th><td>Sampled unfrozen/);
  assert.match(recordedDecisionStages(refusal),/Sample window 100\.820 ms/);
  const kernelCommit={runId:normal.runId,targetReference:normal.targetReference,status:'COMMITTED',receiptSha256:'a'.repeat(64)};
  const commitOnly={...normal,observation:null,kernelCommit};
  assert.match(recordedDecisionStages(commitOnly),/Kernel commitment<\/th><td>Kernel commit recorded/);
  assert.match(recordedDecisionStages(commitOnly),/Independent effect<\/th><td>Observation unavailable/);
  const changed={...normal,observation:{...normal.observation,recoveryTargetReference:'b'.repeat(64)}};
  const view=recordedDecisionStages(changed);
  assert.match(view,/Independent effect<\/th><td>Freeze observed/);
  assert.match(view,/Independent recovery<\/th><td>Recovery unconfirmed/);
  assert.match(view,/different process incarnation/);
  assert.doesNotMatch(view,/Same process resumed/);
  const unrelated={...commitOnly,kernelCommit:{...kernelCommit,runId:'unrelated'}};
  assert.equal(retainedDecisionFacts(unrelated).commit,null);
  assert.equal(retainedDecisionFacts({...normal,observation:{...normal.observation,targetReference:'c'.repeat(64)}}).observation,null);
});

test('the approved handoff binds manifest and packet bytes and rejects tamper and extra fields',{ skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, ()=>{
  const hash=value=>createHash('sha256').update(value).digest('hex');
  assert.equal(RECORDED_EVIDENCE.packetSha256,hash(packet));
  assert.equal(RECORDED_EVIDENCE.packetBytes,packet.length);
  assert.equal(RECORDED_EVIDENCE.manifestSha256,hash(manifest));
  assert.throws(()=>projectRecorded(packet,Buffer.concat([manifest,Buffer.from(' ')]),receipt),/accepted D26/);
  const input=JSON.parse(packet);
  const canary='NONPUBLIC_FIELD_CANARY';
  input.cases[0].provenance.privateExample=canary;
  assert.throws(()=>projectRecorded(Buffer.from(JSON.stringify(input)),manifest,receipt),/accepted D26/);
  for(const [index,entry] of RECORDED_EVIDENCE.cases.entries()){
    const handoff=render({...recorded,recordedCase:index}).match(/id="case-handoff-text">([\s\S]*?)<\/textarea>/)[1];
    assert.ok(handoff.includes(RECORDED_EVIDENCE.manifestSha256));
    assert.ok(handoff.includes(entry.targetReference));
    assert.ok(handoff.includes(entry.runId));
    assert.ok(!handoff.includes(input.cases[index].provenance.raw_archive_sha256));
    assert.ok(!handoff.includes(input.cases[1-index].run_id));
    assert.ok(!handoff.includes(canary));
  }
});

test('each displayed fleet node and kernel reconciles to the independent native verifier',{ skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, async()=>{
  const oracle=JSON.parse(await readFile(new URL('../D07-M3/coordinator-closeout-1/independent-verification.json',execution)));
  for(const [mode,source] of Object.entries(oracle)){
    const run=FLEET_CAPTURE.runs[mode];
    assert.equal(run.runId,source.run);
    for(const shard of source.shards){
      const kernel=run.kernels.find(item=>item.id===shard.shard);
      assert.equal(kernel.kernelDrops,shard.metrics['Kernel Drops']);
      assert.equal(kernel.routedLoss,shard.routed_egress_loss);
      assert.equal(kernel.kernelReceived,shard.metrics['Kernel Received']);
      assert.equal(kernel.brokerValidated,shard.metrics['Broker Validated']);
      assert.equal(kernel.brokerRejected,shard.metrics['Broker Rejected']);
      assert.deepEqual(kernel.nodes,shard.nodes.map(node=>({
        id:node.node,signed:node.signed,admitted:node.admitted,gaps:node.gap_event_ids.length,
        sourceHealth:node.source_health,burstOperations:node.bounded_burst_attempts,
      })));
      assert.equal(kernel.nodes.reduce((sum,node)=>sum+node.gaps,0),kernel.routedLoss);
      for(const node of shard.nodes){
        const route=readOperatorRoute(`#/delivery/${mode}/${node.node}/transfers`);
        const view=render({...initialState(),...route});
        const nodePanel=view.match(/id="recorded-node-transfers"[^>]*>([\s\S]*?)<\/aside>/)[1];
        const kernelPanel=view.match(/id="recorded-kernel-accounting"[^>]*>([\s\S]*?)<\/section>/)[1];
        assert.ok(nodePanel.includes(`<dt>Signed records</dt><dd>${node.signed}</dd>`));
        assert.ok(nodePanel.includes(`<dt>Missing receipts</dt><dd>${node.gap_event_ids.length}</dd>`));
        assert.equal(nodePanel.includes(`<dt>Bounded burst operations</dt><dd>${node.bounded_burst_attempts}</dd>`),mode==='burst');
        assert.ok(kernelPanel.includes(`Kernel ${shard.shard.toUpperCase()} accounting`));
        assert.ok(kernelPanel.includes(shard.metrics['Kernel Received'].toLocaleString('en-US')));
        assert.ok(kernelPanel.includes(shard.metrics['Broker Rejected'].toLocaleString('en-US')));
        assert.ok(kernelPanel.includes('no per-node attribution'));
      }
    }
  }
  assert.doesNotMatch(JSON.stringify(FLEET_CAPTURE),/gap_event_ids|sha256.*event_id/i);
});


test('cross-kernel paths expose only exact scoped references from the accepted verifier', { skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, async()=>{
  const report=await readFile(new URL('../D12-M2/native-projection-verification-3/report.json',execution));
  const acceptance=await readFile(new URL('../D12-M2/coordinator-closeout-1/acceptance-receipt.json',execution));
  const runResult=await readFile(new URL('../D12-M2/native-projection-2/result.json',execution));
  const accepted=projectEvidencePaths(report,acceptance,runResult);
  assert.equal(EVIDENCE_PATH_CAPTURE.verificationSha256,accepted.verificationSha256);
  assert.throws(()=>projectEvidencePaths(Buffer.concat([report,Buffer.from(' ')]),acceptance,runResult),/accepted D12/);
  assert.throws(()=>projectEvidencePaths(report,Buffer.concat([acceptance,Buffer.from(' ')]),runResult),/accepted D12/);
  assert.throws(()=>projectEvidencePaths(report,acceptance,Buffer.concat([runResult,Buffer.from(' ')])),/accepted verifier/);
  const source=JSON.parse(report).checks;
  const hash=value=>createHash('sha256').update(value).digest('hex');
  for(const [direction,path] of Object.entries(accepted.paths)){
    assert.deepEqual(EVIDENCE_PATH_CAPTURE.paths[direction],path);
    const {join,graph}=source[direction.replaceAll('-','_')];
    const view=render({...recorded,evidencePath:direction});
    assert.equal(path.eventReference,hash(join.event_id));
    assert.equal(path.processReference,hash(graph.process_id));
    assert.equal(path.requestSha256,join.archive_request_sha256);
    assert.equal(path.workId,join.receiver_work_id);
    assert.equal(path.revisionTimeNs,String(graph.graph_revision_time_ns));
    assert.equal(path.ackReceiptSha256,hash(Buffer.from(join.peer_acks[0].raw_hex,'hex')));
    assert.equal(path.assessorReceiptSha256,hash(Buffer.from(join.raw_kmr2_hex[0],'hex')));
    assert.ok(view.includes(path.envelopeSha256));
    assert.deepEqual([...view.matchAll(/<li><div><h3><a [^>]+>([^<]+)<\/a><\/h3>/g)].map(match=>match[1]),[
      'Signed exec observation',
      'Peer admission acknowledged',
      'Receiver custody verified',
      'Assessor receipt verified',
      'Remote exec revision committed',
    ]);
    const evidenceView=view.match(/<main\b[^>]*>([\s\S]*?)<\/main>/);
    assert.ok(evidenceView);
    assert.match(view,/<div class="statusbar"><strong>Recorded native evidence<\/strong>/);
    assert.doesNotMatch(evidenceView[1],/Synthetic replay|Target admitted|Effect verified/);
    for(const privateValue of [join.event_id,graph.process_id,graph.node.boot,graph.node.path,join.raw_kmr2_hex[0]]){
      assert.ok(!JSON.stringify(path).includes(privateValue));
      assert.ok(!view.includes(privateValue));
    }
  }
});

test('fresh ARM64 custody displays only the verified checkpoints as retained evidence',{ skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, async()=>{
  const pathId='arm64-a-to-b';
  const bytes=await readFile(new URL('../../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-cross-kernel-custody.json',import.meta.url));
  const path=projectArmCustody(bytes);
  const source=JSON.parse(bytes);
  assert.deepEqual(path,EVIDENCE_PATH_CAPTURE.paths[pathId]);
  assert.equal(path.workId,source.mesh_custody.receiver_work_id);
  assert.equal(path.requestSha256,source.assessor_receipt.request_sha256);
  assert.equal(path.ackReceiptSha256,source.transport_ack.raw_receipt_sha256);
  assert.equal(path.assessorReceiptSha256,source.assessor_receipt.raw_receipt_sha256);
  assert.equal(path.runId,source.run_id);
  assert.deepEqual(path.windowUtc,{start:source.started_utc,end:source.ended_utc});
  assert.throws(()=>projectArmCustody(Buffer.concat([bytes,Buffer.from(' ')])),/pinned ARM64/);
  const view=render({...recorded,evidencePath:pathId});
  assert.deepEqual([...view.matchAll(/<li><div><h3><a [^>]+>([^<]+)<\/a><\/h3>/g)].map(match=>match[1]),[
    'Signed exec observation','Peer admission acknowledged','Receiver custody verified','Assessor receipt verified',
  ]);
  assert.match(view,/Retained Linux trace · ARM64/);
  assert.match(view,/Remote exec projection<\/dt><dd>Unverified/);
  assert.ok(view.includes(source.started_utc)&&view.includes(source.ended_utc));
  assert.doesNotMatch(view,/Remote exec revision committed/);
});

test('retained proof links select the same exact stage in the ladder, table and proof panel', () => {
  for (const [id,path] of Object.entries(EVIDENCE_PATH_CAPTURE.paths)) {
    for (const [stage,reference] of Object.entries({observation:path.envelopeSha256,ack:path.ackReceiptSha256,
      custody:path.workId,assessor:path.assessorReceiptSha256,...(path.processReference ? {projection:path.processReference} : {})})) {
      const address=`#/evidence/path/${id}/${stage}`;
      const state={...recorded,...readOperatorRoute(address)};
      assert.equal(operatorRoute(state),address);
      const markup=render(state);
      assert.equal((markup.match(new RegExp(`data-custody-stage="${stage}" aria-current="true"`,'g')) ?? []).length,2);
      assert.ok(markup.match(/id="evidence-stage-proof">([\s\S]*?)<\/section>/)[1].includes(reference));
    }
  }
  assert.equal(readOperatorRoute('#/evidence/path/arm64-a-to-b/projection'),null);
});


test('decision verifier binds receipt and observation to the exact retained run and target',{ skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, async()=>{
  const d25=new URL('../D25-M1/',execution);
  const d25Receipt=await readFile(new URL('coordinator-closeout-1/acceptance-receipt.json',d25));
  const report=await readFile(new URL('live-verification-1/coordinator-distinct-result.json',d25));
  const projected=projectDecisionReceipts(packet,receipt,d25Receipt,report);
  const source=JSON.parse(report);
  const digest=createHash('sha256').update(report).digest('hex');
  for(const [index,entry] of RECORDED_EVIDENCE.cases.entries()){
    const scoped=source[entry.scenario];
    assert.equal(scoped.run,entry.runId);
    assert.deepEqual(entry.decisionReceipt,projected[index]);
    assert.equal(entry.decisionReceipt.targetVerdict,scoped.delivery.target_outcome);
    assert.equal(entry.decisionReceipt.verificationSha256,digest);
    const markup=render({...recorded,recordedCase:index,casePerspective:'decision'});
    assert.ok(markup.includes(digest));
    assert.match(markup,/Separate recovery grant unavailable/);
    for(const raw of [scoped.target,scoped.boot,scoped.archive_sha256]){
      assert.ok(!JSON.stringify(entry.decisionReceipt).includes(raw));
      assert.ok(!markup.includes(raw));
    }
    if(entry.scenario==='normal'){
      assert.equal(entry.decisionReceipt.recoveryStatus,'FullyThawed');
      assert.equal(entry.decisionReceipt.reportedActuationNs,'3321417');
      assert.match(markup,/Target recovery status<\/th><td>FullyThawed/);
      assert.match(markup,/Independent recovery<\/th><td>Same process resumed/);
      assert.match(markup,/3[.]321417 ms/);
      assert.match(markup,/Separate kernel receipt unavailable/);
    }else{
      assert.equal(entry.decisionReceipt.recoveryStatus,undefined);
      assert.doesNotMatch(markup,/3[.]321417 ms|FullyThawed/);
    }
  }

  const swapped=Buffer.from(JSON.stringify({...source,normal:source['missing-proof'],'missing-proof':source.normal}));
  assert.throws(()=>projectDecisionReceipts(packet,receipt,d25Receipt,swapped),/accepted D25/);
  assert.throws(()=>projectDecisionReceipts(packet,receipt,Buffer.concat([d25Receipt,Buffer.from(' ')]),report),/accepted D25/);
  const relabeled=structuredClone(receipt);
  relabeled.evidence.find(row=>row.kind==='accepted_native_pair').path='unrelated-receipt.json';
  assert.throws(()=>projectDecisionReceipts(packet,relabeled,d25Receipt,report),/accepted D25/);
});


test('authorization trace reconciles the same D17 run and rejects changed input bytes',{ skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, async()=>{
  const d17=new URL('../D17-M1/coordinator-final-live-closeout-1/',execution);
  const acceptance=await readFile(new URL('acceptance-receipt.json',d17));
  const report=await readFile(new URL('distinct-final-source-bytes-join.json',d17));
  const source=JSON.parse(report);
  const projection=projectActuationCapture(report,acceptance);
  assert.deepEqual(projection,ACTUATION_CAPTURE);
  assert.equal(projection.run,source.run);
  assert.equal(projection.custodyFrames,4);
  assert.equal(projection.authorityRefusals,3);
  assert.equal(projection.admissions,1);
  assert.equal(projection.recoveries,1);
  assert.deepEqual(projection.freezerTransitions,['0','1','0']);
  assert.deepEqual(projection.heartbeat,['3','4']);
  assert.throws(()=>projectActuationCapture(report,Buffer.concat([acceptance,Buffer.from(' ')])),/accepted D17/);
  assert.throws(()=>projectActuationCapture(Buffer.from(JSON.stringify({...source,run:RECORDED_EVIDENCE.cases[1].runId})),acceptance),/accepted D17/);
  assert.throws(()=>projectActuationCapture(Buffer.from(JSON.stringify({...source,same_lease_recoveries:0})),acceptance),/accepted D17/);

  const view=render({...initialState(),screen:'live',destination:'decisions',decisionsMode:'authorization'});
  assert.match(view,/3[.]793232 ms against a 2 ms/);
  assert.match(view,/1[.]793232 ms over the stage budget/);
  assert.match(view,/Stage budget exceeded/);
  assert.match(view,/<h3>Target admission<\/h3><p>1 recorded target-local admission/);
  assert.match(view,/<h3>Kernel commit<\/h3><p>Commit status is unconfirmed/);
  assert.doesNotMatch(view,/admission and enforcement|<summary>Source references<\/summary>/);
  assert.match(view,/Unfrozen → Frozen → Unfrozen/);
  assert.match(view,/Standalone issuer grant<\/dt><dd>Unavailable/);
  assert.match(view,/Separate kernel commit receipt<\/dt><dd>Unavailable/);
  assert.doesNotMatch(view,/3[.]321417 ms|data-action="LIVE_REFRESH"/);
  for(const raw of [source.proposal_id,source.archive_sha256,...source.verified_incident_ids]){
    assert.ok(!view.includes(raw));
    assert.ok(!JSON.stringify(projection).includes(raw));
  }
});

test('node observations project the accepted D06 verifier counts and only hashed event references', { skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, async()=>{
  const base=new URL('../D06-M3/coordinator-closeout-1/',execution);
  const [bytes,acceptance]=await Promise.all([
    readFile(new URL('independent-verification.json',base)),
    readFile(new URL('acceptance-receipt.json',base)),
  ]);
  const capture=projectObservationCapture(bytes,acceptance);
  assert.equal(capture.scope,'D06/M3');
  assert.equal(capture.nodes.length,10);
  assert.deepEqual(capture.nodes.map(node=>node.id),Array.from({length:10},(_,i)=>i+1));
  const references=capture.nodes.flatMap(node=>node.cases).flatMap(record=>record.references);
  assert.equal(references.length,100);
  assert.equal(new Set(references).size,100);
  assert.equal(capture.nodes[0].signedObservations,24);
  const original=JSON.parse(bytes).rows[0].cases.parent_exec.admitted_event_ids[0];
  assert.equal(capture.nodes[0].cases[0].references[0],createHash('sha256').update(original).digest('hex'));
  assert.ok(!JSON.stringify(capture).includes(original));
  assert.throws(()=>projectObservationCapture(Buffer.concat([bytes,Buffer.from(' ')]),acceptance),/accepted D06/);
  assert.throws(()=>projectObservationCapture(bytes,Buffer.concat([acceptance,Buffer.from(' ')])),/accepted D06/);
});

test('64-bit unsigned decimal strings preserve precision past MAX_SAFE_INTEGER through BigInt formatting', () => {
  const maxU64 = '18446744073709551615';
  const aboveSafe = '9007199254740993';
  const overflow = '18446744073709551616';

  assert.equal(unsignedCounter(aboveSafe), true);
  assert.equal(unsignedCounter(maxU64), true);
  assert.equal(unsignedCounter(overflow), false);
  assert.equal(unsignedCounter('-1'), false);

  assert.equal(parseUnsigned64(aboveSafe), 9007199254740993n);
  assert.equal(parseUnsigned64(maxU64), 18446744073709551615n);
  assert.equal(parseUnsigned64(9007199254740993, { allowSafeNumber: true }), null);
  assert.equal(parseUnsigned64(overflow), null);

  assert.equal(formatBigIntCount(aboveSafe), '9,007,199,254,740,993');
  assert.equal(formatBigIntCount(maxU64), '18,446,744,073,709,551,615');
  assert.equal(formatNsAsMs('9007199254740993', 6), '9007199254.740993');
  assert.equal(formatNsAsMs(maxU64, 6), '18446744073709.551615');
});

test('join guard rejects synthetic prop- prefixes, mismatched scope, and incomplete 5-tuple anchors', () => {
  const targetRef = 'a'.repeat(64);
  const anchor = {
    hostBootUuid: '11111111-1111-4111-8111-111111111111',
    cgroupUuid: '22222222-2222-4222-8222-222222222222',
    pidfdBirthNsec: '9007199254740993',
    hostPid: '4892',
    mntNsId: '4026531840',
  };
  const base = { runId: 'run-1', targetReference: targetRef, processAnchor: anchor };
  const exact = { runId: 'run-1', targetReference: targetRef, processAnchor: { ...anchor } };
  assert.equal(evaluateRecordJoin(base, exact, { requireFiveTuple: true }).joined, true);

  const syntheticProp = evaluateRecordJoin(base, { ...exact, proposalId: 'prop-cap-123' });
  assert.equal(syntheticProp.joined, false);
  assert.equal(syntheticProp.label, 'Provisional / unjoined');

  const runMismatch = evaluateRecordJoin(base, { ...exact, runId: 'run-2' });
  assert.equal(runMismatch.joined, false);
  assert.equal(runMismatch.code, 'run-mismatch');

  const targetMismatch = evaluateRecordJoin(base, { ...exact, targetReference: 'b'.repeat(64) });
  assert.equal(targetMismatch.joined, false);
  assert.equal(targetMismatch.code, 'target-anchor-mismatch');

  const tupleMismatch = evaluateRecordJoin(base, { ...exact, processAnchor: { ...anchor, mntNsId: '4026531841' } });
  assert.equal(tupleMismatch.joined, false);
  assert.equal(tupleMismatch.code, 'five-tuple-mismatch');

  const incompleteTuple = evaluateRecordJoin(base, { ...exact, processAnchor: { hostBootUuid: anchor.hostBootUuid } });
  assert.equal(incompleteTuple.joined, false);
  assert.equal(incompleteTuple.code, 'incomplete-five-tuple');

  const [, normal] = RECORDED_EVIDENCE.cases;
  const stageView = recordedDecisionStages({ ...normal, proposalId: 'prop-cap-999' });
  assert.match(stageView, /Provisional \/ unjoined/);
  assert.match(stageView, /Synthetic prop- identifier/);

  const insp = inspector({
    ...initialState(),
    screen: 'cell',
    inspectorOpen: true,
    selection: { type: 'node', id: 'node-03' },
  });
  assert.doesNotMatch(insp, /Provisional \/ unjoined/);
});

test('retained routes render verified UTC windows and distinct labeled receipt timestamps', { skip: !hasExecutionArchive && 'internal execution archive omitted from public export' }, () => {
  const d12Path = render({ ...recorded, evidencePath: 'a-to-b' });
  assert.match(d12Path, /06:19:35–06:20:51 UTC · 2026-11-17/);
  assert.doesNotMatch(d12Path, /Capture UTC unavailable/);

  const arm64Path = render({ ...recorded, evidencePath: 'arm64-a-to-b' });
  assert.match(arm64Path, /09:26:58–09:28:01 UTC · 2026-11-22/);

  const d26Case = render({ ...recorded, recordedCase: 0 });
  assert.match(d26Case, /18:13:44–18:14:12 UTC · 2026-11-15/);

  const d07Delivery = render({ ...initialState(), ...readOperatorRoute('#/delivery/burst/1') });
  assert.match(d07Delivery, /Capture window unavailable · receipt 18:53:00 UTC · 2026-11-17/);

  const d17Auth = render({ ...initialState(), ...readOperatorRoute('#/decisions/authorization') });
  assert.match(d17Auth, /Capture window unavailable · receipt 14:02:56 UTC · 2026-11-15/);
});

test('Feature 14 hardening: D06/D07 reconciliation, ARM64 NOT_VERIFIED, and distinct D25/D26 outcomes', () => {
  const fleetBurst = render({ ...initialState(), ...readOperatorRoute('#/delivery/burst/1') });
  assert.match(fleetBurst, /D06\/M3 100 matched hook references across 10 nodes/);
  assert.match(fleetBurst, /D07\/M3 burst 1,308\/1,520 assessor receipts \(212 gaps across 8\/10 nodes\)/);
  assert.match(fleetBurst, /bounded workload operations \(distinct population\)/);

  const d12Path = render({ ...recorded, evidencePath: 'a-to-b' });
  assert.match(d12Path, /64,455,385,988 ns/);
  assert.match(d12Path, /<code class="mono">64455385988<\/code>/);
  assert.doesNotMatch(d12Path, /projection: NOT_VERIFIED|Provisional \/ unjoined/);

  const arm64Path = render({ ...recorded, evidencePath: 'arm64-a-to-b' });
  assert.match(arm64Path, /data-projection-status="NOT_VERIFIED"/);
  assert.match(arm64Path, /projection: NOT_VERIFIED/);
  assert.doesNotMatch(arm64Path, /Provisional \/ unjoined/);

  const [, normal] = RECORDED_EVIDENCE.cases;
  const commitOnly = { ...normal, observation: null, kernelCommit: { runId: normal.runId, targetReference: normal.targetReference, status: 'COMMITTED', receiptSha256: 'a'.repeat(64) } };
  const changed = { ...normal, observation: { ...normal.observation, recoveryTargetReference: 'b'.repeat(64) } };
  assert.match(recordedView({ ...recorded, recordedCase: 0 }), /data-verdict="refused"/);
  assert.match(recordedView({ ...recorded, recordedCase: 1 }), /data-verdict="restored"/);
  // Simulate changed incarnation and commit-only verdicts through retainedDecisionFacts + recordedView helpers
  const { kernelCommit: _unused, ...normalNoCommit } = normal;
  assert.equal(retainedDecisionFacts(commitOnly).commit?.status, 'COMMITTED');
  assert.equal(retainedDecisionFacts(changed).changedIncarnation, true);
  assert.equal(retainedDecisionFacts(normalNoCommit).recovered, true);
});
