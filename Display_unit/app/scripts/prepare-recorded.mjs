import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseUnsigned64 } from '../src/telemetry-contract.js';

const root=fileURLToPath(new URL('../../../',import.meta.url));
const source='docs/project-state/demo-phase-2-2026-11-02/execution/D26-M1';
const packetPath=source+'/native-export-1/packet/packet.json';
const manifestPath=source+'/native-export-1/packet/manifest.json';
const verifiedPacketHash='cba032c7951555f5904cdb791478814dd6d5734cd69fdcdc3bf88898d3605d2b';
const verifiedD12RunHash='dc6c0b4298f09077fb75e7313cd44ddbd83f799d3d6791d58763cf2eff9bdc97';
const verifiedD25SessionHash='84cb756297a15b5b253d892fd0c6c723a8b6660eac9005beb9ada760e575401f';
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');

function parseUtcWindow(startUtc, endUtc, label) {
  const start = Date.parse(startUtc);
  const end = Date.parse(endUtc);
  if (typeof startUtc !== 'string' || typeof endUtc !== 'string' || !Number.isFinite(start) || !Number.isFinite(end) || start >= end) {
    throw new Error(`Invalid UTC window in ${label}`);
  }
  return { start: startUtc, end: endUtc };
}

function parseUtcStamp(utc, label) {
  if (typeof utc !== 'string' || !Number.isFinite(Date.parse(utc))) {
    throw new Error(`Invalid UTC timestamp in ${label}`);
  }
  return utc;
}

function parsePair64(pair, label) {
  if (!Array.isArray(pair) || pair.length !== 2) throw new Error(`Invalid 64-bit pair in ${label}`);
  const a = parseUnsigned64(pair[0], { allowSafeNumber: true });
  const b = parseUnsigned64(pair[1], { allowSafeNumber: true });
  if (a === null || b === null || b <= a) throw new Error(`Invalid 64-bit progression in ${label}`);
  return [a, b];
}

export function projectRecorded(packetBytes,manifestBytes,receipt){
  const sha=digest(packetBytes);
  const manifestSha256=digest(manifestBytes);
  const manifest=JSON.parse(manifestBytes);
  const packet=JSON.parse(packetBytes);
  const pin=(kind,path,hash)=>receipt.evidence?.some(row=>row.kind===kind&&row.path===path&&row.sha256===hash);
  if(sha!==verifiedPacketHash||receipt.task!=='D26/M1'||receipt.outcome!=='PASS'||
     !pin('sanitized_native_packet',packetPath,sha)||!pin('sanitized_manifest',manifestPath,manifestSha256)||
     manifest.schema!=='kargus.demo.m1.native.manifest.v1'||manifest.files?.length!==1||
     manifest.files[0].name!=='packet.json'||manifest.files[0].bytes!==packetBytes.length||manifest.files[0].sha256!==sha){
    throw new Error('Recorded packet does not match the accepted D26/M1 export');
  }
  if(packet.schema!=='kargus.demo.m1.native.packet.v1'||packet.source!=='RECORDED_NATIVE'||packet.scope!=='D26/M1'){
    throw new Error('Unexpected recorded evidence contract');
  }
  return {
    scope:packet.scope,
    source:packet.source,
    packetSha256:sha,
    packetBytes:packetBytes.length,
    manifestSha256,
    receiptUtc:parseUtcStamp(receipt.completed_utc, 'D26/M1 acceptance receipt'),
    topology:{nodes:packet.topology.logical_nodes,kernels:packet.topology.kernels},
    demoReadiness:packet.demo_readiness,
    researchValidity:packet.research_validity,
    cases:packet.cases.map(record=>{
      const targetReference=record.provenance.target_anchor_sha256;
      const observationScope={runId:record.run_id,targetReference};
      const {kind}=record.observation;
      if(!/^[0-9a-f]{64}$/.test(targetReference)||!['SAMPLED_UNFROZEN','FREEZE_AND_SAME_INCARNATION_THAW'].includes(kind)){
        throw new Error('Unexpected recorded target or witness kind');
      }
      let observation;
      if(kind==='SAMPLED_UNFROZEN'){
        const windowNs=parseUnsigned64(record.observation.window_ns,{allowSafeNumber:true});
        if(windowNs===null||windowNs<=0n) throw new Error('Invalid SAMPLED_UNFROZEN window_ns');
        observation={...observationScope,kind,windowNs:windowNs.toString()};
      }else{
        const targetHb=parsePair64(record.observation.target_heartbeat,'D26 target_heartbeat');
        const bystanderHb=parsePair64(record.observation.bystander_heartbeat,'D26 bystander_heartbeat');
        observation={...observationScope,kind,recoveryTargetReference:targetReference,
          targetHeartbeat:targetHb.map(String),bystanderHeartbeat:bystanderHb.map(String)};
      }
      return {
        scenario:record.scenario,
        runId:record.run_id,
        targetReference,
        leaseMs:record.provenance.lease_duration_ms,
        stageFailures:record.stage_failures,
        aborts:record.aborts,
        outcome:record.outcome,
        observation,
        eventLoss:record.event_loss.status,
        cleanup:record.cleanup,
      };
    }),
  };
}

const decisionBase='docs/project-state/demo-phase-2-2026-11-02/execution/D25-M1/';
const decisionReceiptPath=decisionBase+'coordinator-closeout-1/acceptance-receipt.json';
const decisionResultPath=decisionBase+'live-verification-1/coordinator-distinct-result.json';
const decisionSessionPath=decisionBase+'native-qualification-1/session-result.json';

export function projectDecisionSessionWindow(d25ReceiptBytes,sessionBytes){
  const receipt=JSON.parse(d25ReceiptBytes);
  const session=JSON.parse(sessionBytes);
  const sessionSha=digest(sessionBytes);
  if(sessionSha!==verifiedD25SessionHash||receipt.task!=='D25/M1'||receipt.outcome!=='PASS'||
     !receipt.evidence?.some(row=>row.kind==='native_host_session'&&row.path===decisionSessionPath&&row.sha256===sessionSha)){
    throw new Error('Decision session result does not match the accepted D25/M1 evidence');
  }
  return parseUtcWindow(session.started_utc,session.ended_utc,'D25/M1 session-result');
}

export function projectDecisionReceipts(packetBytes,d26Receipt,d25ReceiptBytes,resultBytes){
  const packet=JSON.parse(packetBytes);
  const receipt=JSON.parse(d25ReceiptBytes);
  const result=JSON.parse(resultBytes);
  const receiptSha256=digest(d25ReceiptBytes);
  const verificationSha256=digest(resultBytes);
  if(digest(packetBytes)!==verifiedPacketHash||d26Receipt.task!=='D26/M1'||d26Receipt.outcome!=='PASS'||
     packet.accepted_d25_receipt_sha256!==receiptSha256||
     !d26Receipt.evidence?.some(row=>row.kind==='accepted_native_pair'&&row.path===decisionReceiptPath&&row.sha256===receiptSha256)||
     receipt.task!=='D25/M1'||receipt.outcome!=='PASS'||result.status!=='VERIFIED_RETAINED_PAIR'||
     !receipt.evidence?.some(row=>row.kind==='distinct_recomputed_pair'&&row.path===decisionResultPath&&row.sha256===verificationSha256)){
    throw new Error('Decision receipts do not match the accepted D25/M1 and D26/M1 evidence');
  }

  return packet.cases.map(record=>{
    const row=result[record.scenario];
    const {provenance,observation}=record;
    if(!row||row.run!==record.run_id||row.archive_sha256!==provenance.raw_archive_sha256||
       digest(row.target)!==provenance.target_anchor_sha256){
      throw new Error('Decision receipt run or target does not match the displayed case');
    }
    const {delivery,effect}=row;
    const proof={scope:receipt.task,runId:row.run,targetReference:provenance.target_anchor_sha256,
      verificationSha256,targetVerdict:delivery.target_outcome};
    if(record.scenario==='missing-proof'&&record.outcome==='REJECTED_PRESENTER_MISMATCH'&&
       delivery.target_outcome==='RejectedPresenterMismatch'){
      const postRefusal=parseUnsigned64(effect.post_refusal_interval_ns,{allowSafeNumber:true});
      const windowNs=parseUnsigned64(observation.window_ns,{allowSafeNumber:true});
      if(postRefusal!==null&&windowNs!==null&&postRefusal===windowNs) return proof;
    }
    if(record.scenario==='normal'&&record.outcome==='ADMITTED_AND_ENFORCED'&&
       delivery.target_outcome==='AdmittedAndEnforced'&&delivery.recovery==='FullyThawed'){
      const targetHb=parsePair64(observation.target_heartbeat,'D25 target_heartbeat');
      const bystanderHb=parsePair64(observation.bystander_heartbeat,'D25 bystander_heartbeat');
      const frozenHb=parseUnsigned64(effect.frozen_heartbeat,{allowSafeNumber:true});
      const postHb=parseUnsigned64(effect.post_heartbeat,{allowSafeNumber:true});
      const bysBefore=parseUnsigned64(effect.bystander_frozen_before,{allowSafeNumber:true});
      const bysAfter=parseUnsigned64(effect.bystander_frozen_after,{allowSafeNumber:true});
      const actuationNs=parseUnsigned64(delivery.reported_actuation_latency_ns,{allowSafeNumber:true});
      if(frozenHb===targetHb[0]&&postHb===targetHb[1]&&bysBefore===bystanderHb[0]&&bysAfter===bystanderHb[1]&&
         actuationNs!==null&&actuationNs>0n){
        return {...proof,recoveryStatus:delivery.recovery,reportedActuationNs:actuationNs.toString()};
      }
    }
    throw new Error('Decision receipt outcome or independent observation differs from the displayed case');
  });
}

async function buildFleetCapture(){
  const base='docs/project-state/demo-phase-2-2026-11-02/execution/D07-M3/coordinator-closeout-1/';
  const path=base+'independent-verification.json';
  const [bytes,receiptText]=await Promise.all([
    readFile(resolve(root,path)),readFile(resolve(root,base+'acceptance-receipt.json'),'utf8'),
  ]);
  const hash=digest(bytes);
  const receipt=JSON.parse(receiptText);
  if(hash!=='57745945bc1f5dd72e32917b50aa30f4f54a6fea9a60f828aed14e3a4d180332'||
     receipt.task!=='D07/M3'||receipt.status!=='PASS_SCOPED_NATIVE_ACCOUNTING'||
     !receipt.evidence.some(item=>item.kind==='independent_oracle'&&item.path===path&&item.sha256===hash)){
    throw new Error('Fleet capture does not match the accepted D07/M3 verifier output');
  }
  const source=JSON.parse(bytes);
  const runs=Object.fromEntries(['nominal','burst'].map(mode=>{
    const capture=source[mode];
    return [mode,{runId:capture.run, kernels:capture.shards.map(shard=>({
      id:shard.shard, kernelDrops:shard.metrics['Kernel Drops'], routedLoss:shard.routed_egress_loss,
      kernelReceived:shard.metrics['Kernel Received'], brokerValidated:shard.metrics['Broker Validated'],
      brokerRejected:shard.metrics['Broker Rejected'],
      nodes:shard.nodes.map(node=>({
        id:node.node,signed:node.signed,admitted:node.admitted,gaps:node.gap_event_ids.length,
        sourceHealth:node.source_health,burstOperations:node.bounded_burst_attempts,
      })),
    }))}];
  }));
  return {scope:receipt.task,verificationSha256:hash,receiptUtc:parseUtcStamp(receipt.completed_utc,'D07/M3 acceptance receipt'),runs};
}

const observationBase='docs/project-state/demo-phase-2-2026-11-02/execution/D06-M3/coordinator-closeout-1/';
const observationPath=observationBase+'independent-verification.json';
const observationStatus='PASS_SCOPED_NATIVE_MODALITIES';

export function projectObservationCapture(bytes,receiptBytes){
  const receipt=JSON.parse(receiptBytes), source=JSON.parse(bytes);
  const sha256=digest(bytes);
  if(digest(receiptBytes)!=='84e2eadc3cdf3e9f5a9533825d148129dfe746826eba4a6d632d00c6c1fe0646' ||
     receipt.task!=='D06/M3' || receipt.status!==observationStatus || source.status!==observationStatus ||
     !receipt.evidence.some(item=>item.kind==='independent_oracle'&&item.path===observationPath&&item.sha256===sha256) ||
     !receipt.evidence.some(item=>item.kind==='native_result'&&item.sha256===source.input_sha256)){
    throw new Error('Observation capture does not match the accepted D06/M3 verifier output');
  }
  const nodes=source.rows.map(row=>({
    id:row.node,
    signedObservations:row.signed_observations,
    cases:Object.entries(row.cases).map(([id,record])=>({
      id, expected:record.expected, signed:record.signed,
      references:record.admitted_event_ids.map(event=>digest(event)),
    })),
  }));
  return {scope:receipt.task,verificationSha256:sha256,nodes,unavailable:source.unavailable};
}

async function buildObservationCapture(){
  return projectObservationCapture(...await Promise.all([
    readFile(resolve(root,observationPath)),
    readFile(resolve(root,observationBase+'acceptance-receipt.json')),
  ]));
}

const actuationBase='docs/project-state/demo-phase-2-2026-11-02/execution/D17-M1/coordinator-final-live-closeout-1/';
const actuationPath=actuationBase+'distinct-final-source-bytes-join.json';

export function projectActuationCapture(bytes,receiptBytes){
  const receipt=JSON.parse(receiptBytes), capture=JSON.parse(bytes);
  const sha256=digest(bytes);
  const spanNs=parseUnsigned64(capture.reported_actuation_latency_ns,{allowSafeNumber:true});
  if(digest(receiptBytes)!=='103962aab7bebf8e88d891f4f95bd29e393659dd44c1a7e4b4339870ab0a3bf2' ||
     receipt.final_source_distinct.path!==actuationPath || receipt.final_source_distinct.sha256!==sha256 ||
     receipt.run!==capture.run || receipt.archive_sha256!==capture.archive_sha256 ||
     receipt.task!=='D17/M1' || receipt.outcome!=='PASS' || capture.result!=='PASS_SCOPED_FINAL_NATIVE_D17' ||
     spanNs===null || spanNs<=0n){
    throw new Error('Actuation trace does not match the accepted D17/M1 native run');
  }

  const observed=receipt.observed;
  const heartbeatRaw=[capture.freeze_heartbeat,capture.thaw_progress_heartbeat];
  const heartbeat=parsePair64(heartbeatRaw,'D17 capture heartbeat');
  const observedHb=parsePair64(observed.heartbeat_progression,'D17 observed heartbeat');
  if(capture.approval_reconstructed_from_retained_ack!==true||observed.ack_reconstructed!==true||
     capture.certificate_and_evidence_digests_rederived!==true||
     !/^[0-9a-f]{64}$/.test(capture.original_o4_sha256)||
     capture.exact_archive_custody_frames!==observed.signed_exec_anchors+observed.signed_incident_frames||
     capture.fresh_challenges!==1||capture.fresh_challenges!==observed.fresh_challenges||
     capture.pep_admissions!==1||capture.pep_admissions!==observed.pep_admissions||
     capture.same_lease_recoveries!==1||capture.same_lease_recoveries!==observed.lease_recoveries||
     capture.native_request_refusals.length!==observed.basis_refusals+observed.spent_approval_refusals||
     capture.observed_freezer_transitions.join(',')!=='0,1,0'||
     capture.observed_freezer_transitions.join(',')!==observed.freezer_transitions.join(',')||
     heartbeat[0]!==observedHb[0]||heartbeat[1]!==observedHb[1]){
    throw new Error('Actuation trace stages differ from the accepted D17/M1 observations');
  }
  return {scope:receipt.task,run:capture.run,verificationSha256:sha256,
    receiptUtc:parseUtcStamp(receipt.completed_utc,'D17/M1 acceptance receipt'),
    spanNs:spanNs.toString(),budgetNs:'2000000',
    admissions:capture.pep_admissions,recoveries:capture.same_lease_recoveries,
    proposalSha256:capture.original_o4_sha256,custodyFrames:capture.exact_archive_custody_frames,
    freshChallenges:capture.fresh_challenges,authorityRefusals:capture.native_request_refusals.length,
    freezerTransitions:capture.observed_freezer_transitions,heartbeat:heartbeat.map(String)};
}

async function buildActuationCapture(){
  return projectActuationCapture(...await Promise.all([
    readFile(resolve(root,actuationPath)),
    readFile(resolve(root,actuationBase+'acceptance-receipt.json')),
  ]));
}

const pathCaptureBase='docs/project-state/demo-phase-2-2026-11-02/execution/D12-M2/';
const pathReport=pathCaptureBase+'native-projection-verification-3/report.json';
const pathRunResult=pathCaptureBase+'native-projection-2/result.json';
const hexBytes=/^(?:[0-9a-f]{2})+$/;

export function projectEvidencePaths(reportBytes,receiptBytes,runResultBytes=null){
  const sha256=digest(reportBytes);
  const receipt=JSON.parse(receiptBytes);
  const report=JSON.parse(reportBytes);
  if(digest(receiptBytes)!=='32400934198a750cf99a781c9d15f2b2b36d74ea52951e733708a15623c4dd6e' ||
     sha256!=='4a9fe8ee91a698a3e7a81dd9b2413033c19a800073bc0b69418b3005f525256f' ||
     receipt.task!=='D12/M2'||receipt.status!=='PASS_SCOPED_M2_REMOTE_EXEC_PROJECTION'||
     report.status!=='PASS_SCOPED_REMOTE_EXEC_PROJECTION'||
     !receipt.evidence.some(row=>row.kind==='native_projection_oracle'&&row.path===pathReport&&row.sha256===sha256)){
    throw new Error('Evidence paths do not match the accepted D12/M2 verifier output');
  }
  let windowUtc;
  if(runResultBytes){
    const runSha=digest(runResultBytes);
    const runResult=JSON.parse(runResultBytes);
    const pinnedInReport=Object.entries(report.input_sha256 ?? {}).some(([key,val])=>key.endsWith(pathRunResult)&&val===runSha);
    if(runSha!==verifiedD12RunHash||!pinnedInReport||
       !receipt.evidence.some(row=>row.kind==='native_execution'&&row.path===pathRunResult&&row.sha256===runSha)||
       runResult.run!==report.run){
      throw new Error('D12/M2 run result does not match the accepted verifier inputs');
    }
    windowUtc=parseUtcWindow(runResult.started_utc,runResult.ended_utc,'D12/M2 native-projection-2');
  }
  const receiptUtc=parseUtcStamp(receipt.accepted_utc,'D12/M2 acceptance receipt');
  const paths=Object.fromEntries(['a_to_b','b_to_a'].map(direction=>{
    const {join,graph}=report.checks[direction];
    const revisionTimeNs=parseUnsigned64(graph.graph_revision_time_ns,{allowSafeNumber:true});
    if(join.status!=='ORIGINAL_EVENT_EXACT_RECEIPTS_ASSESSOR_CUSTODY_JOINED'||
       graph.event_id!==join.event_id||join.raw_kmr2_captured!==true||
       join.assessment_or_effect_claimed!==false||join.peer_acks.length!==1||join.peer_acks[0].status!==1||
       !hexBytes.test(join.peer_acks[0].raw_hex)||join.raw_kmr2_hex.length!==1||!hexBytes.test(join.raw_kmr2_hex[0])||
       join.mesh_request_sha256!==join.archive_request_sha256||graph.node.id!==graph.process_id||
       graph.node.label!=='sleep'||revisionTimeNs===null){
      throw new Error('Unexpected D12/M2 evidence path contract');
    }
    const [from,to]=direction.toUpperCase().split('_TO_');
    return [direction.replaceAll('_','-'),{
      from,to,process:graph.node.label,revisionTimeNs:revisionTimeNs.toString(),
      ...(windowUtc ? {windowUtc} : {}),receiptUtc,
      eventReference:digest(join.event_id),processReference:digest(graph.process_id),
      envelopeSha256:join.original_dsse_sha256,workId:join.receiver_work_id,requestSha256:join.archive_request_sha256,
      ackReceiptSha256:digest(Buffer.from(join.peer_acks[0].raw_hex,'hex')),
      assessorReceiptSha256:digest(Buffer.from(join.raw_kmr2_hex[0],'hex')),
    }];
  }));
  return {scope:receipt.task,verificationSha256:sha256,paths};
}

const armCustodyReport='docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-cross-kernel-custody.json';

export function projectArmCustody(reportBytes){
  const verificationSha256=digest(reportBytes);
  if(verificationSha256!=='16cbd261e48e0fa66c0b1d5e1313cdb80b53f278c2ee0e553a65810e6701b93d'){
    throw new Error('Evidence path does not match the pinned ARM64 custody report');
  }
  const report=JSON.parse(reportBytes);
  const {selected_observation:observation,transport_ack:ack,mesh_custody:mesh,assessor_receipt:assessor}=report;
  if(report.source!=='RETAINED_NATIVE'||report.outcome!=='PASS_SCOPED_ARM64_CROSS_KERNEL_CUSTODY'||
     report.architecture!=='aarch64'||report.direction!=='a_to_b'||report.projection!=='NOT_VERIFIED'||
     report.kernels.a.boot_id_sha256===report.kernels.b.boot_id_sha256||observation.kind!=='kernel_exec'||
     ack.status!=='Accepted'||mesh.status!=='Retained'||assessor.status!=='Retained'||assessor.kind!=='KMR2'||
     typeof report.run_id!=='string'||!report.run_id){
    throw new Error('Unexpected ARM64 custody evidence path contract');
  }
  const windowUtc=parseUtcWindow(report.started_utc,report.ended_utc,'ARM64 custody report');
  return {
    from:'A',to:'B',scope:'ARM64 · 22 November 2026',title:'ARM64 exec evidence · Kernel A → B',
    process:observation.process,eventReference:observation.event_reference_sha256,
    envelopeSha256:observation.original_envelope_sha256,workId:mesh.receiver_work_id,
    requestSha256:assessor.request_sha256,verificationSha256,
    ackReceiptSha256:ack.raw_receipt_sha256,assessorReceiptSha256:assessor.raw_receipt_sha256,
    runId:report.run_id,windowUtc,
  };
}

async function buildEvidencePaths(){
  const [report,receipt,runResult,armCustody]=await Promise.all([
    readFile(resolve(root,pathReport)),
    readFile(resolve(root,pathCaptureBase+'coordinator-closeout-1/acceptance-receipt.json')),
    readFile(resolve(root,pathRunResult)),
    readFile(resolve(root,armCustodyReport)),
  ]);
  const capture=projectEvidencePaths(report,receipt,runResult);
  capture.paths['arm64-a-to-b']=projectArmCustody(armCustody);
  return capture;
}

export async function buildRecorded(){
  const [packet,manifest,receipt,decisionReceipt,decisionResult,decisionSession]=await Promise.all([
    readFile(resolve(root,packetPath)),
    readFile(resolve(root,manifestPath)),
    readFile(resolve(root,source+'/coordinator-closeout-1/acceptance-receipt.json'),'utf8'),
    readFile(resolve(root,decisionReceiptPath)),
    readFile(resolve(root,decisionResultPath)),
    readFile(resolve(root,decisionSessionPath)),
  ]);
  const acceptance=JSON.parse(receipt);
  const projection=projectRecorded(packet,manifest,acceptance);
  projection.windowUtc=projectDecisionSessionWindow(decisionReceipt,decisionSession);
  const proofs=projectDecisionReceipts(packet,acceptance,decisionReceipt,decisionResult);
  projection.cases=projection.cases.map((record,index)=>({...record,decisionReceipt:proofs[index]}));
  return '/* Generated from pinned D25/M1, D26/M1, D06/M3, D07/M3, D17/M1, D12/M2 and ARM64 custody sources by npm run preview. */\n'+
    'export const RECORDED_EVIDENCE = '+JSON.stringify(projection,null,2)+';\n'+
    'export const FLEET_CAPTURE = '+JSON.stringify(await buildFleetCapture(),null,2)+';\n'+
    'export const OBSERVATION_CAPTURE = '+JSON.stringify(await buildObservationCapture(),null,2)+';\n'+
    'export const ACTUATION_CAPTURE = '+JSON.stringify(await buildActuationCapture(),null,2)+';\n'+
    'export const EVIDENCE_PATH_CAPTURE = '+JSON.stringify(await buildEvidencePaths(),null,2)+';\n';
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  await writeFile(new URL('../src/recorded-evidence.js',import.meta.url),await buildRecorded());
}
