import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeInspectionResponse, inspectionReader, serviceReadings } from '../scripts/inspection.mjs';
import { liveContent, liveView } from '../src/live.js';
import { currentInspection, inspectionSourceBoundary, MAX_INSPECTION_RESPONSE_BYTES, orderedInspection, readInspectionResponse } from '../src/inspection-contract.js';

const units = [
  'kargus-loader', 'kargus-obs', 'kargus-assess', 'kargus-mesh', 'kargus-auth', 'kargus-pep',
  'kargus-demo-obs', 'kargus-demo-assess', 'kargus-demo-auth', 'kargus-demo-pep',
  'kargus-demo-proof-pep', 'kargus-demo-api', 'kargus-demo-worker', 'kargus-demo-store',
];
const absent = units.map(unit => `Id=${unit}.service\nLoadState=not-found\nActiveState=inactive\nMainPID=0`).join('\n\n');
const observed = [
  'Id=kargus-d04-test-a-obs-g1.service', 'LoadState=loaded', 'ActiveState=failed', 'Result=oom-kill',
  'SubState=failed', 'MainPID=0', 'NRestarts=0', 'MemoryCurrent=[not set]', 'CPUUsageNSec=9007199254740993',
  'Environment=REDACT_ME',
].join('\n');

test('older validated collector replies cannot replace a newer reading in the same scope', () => {
  const previous={source:'lima-systemd',guest:'kargus-demo',checkedAt:'2026-11-25T12:00:05.000Z',status:'sampled'};
  const late={...previous,checkedAt:'2026-11-25T12:00:02.000Z',services:[]};
  assert.deepEqual(orderedInspection(late,previous),{
    status:'unavailable',reason:'out-of-order-snapshot',checkedAt:previous.checkedAt,
  });
  assert.equal(orderedInspection(late,undefined),late);
  assert.equal(orderedInspection(late,{...previous,guest:'other'}),late);
  assert.equal(orderedInspection(previous,previous),previous);
  const newer={...previous,checkedAt:'2026-11-25T12:00:06.000Z'};
  assert.equal(orderedInspection(newer,previous),newer);
  const stale={checkedAt:late.checkedAt,status:'stale',reason:'stale'};
  assert.equal(orderedInspection(stale,previous),stale);
});

test('a stopped guest returns real lifecycle shape with no fabricated services or shell call', async () => {
  const read = inspectionReader(async args => {
    assert.deepEqual(args, ['list', '--json']);
    return '{"name":"different-guest","status":"Running"}\n{"name":"kargus-demo","status":"Stopped"}';
  });
  const survey = await read();
  assert.equal(survey.status, 'offline');
  assert.equal(survey.lifecycle, 'stopped');
  assert.deepEqual(survey.services, []);
  const markup = liveView({survey,destination:'coverage'});
  assert.match(markup, /Linux guest is stopped/);
  assert.match(markup, /Infrastructure Health|Security visibility gaps/);
  assert.doesNotMatch(markup, /live-service-table|node-09|Mesh healthy/);
});

test('a successful read is fixed to the named guest and systemd metadata', async () => {
  const calls = [];
  const read = inspectionReader(async args => {
    calls.push(args);
    return args[0] === 'list' ? '{"name":"kargus-demo","status":"Running"}' : absent + '\n\n' + observed;
  });
  const survey = await read();
  assert.equal(survey.status, 'sampled');
  assert.deepEqual(calls[1].slice(0, 8), ['shell', '--workdir=/tmp', 'kargus-demo', '--',
    '/usr/bin/systemctl', 'show', '--no-pager', '--all']);
  assert.equal(survey.services.length, 15);
  const service = survey.services.find(service => service.active === 'failed');
  assert.equal(service.result, 'oom-kill');
  assert.equal(service.memoryBytes, null);
  assert.equal(service.restarts, '0');
  assert.equal(service.cpuNanoseconds, '9007199254740993');
  assert.equal(service.pid, null);
  assert.doesNotMatch(JSON.stringify(survey), /REDACT_ME/);
  assert.match(liveContent(survey), /1 services failed|1 service failed/);
});

test('invalid, duplicate and partial inventory cannot appear as a successful sample', async () => {
  assert.throws(() => serviceReadings(observed), /incomplete/);
  assert.throws(() => serviceReadings(absent + '\n\n' + absent), /invalid service inventory/);
  const read = inspectionReader(async args => args[0] === 'list' ? '{"name":"kargus-demo","status":"Running"}' : '');
  const survey = await read();
  assert.equal(survey.reason, 'services-unavailable');
  assert.equal(survey.lifecycle, 'running');
  assert.deepEqual(survey.services, []);
});

test('parallel clients share one bounded sample and cache expires', async () => {
  let calls = 0;
  let time = 1000;
  const read = inspectionReader(async () => {
    calls++;
    return '{"name":"kargus-demo","status":"Stopped"}';
  }, () => time);
  await Promise.all([read(), read(), read()]);
  await read();
  assert.equal(calls, 1);
  time += 2000;
  await read();
  assert.equal(calls, 2);
  time -= 5000;
  await read();
  assert.equal(calls, 3);
});

test('only consistent complete collector envelopes publish current readings', async () => {
  const stamp = '2026-11-19T01:00:00.000Z';
  const time = Date.parse(stamp);
  const base = {version:1,source:'lima-systemd',guest:'kargus-demo',status:'sampled',
    reason:null,lifecycle:'running',checkedAt:stamp,services:serviceReadings(absent+'\n\n'+observed)};
  assert.equal(currentInspection(base,time+29999),base);
  assert.deepEqual(currentInspection(base,time+30000),{status:'stale',reason:'stale',checkedAt:stamp});
  assert.throws(()=>currentInspection(base,time-1));
  const service = base.services.find(row=>row.active==='failed');
  for(const patch of [{services:[]},{services:[...base.services,service]},{lifecycle:'stopped'},
    {status:'offline',reason:'guest-stopped',lifecycle:'stopped'},{status:'unavailable',reason:'typo',services:[]},
    {unrecognizedField:'canary'},
    ...[{active:'typo'},{memoryBytes:'NaN'},{pid:'0'},{load:'not-found'},{cpuNanoseconds:2**53},{unrecognizedField:'canary'}]
      .map(change=>({services:base.services.map(row=>row===service?{...row,...change}:row)}))]){
    assert.throws(()=>currentInspection({...base,...patch},time),/invalid inspection/);
  }
  const unavailable = {...base,status:'unavailable',reason:'services-unavailable',services:[]};
  assert.equal(currentInspection(unavailable,time),unavailable);
});

test('bounded snapshot transport accepts the maximum and refuses an oversized body without echo', async()=>{
  const stamp = '2026-11-25T01:00:00.000Z';
  const time = Date.parse(stamp);
  const sample={version:1,source:'lima-systemd',guest:'kargus-demo',status:'offline',
    reason:'guest-stopped',lifecycle:'stopped',checkedAt:stamp,services:[]};
  const body=encodeInspectionResponse(sample);
  assert.deepEqual(await readInspectionResponse(new Response(body.padEnd(MAX_INSPECTION_RESPONSE_BYTES,' '))),sample);
  await assert.rejects(readInspectionResponse(new Response(body.padEnd(MAX_INSPECTION_RESPONSE_BYTES+1,' '))),/exceeds byte limit/);
  await assert.rejects(readInspectionResponse(new Response(body,{headers:{'content-length':String(MAX_INSPECTION_RESPONSE_BYTES+1)}})),/exceeds byte limit/);
  await assert.rejects(readInspectionResponse(new Response(Uint8Array.from([0xc3,0x28]))),/encoded data/);
  const oversized=encodeInspectionResponse({...sample,omitted:'ø'.repeat(MAX_INSPECTION_RESPONSE_BYTES/2)});
  assert.ok(Buffer.byteLength(oversized)<MAX_INSPECTION_RESPONSE_BYTES);
  const result=currentInspection(JSON.parse(oversized),time);
  assert.equal(result.reason,'resource-limited');
  assert.equal(result.lifecycle,'unknown');
  assert.deepEqual(result.services,[]);
  assert.ok(!oversized.includes('omitted'));
});

test('even the maximal service, interface and receipt inventory fits the bounded response',()=>{
  const stamp='2026-11-25T01:00:00.000Z', time=Date.parse(stamp);
  const services=serviceReadings(absent);
  const max='18446744073709551614';
  while(services.length<128){
    const suffix=`-mesh-g${services.length}.service`;
    const id='kargus-d04-'+'a'.repeat(128-'kargus-d04-'.length-suffix.length)+suffix;
    services.push({id,load:'loaded',active:'deactivating',sub:'stop-post',result:'start-limit-hit',
      pid:'2147483647',restarts:max,memoryBytes:max,cpuNanoseconds:max});
  }
  const interfaces=Array.from({length:64},(_,index)=>({name:`i${String(index).padStart(14,'0')}`,index:index+1,
    rxBytes:max,txBytes:max,rxDrops:max,txDrops:max}));
  const runningMesh={...services.find(row=>row.id==='kargus-mesh.service'),load:'loaded',active:'active',sub:'running',pid:'7'};
  services[services.findIndex(row=>row.id===runningMesh.id)]=runningMesh;
  const sample={version:1,source:'lima-systemd',guest:'kargus-demo',status:'sampled',reason:null,
    lifecycle:'running',checkedAt:stamp,services,hostCounters:{boot:'f'.repeat(64),uptimeNs:max,cpu:null,memory:null,interfaces},
    meshReceipts:{pid:'7',sampleNs:max,expiresAt:time+30_000,rows:Array.from({length:16},(_,index)=>
      ({stage:'assessor_receipt',frame:index.toString(16).padStart(64,'0'),expiresAt:time+29_999}))}};
  const decoded=JSON.parse(encodeInspectionResponse(sample));
  assert.deepEqual(currentInspection(decoded,time),sample);
});

test('source boundaries use comparable guest boot and observer generation evidence',()=>{
  const sample={source:'lima-systemd',guest:'kargus-demo',hostCounters:{boot:'first'},observer:{generation:'old'}};
  assert.equal(inspectionSourceBoundary(sample,{...sample,hostCounters:{boot:'second'}}),'Guest boot identity changed');
  assert.equal(inspectionSourceBoundary(sample,{...sample,observer:{generation:'new'}}),'Observer generation changed');
  assert.equal(inspectionSourceBoundary(sample,{...sample,guest:'another',hostCounters:{boot:'second'}}),null);
  assert.equal(inspectionSourceBoundary(sample,{...sample,observer:undefined}),null);
  assert.equal(inspectionSourceBoundary(sample,sample),null);
});

test('concurrent reads wait on one pending collector sample',async()=>{
  let calls=0, release;
  const pending=new Promise(resolve=>{release=resolve;});
  const collect=inspectionReader(async()=>{
    calls++;
    await pending;
    return '{"name":"kargus-demo","status":"Stopped"}';
  });
  const reads=Array.from({length:32},()=>collect());
  assert.equal(calls,1);
  release();
  const results=await Promise.all(reads);
  assert.ok(results.every(result=>result===results[0] && result.status==='offline'));
});

test('summary, rows and filters agree on load failure, maintenance and unknown state', () => {
  const rows = serviceReadings(absent).slice(0,3);
  const services = rows.map((row,i)=>({...row,load:i===0?'masked':'loaded',active:['active','maintenance',null][i]}));
  const summary = liveContent({status:'sampled',lifecycle:'running',services},{liveFilter:'issues'});
  assert.match(summary,/0<\/strong> <span>of 3 checked · 1 unknown/);
  assert.match(summary,/2 of 3 units shown/);
  assert.match(summary,/Maintenance/);
  assert.match(summary,/Security posture unknown/);
  assert.match(liveContent({status:'sampled',services:[services[2]]}),/Service state partially unavailable/);
});

test('BPF LSM membership is an independent optional guest reading', async () => {
  const {currentInspection}=await import('../src/inspection-contract.js');
  for(const [raw,enabled] of [['lockdown,bpf,landlock\n',true],['capability,landlock',false],['bpf,',null],[null,null]]){
    const reader=inspectionReader(async args=>{
      if(args[0]==='list')return '{"name":"kargus-demo","status":"Running"}';
      if(args[4]==='/usr/bin/systemctl')return absent;
      assert.deepEqual(args,['shell','--workdir=/tmp','kargus-demo','--','/usr/bin/cat','/sys/kernel/security/lsm']);
      if(raw===null)throw new Error('permission denied');
      return raw;
    });
    const sample=await reader();
    assert.equal(sample.bpfLsm,enabled);
    assert.equal(currentInspection(sample,Date.now()).status,'sampled');
    const markup=liveContent(sample,{workspace:'kernel'});
    assert.match(markup,/Attached K-ARGUS hooks<\/dt><dd>Unknown/);
    assert.throws(()=>currentInspection({...sample,bpfLsm:'yes'},Date.now()));
  }
});

test('a readable module list survives a failed systemd query without implying hook coverage', async () => {
  const {currentInspection}=await import('../src/inspection-contract.js');
  const reader=inspectionReader(async args=>{
    if(args[0]==='list')return '{"name":"kargus-demo","status":"Running"}';
    if(args[4]==='/usr/bin/cat')return 'lockdown,bpf';
    throw new Error('service inventory unavailable');
  });
  const sample=await reader();
  assert.equal(currentInspection(sample,Date.now()).reason,'services-unavailable');
  assert.equal(sample.bpfLsm,true);
  assert.deepEqual(sample.services,[]);
  assert.match(liveContent(sample,{workspace:'kernel'}),/Enabled/);
});


test('endpoint metadata survives independent source failures and expires without becoming health', async()=>{
  const {currentInspection,inspectionEndpoints}=await import('../src/inspection-contract.js');
  const {projectGuestMetrics}=await import('../scripts/inspection.mjs');
  const {coverageDestinationView}=await import('../src/coverage-destination.js');
  const stamp='2026-11-21T05:44:00.000Z';
  const now=Date.parse(stamp);
  const localSockets=Object.fromEntries(inspectionEndpoints.map(({id})=>[id,'unavailable']));
  localSockets['observer-ingress']='socket';
  localSockets['peer-assessor-ingress']='missing';
  assert.deepEqual(projectGuestMetrics(JSON.stringify({localSockets}),null,now,now),{localSockets});
  const base={version:1,source:'lima-systemd',guest:'kargus-demo',checkedAt:stamp,
    status:'unavailable',reason:'services-unavailable',lifecycle:'running',services:[],localSockets};
  const read=inspectionReader(async args=>{
    if(args[0]==='list')return '{"name":"kargus-demo","status":"Running"}';
    if(args[4]==='/usr/bin/python3')return JSON.stringify({localSockets});
    throw new Error('independent source unavailable');
  },()=>now);
  const sample=await read();
  assert.equal(sample.reason,'services-unavailable');
  assert.deepEqual(sample.localSockets,localSockets);
  const parsed=currentInspection(sample,now);
  const view=coverageDestinationView({workspace:'endpoints'},parsed);
  assert.match(view,/2 of 5 paths inspected/);
  assert.match(view,/Socket entry present/);
  assert.match(view,/Path absent/);
  assert.match(view,/Active listener and authenticated peers<\/dt><dd>Live readings unavailable/);
  assert.doesNotMatch(view,/Listener active|Peers authenticated/);
  const staleView=coverageDestinationView({workspace:'endpoints'},currentInspection(base,now+30_000));
  assert.match(staleView,/socket path reading expired/);
  assert.doesNotMatch(staleView,/Socket entry present/);
  assert.match(coverageDestinationView({workspace:'endpoints',archive:[base]},base),/Historical reading/);

  for(const bad of [{},{...localSockets,extra:'socket'},{...localSockets,'observer-ingress':'listening'},
    {...localSockets,'authority-ingress':{path:'/tmp/other'}},null]){
    assert.deepEqual(projectGuestMetrics(JSON.stringify({localSockets:bad}),null,now,now),{});
    assert.throws(()=>currentInspection({...base,localSockets:bad},now),/invalid inspection/);
  }
  assert.throws(()=>currentInspection({...base,lifecycle:'stopped',status:'offline',reason:'guest-stopped'},now),/invalid inspection/);
});
