import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectionReader, projectGuestMetrics } from '../scripts/inspection.mjs';
import { currentInspection, units } from '../src/inspection-contract.js';
import { observerCounters } from '../src/telemetry-contract.js';
import { liveTelemetry } from '../src/live-telemetry.js';
import { readOperatorRoute,operatorRoute } from '../src/routes.js';

const now=1760000000000;
const invocation='bee5'.repeat(8);
const unit={pid:'321',invocation};
const snapshot={version:1,pid:'321',invocation_id:invocation,sample_boottime_ns:'99000000000',
  ...Object.fromEntries(observerCounters.map(key=>[key,'100'])),kernel_drop_accounting:'lower_bound_until_shutdown'};
const host={boot:'b'.repeat(64),uptimeNs:'100000000000',cpu:{busyTicks:'40',idleTicks:'50',iowaitTicks:'5',totalTicks:'100'},
  memory:{totalKiB:'4096',availableKiB:'3072'},interfaces:[{index:2,name:'eth0',rxBytes:'9007199254740993',txBytes:'20',rxDrops:'0',txDrops:'1'}]};
const inventory=units.map(id=>id==='kargus-obs.service' ?
  'Id='+id+'\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=321\nInvocationID='+invocation :
  'Id='+id+'\nLoadState=not-found').join('\n\n');

async function collect(host,snapshot,clock=now,systemd=inventory) {
  const calls=[];
  const reader=inspectionReader(async args=>{
    calls.push(args);
    if (args[0]==='list') return '{"name":"kargus-demo","status":"Running"}';
    if (args[4]==='/usr/bin/systemctl') return systemd;
    if (args[4]==='/usr/bin/cat') return 'lockdown,bpf';
    assert.deepEqual(args.slice(0,7),['shell','--workdir=/tmp','kargus-demo','--','/usr/bin/python3','-I','-c']);
    return JSON.stringify({...host,observerSnapshot:snapshot});
  },()=>clock);
  const sample=await reader();
  assert.equal(calls.length,4);
  return currentInspection(sample,clock);
}

test('live route and v1 optional collectors preserve their independent sources',async()=>{
  assert.equal(operatorRoute(readOperatorRoute('#/analytics/live')),'#/analytics/live');
  const sample=await collect(host,snapshot);
  assert.deepEqual(sample.hostCounters,host);
  assert.deepEqual(sample.observer.counters,Object.fromEntries(observerCounters.map(key=>[key,'100'])));
  assert.equal(sample.observer.expiresAt,now+29_000);
  assert.doesNotMatch(JSON.stringify(sample),new RegExp(invocation+'|invocation_id'));
  const observed=await collect(host,snapshot,now,'invalid');
  assert.equal(observed.status,'unavailable');
  assert.deepEqual(observed.hostCounters,host);
  assert.equal(observed.observer,undefined);
});

test('stale, future, wrong invocation, wrong scope and incomplete observer snapshots withhold only the broker data',()=>{
  for(const patch of [{version:2},{invocation_id:'0'.repeat(32)},{pid:'999'},
    {sample_boottime_ns:'70000000000'},{sample_boottime_ns:'100000000001'},
    {kernel_drop_accounting:'complete'},{kernel_received_records:'18446744073709551616'}]){
    const result=projectGuestMetrics(JSON.stringify({...host,observerSnapshot:{...snapshot,...patch}}),unit,now,now);
    assert.deepEqual(result,{hostCounters:host});
  }
  assert.deepEqual(projectGuestMetrics(JSON.stringify({...host,observerSnapshot:snapshot}),unit,now-30_000,now),{hostCounters:host});
});

test('browser rejects contradictory telemetry, and expires broker and guest independently',async()=>{
  const sample=await collect(host,snapshot);
  for (const change of [{boot:'bad'}, {cpu:{...host.cpu,busyTicks:'80'}},{interfaces:[...host.interfaces,...host.interfaces]},
    {memory:{totalKiB:'2',availableKiB:'3'}},{interfaces:[{...host.interfaces[0],name:'../x'}]}]) {
    assert.throws(()=>currentInspection({...sample,hostCounters:{...host,...change}},now),/invalid inspection/);
  }
  assert.throws(()=>currentInspection({...sample,observer:{...sample.observer,pid:'654'}},now));
  assert.throws(()=>currentInspection({...sample,observer:{...sample.observer,extra:'sensitive'}},now));
  assert.throws(()=>currentInspection({...sample,observer:{...sample.observer,sampleNs:'100000000001'}},now));
  assert.equal(currentInspection(sample,now+28_999).observer.pid,'321');
  assert.equal(currentInspection(sample,now+29_000).observer,undefined);
  assert.deepEqual(currentInspection(sample,now+29_000).hostCounters,host);
  assert.equal(currentInspection(sample,now+30_000).hostCounters,undefined);
});

test('rates use elapsed guest or producer time, retain exact counters and do not bridge resets',async()=>{
  const old=await collect(host,snapshot);
  const next={...host,uptimeNs:'110000000000',cpu:{busyTicks:'70',idleTicks:'100',iowaitTicks:'10',totalTicks:'200'},
    interfaces:[{...host.interfaces[0],rxBytes:'9007199255990993',txBytes:'2500020'}]};
  const latest=await collect(next,{...snapshot,sample_boottime_ns:'107000000000',kernel_received_records:'180'},now+10000);
  const render=(a,b)=>liveTelemetry({readings:[a,b]},b);
  const markup=render(old,latest);
  assert.match(markup,/30\.00%/);
  assert.match(markup,/10 \/s/);
  assert.match(markup,/9,007,199,255,990,993<\/td><td>2,500,020<\/td><td>1<\/td><td>2<\/td>/);
  const reboot={...latest,hostCounters:{...latest.hostCounters,boot:'a'.repeat(64)}};
  assert.doesNotMatch(render(old,reboot),/30\.00%|10 \/s/);
  const newProcess={...latest,observer:{...latest.observer,generation:'a'.repeat(64)}};
  assert.doesNotMatch(render(old,newProcess),/10 \/s/);
  assert.doesNotMatch(render(old,{...latest,hostCounters:{...next,cpu:{...next.cpu,iowaitTicks:'0'}}}),/30\.00%/);
  assert.doesNotMatch(render(old,{...latest,hostCounters:{...next,interfaces:[{...next.interfaces[0],index:3}]}}),/<td>2,500,020<\/td><td>1<\/td>/);
  assert.doesNotMatch(liveTelemetry({archive:[old,latest],sampleIndex:0},old),/30\.00%|10 \/s/);
});

test('broker availability describes the service state for the selected reading',async()=>{
  const sample=await collect(host,snapshot);
  const markup=unit=>liveTelemetry({}, {...sample,observer:undefined,services:[unit]});
  assert.match(markup({id:'kargus-obs.service',load:'not-found'}),/not installed in this guest/);
  assert.match(markup({id:'kargus-obs.service',active:'inactive'}),/state is inactive/);
  assert.match(markup({id:'kargus-obs.service',active:'active'}),/No fresh snapshot matched/);
});
