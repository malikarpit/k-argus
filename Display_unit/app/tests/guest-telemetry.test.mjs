import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { inspectionEndpoints } from '../src/inspection-contract.js';
import { expireMeshReceipts } from '../src/telemetry-contract.js';
import { projectGuestMetrics } from '../scripts/inspection.mjs';
import { liveReceiptRows } from '../src/destinations.js';

const source = new URL('../scripts/guest-telemetry.py', import.meta.url);
const python = '/usr/bin/python3';
const bootId = '01234567-89ab-cdef-0123-456789abcdef';
const bootHash = createHash('sha256').update(bootId).digest('hex');
const u64max = '18446744073709551615';

function procStat({ user='10', nice='2', system='3', idle='70', iowait='5', irq='1', softirq='2', steal='1', guest='900', guestNice='800' }={}) {
  return `cpu ${user} ${nice} ${system} ${idle} ${iowait} ${irq} ${softirq} ${steal} ${guest} ${guestNice}\ncpu0 1 2 3 4 5 6 7 8 9 10\n`;
}
const meminfo = (total='4096', available='2048') => `MemTotal: ${total} kB\nMemFree: 777 kB\nMemAvailable: ${available} kB\n`;
const devHeader = 'Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n';
const devRow = (name, rx='100', rxDrops='3', tx='200', txDrops='4') => `${name}: ${rx} 8 0 ${rxDrops} 0 0 0 0 ${tx} 9 0 ${txDrops} 0 0 0 0\n`;

function observerData(overrides={}) {
  return {
    version:1,
    pid:'1234',
    invocation_id:'a'.repeat(32),
    sample_boottime_ns:'123456700',
    kernel_received_records:'100',
    broker_validated_records:'98',
    broker_rejected_records:'1',
    broker_queue_drops:'0',
    local_egress_failures:'2',
    mesh_egress_drops:'3',
    kernel_drops_lower_bound:'4',
    kernel_drop_accounting:'lower_bound_until_shutdown',
    source:'must not be projected',
    ...overrides,
  };
}

async function fixture(t, {stat=procStat(), memory=meminfo(), netdev=devHeader+devRow('lo', '9000','0','9000','0')+devRow('eth0'), interfaces={eth0:'2'}, boot=bootId+'\n',observer=null,observerFile='display-metrics.json',observerDirMode=0o750,observerFileMode=0o640}={}) {
  const root = await mkdtemp(join(tmpdir(),'kargus-guest-telemetry-'));
  const proc = join(root,'proc'), sys = join(root,'sys');
  const run = join(root,'run'), metrics = join(run,'kargus-obs-metrics');
  await Promise.all([
    mkdir(join(proc,'sys/kernel/random'),{recursive:true}),
    mkdir(join(proc,'net'),{recursive:true}),
    mkdir(metrics,{recursive:true}),
  ]);
  if(observer!==null) await writeFile(join(metrics,observerFile),typeof observer==='string'?observer:JSON.stringify(observer));
  await chmod(run,0o755);
  await chmod(metrics,observerDirMode);
  if(observer!==null)await chmod(join(metrics,observerFile),observerFileMode);
  await Promise.all([
    writeFile(join(proc,'sys/kernel/random/boot_id'),boot),
    writeFile(join(proc,'stat'),stat),
    writeFile(join(proc,'meminfo'),memory),
    writeFile(join(proc,'net/dev'),netdev),
  ]);
  for(const [name,index] of Object.entries(interfaces)){
    const directory=join(sys,'class/net',name);
    await mkdir(directory,{recursive:true});
    await writeFile(join(directory,'ifindex'),index+'\n');
  }
  t.after(()=>rm(root,{recursive:true,force:true}));
  return {proc,sys,run,script:fileURLToPath(source)};
}

function callCollector(sample, clock='123456789') {
  const uid=process.getuid();
  const code = `import json,runpy;m=runpy.run_path(${JSON.stringify(sample.script)});print(json.dumps(m["collect"](${JSON.stringify(sample.proc)},${JSON.stringify(sample.sys)},${clock},${JSON.stringify(sample.run)},${uid},${uid})))`;
  const result = spawnSync(python,['-I','-c',code],{encoding:'utf8',timeout:5000});
  assert.equal(result.status,0,result.stderr);
  return JSON.parse(result.stdout);
}

test('projects bounded CPU ticks, memory, interface counters and hashed boot identity',async t=>{
  const sample=await fixture(t,{netdev:devHeader+devRow('lo','9000','0','9000','0')+devRow('eth0','100','3','200','4')+devRow('wlan0','300','5','400','6'),interfaces:{eth0:'2',wlan0:'9'}});
  const result=callCollector(sample);
  assert.deepEqual(result,{
    boot:bootHash,uptimeNs:'123456789',
    cpu:{busyTicks:'18',totalTicks:'94',idleTicks:'70',iowaitTicks:'5'},
    memory:{totalKiB:'4096',availableKiB:'2048'},
    interfaces:[
      {name:'eth0',index:2,rxBytes:'100',txBytes:'200',rxDrops:'3',txDrops:'4'},
      {name:'wlan0',index:9,rxBytes:'300',txBytes:'400',rxDrops:'5',txDrops:'6'},
    ],
    observerSnapshot:null,
    localSockets:Object.fromEntries(inspectionEndpoints.map(({id})=>[id,'missing'])),
  });
  assert.notEqual(result.boot,bootId);
});

test('rejects CPU aggregate overflow and malformed values without publishing zero',async t=>{
  const sample=await fixture(t,{stat:procStat({user:u64max, nice:'1'})});
  assert.equal(callCollector(sample).cpu,null);
  const malformed=await fixture(t,{stat:'cpu 10 2 nope 70 5 1 2 1\n'});
  assert.equal(callCollector(malformed).cpu,null);
  const zero=await fixture(t,{stat:'cpu 0 0 0 0 0 0 0 0\n'});
  const zeroSample=callCollector(zero);
  assert.equal(zeroSample.cpu,null);
  assert.ok(zeroSample.memory);
  const absent=await fixture(t,{stat:'intr 10\n'});
  assert.equal(callCollector(absent).cpu,null);
  const hugeRemainder=await fixture(t,{stat:procStat()+'intr '+'1 '.repeat(10000)+'\n'});
  assert.notEqual(callCollector(hugeRemainder).cpu,null);
});

test('memory availability is independently rejected for overflow, duplicates and inconsistency',async t=>{
  const sample=await fixture(t,{memory:meminfo('18446744073709551616','1')});
  assert.equal(callCollector(sample).memory,null);
  const malformed=await fixture(t,{memory:'MemTotal: 4096 kB\nMemTotal: 5000 kB\nMemAvailable: 1 kB\n'});
  assert.equal(callCollector(malformed).memory,null);
  const inconsistent=await fixture(t,{memory:meminfo('4096','4097')});
  assert.equal(callCollector(inconsistent).memory,null);
  assert.notEqual(callCollector(inconsistent).cpu,null);
  const zeroTotal=await fixture(t,{memory:meminfo('0','0')});
  assert.equal(callCollector(zeroTotal).memory,null);
});

test('ifindex and interface rows are bounded and failure clears the complete interface series',async t=>{
  const missingIndex=await fixture(t,{netdev:devHeader+devRow('eth0'),interfaces:{}});
  assert.equal(callCollector(missingIndex).interfaces,null);
  const invalidIndex=await fixture(t,{netdev:devHeader+devRow('eth0'),interfaces:{eth0:'0'}});
  assert.equal(callCollector(invalidIndex).interfaces,null);
  const malformed=await fixture(t,{netdev:devHeader+devRow('eth0')+devRow('eth1','18446744073709551616'),interfaces:{eth0:'2',eth1:'3'}});
  assert.equal(callCollector(malformed).interfaces,null);
  const names=Array.from({length:65},(_,i)=>'en'+String(i).padStart(2,'0'));
  const tooMany=await fixture(t,{netdev:devHeader+names.map(name=>devRow(name)).join(''),interfaces:Object.fromEntries(names.map((name,i)=>[name,String(i+1)]))});
  assert.equal(callCollector(tooMany).interfaces,null);
  const tooLarge=await fixture(t,{netdev:devHeader+'x'.repeat(24577)});
  assert.equal(callCollector(tooLarge).interfaces,null);
  const duplicateIndices=await fixture(t,{netdev:devHeader+devRow('eth0')+devRow('eth1'),interfaces:{eth0:'2',eth1:'2'}});
  assert.equal(callCollector(duplicateIndices).interfaces,null);
  const invalidHeaders=await fixture(t,{netdev:'invalid header\nempty rows\n'});
  assert.equal(callCollector(invalidHeaders).interfaces,null);
  const validEmpty=await fixture(t,{netdev:devHeader+devRow('lo'),interfaces:{}});
  assert.deepEqual(callCollector(validEmpty).interfaces,[]);
});

test('requires a valid boot UUID and reports unavailable uptime without faking a value',async t=>{
  const invalid=await fixture(t,{boot:'unknown\n'});
  const result=spawnSync(python,['-I','-c',`import runpy;runpy.run_path(${JSON.stringify(invalid.script)})["collect"](${JSON.stringify(invalid.proc)},${JSON.stringify(invalid.sys)})`],{encoding:'utf8'});
  assert.notEqual(result.status,0);
  const noClock=await fixture(t);
  assert.equal(callCollector(noClock,'-1').uptimeNs,null);
  if (process.platform !== 'linux') {
    assert.equal(callCollector(noClock,'None').uptimeNs,null);
  } else {
    assert.match(callCollector(noClock,'None').uptimeNs,/^\d+$/);
  }
});

test('projects only versioned observer counters from an owned bounded no-follow file',async t=>{
  const sample=await fixture(t,{observer:observerData()});
  const result=callCollector(sample);
  assert.deepEqual(result.observerSnapshot,{
    version:1,
    pid:'1234',
    invocation_id:'a'.repeat(32),
    sample_boottime_ns:'123456700',
    kernel_received_records:'100',
    broker_validated_records:'98',
    broker_rejected_records:'1',
    broker_queue_drops:'0',
    local_egress_failures:'2',
    mesh_egress_drops:'3',
    kernel_drops_lower_bound:'4',
    kernel_drop_accounting:'lower_bound_until_shutdown',
  });
  assert.ok(result.uptimeNs > result.observerSnapshot.sample_boottime_ns);
});

test('observer snapshot rejects duplicate keys, invalid versions/counters, unsafe modes and oversized files',async t=>{
  const duplicate=await fixture(t,{observer:'{"version":1,"version":1}'});
  assert.equal(callCollector(duplicate).observerSnapshot,null);
  const unsupported=await fixture(t,{observer:observerData({version:2})});
  assert.equal(callCollector(unsupported).observerSnapshot,null);
  const overflow=await fixture(t,{observer:observerData({mesh_egress_drops:'18446744073709551616'})});
  assert.equal(callCollector(overflow).observerSnapshot,null);
  const malformed=await fixture(t,{observer:observerData({invocation_id:'secret'})});
  assert.equal(callCollector(malformed).observerSnapshot,null);
  const worldWritable=await fixture(t,{observer:observerData(),observerFileMode:0o666});
  assert.equal(callCollector(worldWritable).observerSnapshot,null);
  const groupWritable=await fixture(t,{observer:observerData(),observerDirMode:0o770});
  assert.equal(callCollector(groupWritable).observerSnapshot,null);
  const oversized=await fixture(t,{observer:'x'.repeat(4097)});
  assert.equal(callCollector(oversized).observerSnapshot,null);
  const ignored=await fixture(t,{observer:observerData({source:'private path /run/secrets/key'})});
  const result=callCollector(ignored);
  assert.ok(result.observerSnapshot);
  assert.doesNotMatch(JSON.stringify(result.observerSnapshot),/private path|secrets|source/);
});

test('Linux collector can open the named snapshot without directory read permission', {
  skip: process.platform !== 'linux' || process.getuid?.() === 0,
}, async t => {
  const sample = await fixture(t, { observer: observerData() });
  const directory = join(sample.run, 'kargus-obs-metrics');
  await chmod(directory, 0o111);
  try {
    await assert.rejects(readdir(directory), { code: 'EACCES' });
    assert.equal(callCollector(sample).observerSnapshot?.kernel_received_records, '100');
  } finally {
    await chmod(directory, 0o750);
  }
});

test('observer snapshot refuses symlinked metric files and directories',async t=>{
  const fileLink=await fixture(t,{observer:observerData()});
  const metrics=join(fileLink.run,'kargus-obs-metrics');
  await rm(join(metrics,'display-metrics.json'));
  await writeFile(join(fileLink.run,'outside.json'),JSON.stringify(observerData()));
  await symlink('../outside.json',join(metrics,'display-metrics.json'));
  assert.equal(callCollector(fileLink).observerSnapshot,null);

  const directoryLink=await fixture(t,{observer:observerData()});
  await rename(join(directoryLink.run,'kargus-obs-metrics'),join(directoryLink.run,'actual-metrics'));
  await symlink('actual-metrics',join(directoryLink.run,'kargus-obs-metrics'));
  assert.equal(callCollector(directoryLink).observerSnapshot,null);
});

test('missing observer file leaves other counters available',async t=>{
  const sample=await fixture(t,{observer:null});
  const result=callCollector(sample);
  assert.equal(result.observerSnapshot,null);
  assert.notEqual(result.cpu,null);
  assert.notEqual(result.memory,null);
});

test('real helper JSON feeds the guest projector and preserves the matching observer sample',async t=>{
  const sample=await fixture(t,{observer:observerData()});
  const raw=JSON.stringify(callCollector(sample));
  const observerUnit={pid:'1234',invocation:'a'.repeat(32)};
  const projection=projectGuestMetrics(raw,observerUnit,1000,1100);
  assert.deepEqual(projection.hostCounters,{
    boot:bootHash,uptimeNs:'123456789',
    cpu:{busyTicks:'18',totalTicks:'94',idleTicks:'70',iowaitTicks:'5'},
    memory:{totalKiB:'4096',availableKiB:'2048'},
    interfaces:[{name:'eth0',index:2,rxBytes:'100',txBytes:'200',rxDrops:'3',txDrops:'4'}],
  });
  assert.ok(projection.observer);
  assert.deepEqual(projection.observer.counters,Object.fromEntries(
    ['kernel_received_records','broker_validated_records','broker_rejected_records',
      'broker_queue_drops','local_egress_failures','mesh_egress_drops','kernel_drops_lower_bound'].map(key=>[key,observerData()[key]])));
});

test('mesh receipt snapshots bind to the running invocation and expire each digest independently',async t=>{
  const sample=await fixture(t);
  const local=callCollector(sample);
  const meshUnit={pid:'1234',invocation:'b'.repeat(32)};
  const frame='a'.repeat(64);
  const source={
    version:1,pid:meshUnit.pid,invocation_id:meshUnit.invocation,sample_boottime_ns:'120000000',
    rows:[
      {stage:'peer_ack',frame_blake3:frame,observed_boottime_ns:'100000000'},
      {stage:'mesh_custody',frame_blake3:frame,observed_boottime_ns:'90000000'},
      {stage:'assessor_receipt',frame_blake3:frame,observed_boottime_ns:'110000000'},
    ],
  };
  const dir=join(sample.run,'kargus-mesh-display');
  const path=join(dir,'display-receipts.json');
  await mkdir(dir,{mode:0o711});
  await writeFile(path,JSON.stringify(source),{mode:0o644});
  const read=()=>{
    const code=`import json,runpy;m=runpy.run_path(${JSON.stringify(sample.script)});print(json.dumps(m["mesh_receipt_snapshot"](${JSON.stringify(sample.run)},${process.getuid()},${process.getuid()},m["ReadBudget"]())))`;
    const result=spawnSync(python,['-I','-c',code],{encoding:'utf8',timeout:5000});
    assert.equal(result.status,0,result.stderr);
    return JSON.parse(result.stdout);
  };
  assert.deepEqual(read(),source);
  const project=(unit=meshUnit)=>projectGuestMetrics(JSON.stringify({...local,meshReceiptSnapshot:read()}),null,1000,1000,unit);
  const projected=project();
  const labels=liveReceiptRows(projected.meshReceipts);
  assert.match(labels,/Peer ACK recorded/);
  assert.match(labels,/Durable mesh custody/);
  assert.match(labels,/Assessor custody receipt/);
  assert.equal(projected.meshReceipts.rows.length,3);
  const partial=expireMeshReceipts(projected,projected.meshReceipts.rows[1].expiresAt);
  assert.deepEqual(partial.meshReceipts.rows.map(row=>row.stage),['peer_ack','assessor_receipt']);
  assert.equal(expireMeshReceipts(projected,projected.meshReceipts.expiresAt).meshReceipts,undefined);
  assert.equal(project({...meshUnit,invocation:'c'.repeat(32)}).meshReceipts,undefined);
  assert.equal(project({...meshUnit,pid:'1235'}).meshReceipts,undefined);
  await writeFile(path,JSON.stringify({...source,rows:[...source.rows,source.rows[0]]}));
  assert.equal(read(),null);
  await writeFile(path,JSON.stringify({...source,rows:[{...source.rows[0],payload:'private'}]}));
  assert.equal(read(),null);
  await rename(path,join(dir,'actual.json'));
  await symlink('actual.json',path);
  assert.equal(read(),null);
});

test('fixed command reads real Linux sources when the host exposes procfs', {skip:process.platform!=='linux'},()=>{
  const code=`import json,runpy;print(json.dumps(runpy.run_path(${JSON.stringify(new URL(source).pathname)})["collect"]()))`;
  const result=spawnSync(python,['-I','-c',code],{encoding:'utf8',timeout:5000});
  assert.equal(result.status,0,result.stderr);
  const reading=JSON.parse(result.stdout);
  assert.match(reading.boot,/^[0-9a-f]{64}$/);
  assert.match(reading.uptimeNs,/^\d+$/);
});


test('guest collector identifies fixed socket entries and contains symlink traversal', async t=>{
  const sample=await fixture(t);
  // Keep the bind path below the AF_UNIX pathname size on Darwin and Linux.
  const run=await mkdtemp('/tmp/kg-sockets-');
  t.after(()=>rm(run,{recursive:true,force:true}));
  const socketPath=join(run,'kargus-assess/obs.sock');
  await mkdir(join(run,'kargus-assess'));
  await mkdir(join(run,'kargus'));
  const bind=spawnSync(python,['-I','-c',
    'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.close()',socketPath],
    {encoding:'utf8',timeout:5000});
  assert.equal(bind.status,0,bind.stderr);
  await symlink(socketPath,join(run,'kargus-assess/mesh.sock'));
  await writeFile(join(run,'kargus/kargus-auth.sock'),'SECRET_CANARY');
  sample.run=run;
  const reading=callCollector(sample).localSockets;
  assert.deepEqual(reading,{
    'observer-ingress':'socket',
    'peer-assessor-ingress':'unexpected-type',
    'observer-mesh-ingress':'missing',
    'authority-ingress':'unexpected-type',
    'target-ingress':'missing',
  });
  assert.doesNotMatch(JSON.stringify(reading),/SECRET_CANARY|kargus-assess|\.sock/);
  await rename(join(run,'kargus-assess'),join(run,'other'));
  await symlink(join(run,'other'),join(run,'kargus-assess'));
  const after=callCollector(sample).localSockets;
  assert.equal(after['observer-ingress'],'unavailable');
  assert.equal(after['peer-assessor-ingress'],'unavailable');
  assert.equal(after['authority-ingress'],'unexpected-type');
  assert.equal(after['target-ingress'],'missing');
});
