import { MAX_INSPECTION_RESPONSE_BYTES, units, nativeUnit, loadStates, activeStates, subStates, results, validEndpointReadings } from '../src/inspection-contract.js';
import { meshReceiptStages, observerCounters, unsignedCounter, validHostCounters, validMeshReceipts, validObserver } from '../src/telemetry-contract.js';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const exec = promisify(execFile);

export function encodeInspectionResponse(sample){
  const body=JSON.stringify(sample);
  if(Buffer.byteLength(body)<=MAX_INSPECTION_RESPONSE_BYTES)return body;
  const {version,source,guest,checkedAt}=sample;
  return JSON.stringify({version,source,guest,checkedAt,status:'unavailable',lifecycle:'unknown',reason:'resource-limited',services:[]});
}
const repo = fileURLToPath(new URL('../../../', import.meta.url));
const guest = 'kargus-demo';
const telemetryScript = readFileSync(new URL('./guest-telemetry.py', import.meta.url),'utf8');
const properties = 'Id,InvocationID,LoadState,ActiveState,SubState,Result,MainPID,NRestarts,MemoryCurrent,CPUUsageNSec';

function counter(value) {
  // systemd prints [not set] or UINT64_MAX when accounting is unavailable.
  return /^[0-9]{1,20}$/.test(value ?? '') && BigInt(value) < 18446744073709551615n ? value : null;
}

function serviceInventory(stdout) {
  let observerUnit=null;
  let meshUnit=null;
  const seen = new Set();
  const readings = [];
  for (const block of stdout.trim().split(/\r?\n\s*\r?\n/)) {
    if (!block) continue;
    const props = new Map();
    for (const line of block.split(/\r?\n/)) {
      const separator = line.indexOf('=');
      if (separator < 1 || props.has(line.slice(0, separator))) throw new Error('invalid service output');
      props.set(line.slice(0, separator), line.slice(separator + 1));
    }
    const id = props.get('Id');
    if (!id || id.length > 128 || (!units.includes(id) && !nativeUnit.test(id))) continue;
    if (seen.has(id) || readings.length >= 128) throw new Error('invalid service inventory');
    seen.add(id);
    const load = props.get('LoadState');
    const active = props.get('ActiveState');
    if (!loadStates.includes(load)) throw new Error('invalid load state');
    const installed = load !== 'not-found';
    const pid = counter(props.get('MainPID'));
    if ((id==='kargus-obs.service' || id==='kargus-mesh.service') &&
        load==='loaded' && active==='active' && props.get('SubState')==='running' &&
        pid !== null && BigInt(pid)>0n && BigInt(pid)<=2147483647n && /^[0-9a-f]{32}$/.test(props.get('InvocationID') ?? '')) {
      const witness={pid,invocation:props.get('InvocationID')};
      if(id==='kargus-obs.service')observerUnit=witness;
      else meshUnit=witness;
    }
    readings.push({
      id, load, active: installed && activeStates.includes(active) ? active : null,
      sub: installed && subStates.includes(props.get('SubState')) ? props.get('SubState') : null,
      result: installed && results.includes(props.get('Result')) ? props.get('Result') : null,
      pid: installed && pid !== null && BigInt(pid) > 0n && BigInt(pid) <= 2147483647n ? pid : null,
      restarts: installed ? counter(props.get('NRestarts')) : null,
      memoryBytes: installed ? counter(props.get('MemoryCurrent')) : null,
      cpuNanoseconds: installed ? counter(props.get('CPUUsageNSec')) : null,
    });
  }
  if (units.some(id => !seen.has(id))) throw new Error('incomplete fixed service inventory');
  return {services:readings.sort((a, b) => a.id.localeCompare(b.id)),observerUnit,meshUnit};
}

export function serviceReadings(stdout) {
  return serviceInventory(stdout).services;
}

function projectMeshReceipts(record, unit, uptimeNs, startedAt, checkedAt) {
  if (!record || !unit || record.version!==1 || record.pid!==unit.pid ||
      record.invocation_id!==unit.invocation || !unsignedCounter(record.sample_boottime_ns) ||
      !Array.isArray(record.rows) || record.rows.length>16 || startedAt>checkedAt) return;
  const sinceBoot=BigInt(uptimeNs);
  const taken=BigInt(record.sample_boottime_ns);
  const expiry=ns=>startedAt+30_000-Number((sinceBoot-ns+999_999n)/1_000_000n);
  if (taken===0n || taken>sinceBoot || expiry(taken)<=checkedAt) return;
  const rows=[];
  const seen=new Set();
  for (const row of record.rows) {
    if (!meshReceiptStages.includes(row?.stage) || typeof row.frame_blake3!=='string' ||
        !/^[a-f0-9]{64}$/.test(row.frame_blake3) || !unsignedCounter(row.observed_boottime_ns)) return;
    const observed=BigInt(row.observed_boottime_ns);
    const key=row.stage+':'+row.frame_blake3;
    if (observed===0n || observed>taken || taken-observed>=30_000_000_000n || seen.has(key)) return;
    seen.add(key);
    const expiresAt=expiry(observed);
    if(expiresAt>checkedAt)rows.push({stage:row.stage,frame:row.frame_blake3,expiresAt});
  }
  const projected={pid:record.pid,sampleNs:record.sample_boottime_ns,expiresAt:expiry(taken),rows};
  return validMeshReceipts(projected,checkedAt) ? projected : undefined;
}

export function projectGuestMetrics(raw, observerUnit, startedAt, checkedAt, meshUnit) {
  if (typeof raw!=='string' || raw.length>64*1024) return {};
  let sample;
  try { sample=JSON.parse(raw); } catch { return {}; }
  if (!sample || typeof sample!=='object') return {};
  const {boot,uptimeNs,cpu,memory,interfaces,observerSnapshot,localSockets,meshReceiptSnapshot}=sample;
  const hostCounters={boot,uptimeNs,cpu,memory,interfaces};
  const projection=validEndpointReadings(localSockets) ? {localSockets} : {};
  if (!validHostCounters(hostCounters)) return projection;
  projection.hostCounters=hostCounters;
  const meshReceipts=projectMeshReceipts(meshReceiptSnapshot,meshUnit,uptimeNs,startedAt,checkedAt);
  if(meshReceipts)projection.meshReceipts=meshReceipts;
  const record=observerSnapshot;
  if (!record || !observerUnit || record.version!==1 || record.pid!==observerUnit.pid ||
      record.invocation_id!==observerUnit.invocation || record.kernel_drop_accounting!=='lower_bound_until_shutdown' ||
      !unsignedCounter(record.sample_boottime_ns)) return projection;
  const age=BigInt(uptimeNs)-BigInt(record.sample_boottime_ns);
  if(age<0n || age>=30_000_000_000n || startedAt>checkedAt) return projection;
  const counters=Object.fromEntries(observerCounters.map(key=>[key,record[key]]));
  const observer={pid:record.pid,sampleNs:record.sample_boottime_ns,generation:createHash('sha256').update(boot+':'+observerUnit.invocation).digest('hex'),
    expiresAt:startedAt+30_000-Number((age+999_999n)/1_000_000n),counters};
  if(validObserver(observer,checkedAt)) projection.observer=observer;
  return projection;
}

async function lima(args) {
  const { stdout } = await exec('limactl', args, {
    cwd: repo,
    env: { ...process.env, LIMA_HOME: repo + '.lima', LC_ALL: 'C' },
    timeout: 5000, killSignal: 'SIGKILL', maxBuffer: 128 * 1024,
  });
  return stdout;
}

export function inspectionReader(read = lima, now = Date.now) {
  let inFlight;
  let previous;
  async function collect() {
    let lifecycle = 'unknown';
    const reading = (status, reason, services = []) => ({
      version: 1, source: 'lima-systemd', guest, checkedAt: new Date(now()).toISOString(),
      status, lifecycle, reason, services,
    });
    try {
      const inventory = (await read(['list', '--json'])).trim();
      const entries = inventory ? inventory.split(/\r?\n/).map(line => JSON.parse(line)) : [];
      const matches = entries.filter(entry => entry?.name === guest);
      if (!matches.length) return reading('unavailable', 'guest-absent');
      if (matches.length !== 1) return reading('unavailable', 'inventory-unavailable');
      switch (matches[0].status) {
        case 'Stopped':
          lifecycle = 'stopped';
          return reading('offline', 'guest-stopped');
        case 'Running':
          lifecycle = 'running';
          break;
        default:
          return reading('unavailable', 'guest-state-unavailable');
      }
    } catch {
      return reading('unavailable', 'inventory-unavailable');
    }
    const shell = ['shell', '--workdir=/tmp', guest, '--'];
    const startedAt = now();
    const [systemd, modules, metrics] = await Promise.allSettled([
      read([...shell, '/usr/bin/systemctl', 'show', '--no-pager', '--all', '--property=' + properties, ...units, 'kargus-d04-*.service']),
      read([...shell, '/usr/bin/cat', '/sys/kernel/security/lsm']),
      read([...shell, '/usr/bin/python3', '-I', '-c', telemetryScript]),
    ]);
    // Publish only membership of the BPF LSM in a complete kernel list.
    const list = modules.status === 'fulfilled' ? modules.value.trim() : '';
    const bpfLsm = list.length <= 512 && /^[a-z0-9_-]+(?:,[a-z0-9_-]+)*$/.test(list)
      ? list.split(',').includes('bpf') : null;
    let inventory;
    if (systemd.status === 'fulfilled') {
      try { inventory=serviceInventory(systemd.value); } catch { /* Independent kernel readings can still be used. */ }
    }
    const result=inventory ? reading('sampled', null, inventory.services) : reading('unavailable', 'services-unavailable');
    const metricsView=metrics.status==='fulfilled' ? projectGuestMetrics(metrics.value,inventory?.observerUnit,startedAt,Date.parse(result.checkedAt),inventory?.meshUnit) : {};
    return {...result,bpfLsm,...metricsView};
  }
  return async () => {
    if (inFlight) return inFlight;
    const age = previous ? now() - Date.parse(previous.checkedAt) : Infinity;
    if (age >= 0 && age < 2000) return previous;
    inFlight = collect();
    try {
      previous = await inFlight;
      return previous;
    } finally {
      inFlight = undefined;
    }
  };
}
