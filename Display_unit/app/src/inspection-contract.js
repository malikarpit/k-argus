import { expireMeshReceipts, validHostCounters, validMeshReceipts, validObserver } from './telemetry-contract.js';
export const MAX_INSPECTION_RESPONSE_BYTES = 64 * 1024;

const inspectionFields = ['version','source','guest','checkedAt','status','lifecycle','reason','services',
  'bpfLsm','localSockets','hostCounters','observer','meshReceipts'];
const serviceFields = ['id','load','active','sub','result','pid','restarts','memoryBytes','cpuNanoseconds'];
const allowedFields = (value, names) => value && typeof value==='object' && !Array.isArray(value) &&
  Object.keys(value).every(name=>names.includes(name));

async function readInspectionResponse(response) {
  const reader=response.body?.getReader();
  if(!reader)throw new Error('inspection response has no body');
  const decoder=new TextDecoder('utf-8',{fatal:true});
  let size=0, text='';
  try{
    if(Number(response.headers.get('content-length'))>MAX_INSPECTION_RESPONSE_BYTES)throw new Error('inspection response exceeds byte limit');
    for(;;){
      const {value,done}=await reader.read();
      if(done)break;
      size+=value.byteLength;
      if(size>MAX_INSPECTION_RESPONSE_BYTES)throw new Error('inspection response exceeds byte limit');
      text+=decoder.decode(value,{stream:true});
    }
    return JSON.parse(text+decoder.decode());
  }catch(error){
    await reader.cancel().catch(()=>{});
    throw error;
  }finally{
    reader.releaseLock();
  }
}
export { readInspectionResponse };

export function orderedInspection(sample, previous) {
  if(previous && sample.source===previous.source && sample.guest===previous.guest && sample.checkedAt<previous.checkedAt){
    return {status:'unavailable',reason:'out-of-order-snapshot',checkedAt:previous.checkedAt};
  }
  return sample;
}

export function inspectionSourceBoundary(previous,next) {
  if(!previous?.hostCounters || !next?.hostCounters || previous.guest!==next.guest || previous.source!==next.source)return null;
  if(previous.hostCounters.boot!==next.hostCounters.boot)return 'Guest boot identity changed';
  if(previous.observer && next.observer && previous.observer.generation!==next.observer.generation)return 'Observer generation changed';
  return null;
}
export const units = [
  'kargus-loader', 'kargus-obs', 'kargus-assess', 'kargus-mesh', 'kargus-auth', 'kargus-pep',
  'kargus-demo-obs', 'kargus-demo-assess', 'kargus-demo-auth', 'kargus-demo-pep',
  'kargus-demo-proof-pep', 'kargus-demo-api', 'kargus-demo-worker', 'kargus-demo-store',
].map(name => name + '.service');
export const nativeUnit = /^kargus-d04-[a-zA-Z0-9_-]+-(?:obs|assess|mesh|auth|pep|work)-g[1-9][0-9]*\.service$/;
export const loadStates = ['loaded', 'not-found', 'masked', 'error', 'bad-setting', 'stub', 'merged'];
export const activeStates = ['active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'maintenance', 'refreshing'];
export const subStates = ['running', 'dead', 'exited', 'failed', 'start', 'start-pre', 'start-post', 'stop',
  'stop-sigterm', 'stop-sigkill', 'stop-post', 'final-sigterm', 'final-sigkill', 'auto-restart', 'reload'];
export const results = ['success', 'resources', 'timeout', 'exit-code', 'signal', 'core-dump', 'watchdog',
  'start-limit-hit', 'oom-kill', 'protocol', 'exec-condition', 'condition', 'assert', 'dependency'];

// Shipped service declarations. A matching pathname does not identify its owner.
export const inspectionEndpoints = [
  {id:'observer-ingress', path:'/run/kargus-assess/obs.sock', service:'kargus-assess', purpose:'Observer → assessor', zone:'Zone 2'},
  {id:'peer-assessor-ingress', path:'/run/kargus-assess/mesh.sock', service:'kargus-assess', purpose:'Mesh → assessor', zone:'Zone 2'},
  {id:'observer-mesh-ingress', path:'/run/kargus/mesh-ingress.sock', service:'kargus-mesh', purpose:'Observer → mesh', zone:'Zone 1'},
  {id:'authority-ingress', path:'/run/kargus/kargus-auth.sock', service:'kargus-auth', purpose:'Authority RPC', zone:'Zone 3'},
  {id:'target-ingress', path:'/run/kargus/kargus-pep.sock', service:'kargus-pep', purpose:'Target admission RPC', zone:'Zone 3'},
];
const endpointStates = ['socket','missing','unexpected-type','unavailable'];
export function validEndpointReadings(rows) {
  return rows !== null && typeof rows === 'object' && !Array.isArray(rows) &&
    Object.keys(rows).length === inspectionEndpoints.length &&
    inspectionEndpoints.every(({id}) => Object.hasOwn(rows,id) && endpointStates.includes(rows[id]));
}

const unavailableLifecycle = {
  'guest-absent':'unknown', 'guest-state-unavailable':'unknown',
  'inventory-unavailable':'unknown', 'services-unavailable':'running', 'resource-limited':'unknown',
};

function validService(row) {
  if (!allowedFields(row,serviceFields) || typeof row.id !== 'string' || row.id.length > 128 ||
      !(units.includes(row.id) || nativeUnit.test(row.id)) || !loadStates.includes(row.load)) return false;
  for (const [key, allowed] of [['active',activeStates],['sub',subStates],['result',results]]) {
    if (row[key] !== null && !allowed.includes(row[key])) return false;
  }
  for (const key of ['pid','restarts','memoryBytes','cpuNanoseconds']) {
    const value = row[key];
    if (value === null) continue;
    if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]{0,19})$/.test(value) ||
        BigInt(value) >= 18446744073709551615n) return false;
    if (key === 'pid' && (BigInt(value) === 0n || BigInt(value) > 2147483647n)) return false;
  }
  return row.load !== 'not-found' ||
    ['active','sub','result','pid','restarts','memoryBytes','cpuNanoseconds'].every(key => row[key] === null);
}

// Validate the complete source envelope before a view can publish any current facts.
export function currentInspection(sample, now) {
  const reject = () => { throw new Error('invalid inspection response'); };
  if (!allowedFields(sample,inspectionFields) || sample.version !== 1 || sample.source !== 'lima-systemd' || sample.guest !== 'kargus-demo' ||
      typeof sample.checkedAt !== 'string' || !Array.isArray(sample.services)) reject();
  if (sample.bpfLsm != null && (typeof sample.bpfLsm !== 'boolean' || sample.lifecycle !== 'running')) reject();
  const time = Date.parse(sample.checkedAt);
  if (!Number.isFinite(time) || new Date(time).toISOString() !== sample.checkedAt || time > now) reject();
  const rows = sample.services;
  if (sample.status === 'sampled') {
    if (sample.lifecycle !== 'running' || sample.reason !== null || rows.length > 128 || !rows.every(validService)) reject();
    const ids = new Set(rows.map(row => row.id));
    if (ids.size !== rows.length || !units.every(id => ids.has(id))) reject();
  } else {
    const expected = sample.status === 'offline' && sample.reason === 'guest-stopped' ? 'stopped'
      : sample.status === 'unavailable' && Object.hasOwn(unavailableLifecycle,sample.reason)
        ? unavailableLifecycle[sample.reason] : null;
    if (expected === null || sample.lifecycle !== expected || rows.length) reject();
  }
  if (sample.localSockets !== undefined && (sample.lifecycle!=='running' || !validEndpointReadings(sample.localSockets))) reject();
  if (sample.hostCounters !== undefined && (sample.lifecycle!=='running' || !validHostCounters(sample.hostCounters))) reject();
  if (sample.observer !== undefined) {
    const unit=rows.find(row=>row.id==='kargus-obs.service');
    if (!sample.hostCounters || !validObserver(sample.observer,time) || BigInt(sample.observer.sampleNs)>BigInt(sample.hostCounters.uptimeNs) || unit?.pid!==sample.observer.pid ||
        unit.load!=='loaded' || unit.active!=='active' || unit.sub!=='running') reject();
  }
  if (sample.meshReceipts !== undefined) {
    const unit=rows.find(row=>row.id==='kargus-mesh.service');
    if (!sample.hostCounters || !validMeshReceipts(sample.meshReceipts,time) ||
        BigInt(sample.meshReceipts.sampleNs)>BigInt(sample.hostCounters.uptimeNs) || unit?.pid!==sample.meshReceipts.pid ||
        unit.load!=='loaded' || unit.active!=='active' || unit.sub!=='running') reject();
  }
  if (now-time>=30_000) return {status:'stale', reason:'stale', checkedAt:sample.checkedAt};
  sample=expireMeshReceipts(sample,now);
  if (sample.observer && now>=sample.observer.expiresAt) {
    const {observer,...remaining}=sample;
    return remaining;
  }
  return sample;
}
