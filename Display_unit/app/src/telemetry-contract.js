// Guest kernel counters use decimal strings so the browser retains unsigned 64-bit precision.
export const observerCounters = ['kernel_received_records','broker_validated_records','broker_rejected_records',
  'broker_queue_drops','local_egress_failures','mesh_egress_drops','kernel_drops_lower_bound'];

export const MAX_UINT64 = 18446744073709551615n;

export function unsignedCounter(value) {
  return typeof value === 'string' && /^(?:0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= MAX_UINT64;
}

export function parseUnsigned64(value, { allowSafeNumber = false } = {}) {
  if (typeof value === 'bigint') return value >= 0n && value <= MAX_UINT64 ? value : null;
  if (unsignedCounter(value)) return BigInt(value);
  if (allowSafeNumber && typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  return null;
}

export function formatBigIntCount(value) {
  const parsed = parseUnsigned64(value, { allowSafeNumber: true });
  return parsed === null ? 'Unavailable' : parsed.toLocaleString('en-US');
}

export function formatNsAsMs(nsValue, decimals = 3, { trimTrailingZeros = false } = {}) {
  const ns = parseUnsigned64(nsValue, { allowSafeNumber: true });
  if (ns === null) return null;
  const clamped = Math.max(0, Math.min(6, Number(decimals) || 0));
  if (clamped === 0) {
    const rounded = (ns + 500_000n) / 1_000_000n;
    return rounded.toString();
  }
  const scale = 10n ** BigInt(6 - clamped);
  const half = scale / 2n;
  const scaled = (ns + half) / scale;
  const factor = 10n ** BigInt(clamped);
  const whole = scaled / factor;
  let frac = (scaled % factor).toString().padStart(clamped, '0');
  if (trimTrailingZeros) {
    frac = frac.replace(/0+$/, '');
  }
  return frac ? `${whole.toString()}.${frac}` : whole.toString();
}

function fields(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value,key));
}

function counters(value, keys) {
  return fields(value,keys) && keys.every(key => unsignedCounter(value[key]));
}

function validCpu(value) {
  if (!counters(value,['busyTicks','totalTicks','idleTicks','iowaitTicks'])) return false;
  const accounted = BigInt(value.busyTicks) + BigInt(value.idleTicks) + BigInt(value.iowaitTicks);
  return BigInt(value.totalTicks) > 0n && accounted <= BigInt(value.totalTicks);
}

function validMemory(value) {
  return counters(value,['totalKiB','availableKiB']) && BigInt(value.totalKiB) > 0n &&
    BigInt(value.availableKiB) <= BigInt(value.totalKiB);
}

function validInterfaces(rows) {
  if (!Array.isArray(rows) || rows.length > 64) return false;
  const measurements = ['rxBytes','txBytes','rxDrops','txDrops'];
  return rows.every(row => fields(row,['name','index',...measurements]) && typeof row.name === 'string' &&
    /^[a-zA-Z0-9_.-]{1,15}$/.test(row.name) && !['lo','.','..'].includes(row.name) &&
    Number.isInteger(row.index) && row.index > 0 && row.index <= 2147483647 &&
    measurements.every(key => unsignedCounter(row[key]))) &&
    new Set(rows.map(row => row.index)).size === rows.length && new Set(rows.map(row => row.name)).size === rows.length;
}

export function validHostCounters(value) {
  return fields(value,['boot','uptimeNs','cpu','memory','interfaces']) && typeof value.boot === 'string' &&
    /^[0-9a-f]{64}$/.test(value.boot) && unsignedCounter(value.uptimeNs) &&
    (value.cpu === null || validCpu(value.cpu)) && (value.memory === null || validMemory(value.memory)) &&
    (value.interfaces === null || validInterfaces(value.interfaces));
}

export function validObserver(value, checkedAt) {
  return fields(value,['pid','generation','sampleNs','expiresAt','counters']) &&
    unsignedCounter(value.pid) && BigInt(value.pid) > 0n && BigInt(value.pid) <= 2147483647n &&
    typeof value.generation === 'string' && /^[a-f0-9]{64}$/.test(value.generation) &&
    unsignedCounter(value.sampleNs) && Number.isSafeInteger(value.expiresAt) && value.expiresAt > checkedAt && value.expiresAt <= checkedAt + 30_000 &&
    counters(value.counters,observerCounters);
}

export const meshReceiptStages = ['peer_ack','mesh_custody','assessor_receipt'];

export function validMeshReceipts(value, checkedAt) {
  if (!fields(value,['pid','sampleNs','expiresAt','rows']) ||
      !unsignedCounter(value.pid) || BigInt(value.pid)===0n || BigInt(value.pid)>2147483647n ||
      !unsignedCounter(value.sampleNs) || BigInt(value.sampleNs)===0n ||
      !Number.isSafeInteger(value.expiresAt) || value.expiresAt<=checkedAt ||
      value.expiresAt>checkedAt+30_000 || !Array.isArray(value.rows) || value.rows.length>16) return false;
  return value.rows.every(row => fields(row,['stage','frame','expiresAt']) &&
    meshReceiptStages.includes(row.stage) && typeof row.frame==='string' && /^[a-f0-9]{64}$/.test(row.frame) &&
    Number.isSafeInteger(row.expiresAt) && row.expiresAt>checkedAt && row.expiresAt<=value.expiresAt) &&
    new Set(value.rows.map(row=>row.stage+':'+row.frame)).size===value.rows.length;
}

export function expireMeshReceipts(sample, now) {
  if (!sample.meshReceipts) return sample;
  const {meshReceipts,...rest}=sample;
  if (now>=meshReceipts.expiresAt) return rest;
  const rows=meshReceipts.rows.filter(row=>now<row.expiresAt);
  return rows.length===meshReceipts.rows.length ? sample : {...rest,meshReceipts:{...meshReceipts,rows}};
}
