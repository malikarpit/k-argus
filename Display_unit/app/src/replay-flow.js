import { FIXTURE, TRACE } from './fixtures.js';

export const replayLanes = [
  ['observation', 'Kernel observation'],
  ['evidence', 'Evidence & relay'],
  ['assessment', 'Assessment'],
  ['authority', 'Authority & admission'],
  ['effect', 'Commit & effect'],
];

export const replayBoundaries = [
  { id: 'kernel-broker', label: '1. Kernel -> broker', rule: 'Zone 0 -> Zone 1 observation boundary; attempt recorded before remote receipt.' },
  { id: 'broker-assess-sender', label: '2. Broker -> assessment / sender', rule: 'Zone 1 -> Zone 2 assessment & mesh egress; same local DSSE evidence feeds both.' },
  { id: 'peer-relay-assessor', label: '3. Peer sender -> receiver -> assessor', rule: 'Zone 1 mesh transport (1 envelope, 2 deliveries); RemoteObservationOnly confers no authority.' },
  { id: 'assess-auth-pep', label: '4. Assessment -> authorization -> target PEP', rule: 'Zone 2 -> Zone 3A -> Zone 3E; target PEP revalidates independently and veto leaves zero commit/effect.' },
  { id: 'target-witness-audit', label: '5. Target / witness -> audit', rule: 'Zone 3E/Zone 0 -> independent witness & local audit; absent witness leaves physical effect unknown.' },
];

const records = {
  observed: ['observation', 'Connect attempt', 'Kernel LSM', 'Observation broker', null, 'bpf_lsm_socket_connect · attempt record', 'Observation', ['Zone 0', 'Zone 1'], 'kernel-broker', 'Syscall observation', 'record', 'Verified in fixture'],
  sealed: ['evidence', 'Sealed evidence', 'Observation broker', 'Assessment engine · mesh sender', 0, 'Normalized observation · DSSE envelope', 'Evidence envelope', ['Zone 1', 'Zone 2 (assessment) · Zone 1 (mesh)'], 'broker-assess-sender', 'DSSE evidence object', 'envelope', 'Verified in fixture'],
  'relay-1': ['evidence', 'Relay 1', null, null, 1, 'Signed DSSE envelope · hop 1 delivery', 'Envelope delivery', ['Zone 1', 'Zone 1'], 'peer-relay-assessor', 'Signed evidence frame', 'delivery', 'Verified in fixture'],
  'relay-2': ['evidence', 'Relay 2', null, null, 2, 'Same DSSE envelope · hop 2 delivery · remote observation only', 'Envelope delivery', ['Zone 1', 'Zone 1'], 'peer-relay-assessor', 'Signed evidence frame', 'delivery', 'Verified in fixture'],
  proposal: ['assessment', 'Action proposal', 'Assessment engine', 'Authorization service', 1, 'Local evidence reference · proposed E2 action', 'Assessment proposal', ['Zone 2', 'Zone 3A'], 'assess-auth-pep', 'Assessment proposal', 'proposal', 'Verified in fixture'],
  capability: ['authority', 'Capability grant', 'Authorization service', 'Target PEP', 4, 'Scoped E2 capability metadata · 30 s lease', 'Scoped grant', ['Zone 3A', 'Zone 3E'], 'assess-auth-pep', 'Scoped E2 capability', 'grant', 'Verified in fixture'],
  admission: ['authority', 'Admission decision', 'Target PEP', 'Local audit', 5, 'Signature, target, freshness and local safety verdict', 'Target-local verdict', ['Zone 3E', null], 'assess-auth-pep', 'Admission verdict', 'verdict', 'Verified in fixture'],
  commit: ['effect', 'Policy commit', 'Target PEP', 'Kernel policy map', 6, 'Kernel policy update and separate commit receipt', 'Kernel commit', ['Zone 3E', 'Zone 0'], 'target-witness-audit', 'Kernel policy commit', 'commit', 'Verified in fixture'],
  effect: ['effect', 'Effect observation', 'Independent effect observer', 'Local audit', 7, 'Independent enforcement effect receipt', 'Independent witness', [null, null], 'target-witness-audit', 'Effect witness receipt', 'witness', 'Verified in fixture'],
};

export function replayRecord(index, path) {
  const event = TRACE[index];
  if (!event || (event.admittedOnly && path !== 'admitted')) return null;
  const [lane, title, producer, consumer, parent, fields, relation, zones, boundary, payloadType, unit, joinQuality] = records[event.id];
  const [from, to] = event.transport ?? [producer, consumer];
  return {
    index, event, lane, from, to, parent, fields, relation, zones, boundary, payloadType, unit, joinQuality,
    key: FIXTURE.id + '/' + event.id,
    kind: event.id === 'admission' && path === 'veto' ? 'Admission veto' : title,
    envelope: lane === 'evidence' ? FIXTURE.id + '/O2' : null,
    count: 1,
    wireBytes: null,
    joinStatus: event.joinStatus || 'verified',
  };
}

export function replayClockDomain(events = TRACE) {
  const times = events.map(e => Date.parse(e?.time)).filter(Number.isFinite);
  if (times.length < 2) return { comparable: false, reason: 'Comparable clock stamps unavailable', bound: FIXTURE.clockBound };
  const minMs = Math.min(...times);
  const maxMs = Math.max(...times);
  if (maxMs <= minMs) return { comparable: false, reason: 'Zero elapsed clock span across events', bound: FIXTURE.clockBound };
  return {
    comparable: true,
    domain: 'fixture-utc',
    minMs,
    maxMs,
    spanSec: (maxMs - minMs) / 1000,
    bound: FIXTURE.clockBound,
  };
}

export function replayEndpoints(record) {
  return record.event.transport
    ? [`${record.from} · Mesh sender`, `${record.to} · Mesh receiver`]
    : [record.from, record.to];
}

export function replayRecords(state) {
  return TRACE.slice(0, state.traceStep + 1).map((_, index) => replayRecord(index, state.path)).filter(Boolean);
}

export function replayNodeTransfers(state, node) {
  return replayRecords(state).flatMap(record => {
    const { event, from, to } = record;
    if (!event.transport) return event.node === node ? [{ ...record, direction: 'Local' }] : [];
    if (from !== node && to !== node) return [];
    return [{ ...record, direction: from === node ? 'Out' : 'In' }];
  });
}

export function replayElapsed(from, to) {
  return (Date.parse(to.event.time) - Date.parse(from.event.time)) / 1000;
}
