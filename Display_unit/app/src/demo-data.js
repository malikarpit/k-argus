export const DEMO_SCENARIO = Object.freeze({
  id: 'DEMO-001',
  title: 'Thumbnail worker recovery',
  capturedAt: '2026-11-18T10:04:02.000Z',
  workload: 'thumbnail-worker',
  target: 'demo-node-07',
  observer: 'demo-node-07',
  assessor: 'demo-node-04',
  relay: 'demo-node-05',
  process: Object.freeze({
    name: 'thumbnail-worker',
    pid: 4317,
    parentPid: 2193,
    parentName: 'queue-manager',
    boot: 'demo-boot-b',
    cgroup: '/demo/thumbnail-worker',
    birthNs: '1044000000',
    mountNamespace: 'demo-mnt-07',
  }),
});

export const DEMO_NODES = Object.freeze(Array.from({length: 10}, (_, index) => {
  const number = index + 1;
  const id = 'demo-node-' + (number < 10 ? '0' : '') + number;
  const kernel = number <= 5 ? 'A' : 'B';
  const role = id === DEMO_SCENARIO.target ? 'Thumbnail worker' : id === DEMO_SCENARIO.relay
    ? 'Relay' : id === DEMO_SCENARIO.assessor ? 'Assessor' : 'Service node';
  return Object.freeze({
    id, kernel, role,
    boot: 'demo-boot-' + kernel.toLowerCase(),
    reporting: number === 9 ? 'Stale' : 'Reporting',
    sampleAgeMs: number === 9 ? 42_000 : 400 + index * 70,
    signed: number === 9 ? null : 80 + number * 8,
    receipts: number === 9 ? null : 80 + number * 8 - (number === 5 ? 3 : 0),
  });
}));

export const DEMO_METHODS = Object.freeze([
  ['B0', 'Local evidence only', 'The example’s origin matches the local workload node.'],
  ['B1', 'Central-root assertion', 'No central-root assertion is included in the demo packet.'],
  ['B2', 'Classical majority', 'No independent voting roster is supplied.'],
  ['B3', 'Trust-weighted aggregation', 'No peer trust weights are supplied.'],
  ['T1', 'Scoped independence', 'One origin is shown. Forwarding and custody do not add independent witnesses.'],
]);

export const DEMO_STAGES = Object.freeze([
  ['Kernel observation', 4, 5], ['Normalization', 36, 50], ['Evidence signing', 148, 200],
  ['Peer delivery', 1100, 2000], ['Assessment', 1950, 5000], ['Authorization', 270, 500],
  ['Target admission and actuation', 1080, 2000],
]);

export const DEMO_SERVICES = Object.freeze([
  { unit: 'kargus-loader.service', state: 'Active', memoryMiB: 2.2, restarts: 0 },
  { unit: 'kargus-obs.service', state: 'Active', memoryMiB: 6.3, restarts: 0 },
  { unit: 'kargus-mesh.service', state: 'Active', memoryMiB: 4.6, restarts: 1 },
  { unit: 'kargus-assess.service', state: 'Active', memoryMiB: 8.4, restarts: 0 },
  { unit: 'kargus-auth.service', state: 'Active', memoryMiB: 2.5, restarts: 0 },
  { unit: 'kargus-pep.service', state: 'Active', memoryMiB: 3.0, restarts: 0 },
]);

export const DEMO_ENDPOINTS = Object.freeze([
  ['/run/kargus-assess/obs.sock', 'Observer → assessor', 'Socket file present', 'Local receipt sample available'],
  ['/run/kargus-assess/mesh.sock', 'Mesh → assessor', 'Socket file present', 'Custody receipt available'],
  ['/run/kargus/mesh-ingress.sock', 'Observer → mesh', 'Socket file present', 'No frame receipt in the sample'],
  ['/run/kargus/kargus-auth.sock', 'Authority RPC', 'Socket file present', 'Separate issuer decision record'],
  ['/run/kargus/kargus-pep.sock', 'Target admission RPC', 'Socket file present', 'Separate target verdict record'],
]);

export const DEMO_DECISION = Object.freeze({
  id: 'demo-decision-001',
  leaseMs: 250,
  observedFrozenMs: 132.6,
  recoveredMs: 134.08,
  heartbeat: [18, 19],
});

export const DEMO_EVIDENCE = Object.freeze([
  { id: 'observe', stage: 'Origin observation', offsetMs: 0, actor: DEMO_SCENARIO.observer,
    detail: 'The sensor recorded a connect attempt to the example address 192.0.2.40:443.' },
  { id: 'sign', stage: 'Signed observation', offsetMs: 0.28, actor: DEMO_SCENARIO.observer,
    detail: 'The example broker attached origin identity and a signed envelope reference.' },
  { id: 'ack', stage: 'Peer acknowledgment', offsetMs: 0.94, actor: DEMO_SCENARIO.relay,
    detail: 'The example peer accepted the frame for delivery.' },
  { id: 'custody', stage: 'Durable receiver custody', offsetMs: 1.43, actor: DEMO_SCENARIO.relay,
    detail: 'The example receiver journal committed the original frame.' },
  { id: 'receipt', stage: 'Assessor receipt', offsetMs: 1.77, actor: DEMO_SCENARIO.assessor,
    detail: 'The example assessor acknowledged its custody record.' },
]);
