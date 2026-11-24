/** Synthetic UI fixtures. None of these records are observed in a live K-ARGUS system. */
export const FIXTURE = Object.freeze({
  id: 'INC-2048',
  label: 'Suspicious execution lineage in auth-service',
  at: '2026-10-27T16:24:14Z',
  originNode: 'node-03',
  service: 'auth-service',
  clockBound: 'Illustrative ±2.3 ms (not measured)',
});

export const NODES = [
  {id:'node-01',name:'gateway-a',x:105,y:185,service:'ingress-gateway',status:'fresh',region:'us-east',cell:'cell-07'},
  {id:'node-02',name:'worker-b',x:270,y:110,service:'job-worker',status:'fresh',region:'us-east',cell:'cell-07'},
  {id:'node-03',name:'auth-service',x:455,y:247,service:'auth-service',status:'fresh',region:'us-east',cell:'cell-07',hasLocalAncestry:true},
  {id:'node-04',name:'worker-d',x:150,y:425,service:'api-worker',status:'fresh',region:'us-east',cell:'cell-07'},
  {id:'node-05',name:'relay-b',x:370,y:420,service:'mesh-relay',status:'fresh',region:'us-east',cell:'cell-07'},
  {id:'node-06',name:'metrics-a',x:650,y:105,service:'collector',status:'fresh',region:'us-east',cell:'cell-07'},
  {id:'node-07',name:'assessor-c',x:723,y:320,service:'mesh-peer',status:'fresh',region:'us-east',cell:'cell-07'},
  {id:'node-08',name:'gateway-h',x:862,y:126,service:'api',status:'fresh',region:'us-east',cell:'cell-07'},
  {id:'node-09',name:'worker-i',x:870,y:470,service:'worker',status:'stale',region:'us-east',cell:'cell-07'},
  {id:'node-10',name:'worker-j',x:685,y:510,service:'worker',status:'fresh',region:'us-east',cell:'cell-07'},
];

export const LINKS = [
  ['node-01','node-02'],['node-01','node-04'],['node-01','node-03'],
  ['node-02','node-03'],['node-02','node-05'],['node-03','node-05'],
  ['node-03','node-06'],['node-03','node-07'],['node-04','node-05'],
  ['node-05','node-07'],['node-06','node-08'],['node-06','node-07'],
  ['node-07','node-08'],['node-07','node-09'],['node-07','node-10'],
  ['node-09','node-10'],
].map(([a,b]) => ({id:`${a}:${b}`,a,b,type:'peer',status:a==='node-09'||b==='node-09'?'unknown':'authenticated-in-fixture'}));

export const REGIONS = [
  {id:'us-east',name:'US EAST',expected:1500,fresh:1498,stale:1,maintenance:1,cells:30,detail:true},
  {id:'eu-west',name:'EU WEST',expected:1200,fresh:1200,stale:0,maintenance:0,cells:24,detail:false},
  {id:'ap-south',name:'AP SOUTH',expected:1200,fresh:1199,stale:1,maintenance:0,cells:24,detail:false},
  {id:'us-west',name:'US WEST',expected:1100,fresh:1099,stale:0,maintenance:1,cells:22,detail:false},
];

export const LOCAL_ANCESTRY = {
  'node-03': [
    {id:'p1',command:'containerd-shim',anchor:'hostboot=9a4f… / cgroup=auth-service-prod-8f2'},
    {id:'p2',command:'nginx',anchor:'pid=4218'},
    {id:'p3',command:'sh',anchor:'pid=4731'},
    {id:'p4',command:'miner.elf',anchor:'pid=4892'},
  ],
};

export const STAGES = [
  {id:'O0',zone:'ZONE 0',name:'KERNEL',detail:'LSM observation',description:'Source-local connect() attempt observed. No established session or delivered bytes inferred.'},
  {id:'O2',zone:'ZONE 1',name:'DSSE',detail:'O1 record → O2 evidence',description:'Zone 1 normalizes the observation into a local O1 record and signs O2 evidence. The replay timestamps the sealed evidence.'},
  {id:'O4',zone:'ZONE 2',name:'ASSESS',detail:'O3 claim → O4 proposal',description:'Zone 2 assesses the evidence (O3) and proposes an action (O4). The replay timestamps the proposal. It has no signing keys or direct kernel-actuation authority.'},
  {id:'O5',zone:'ZONE 3A',name:'AUTH',detail:'Bounded capability',description:'A separate policy domain evaluates a proposal and may mint a short-lived, scoped capability.'},
  {id:'O6',zone:'ZONE 3E',name:'PEP',detail:'Local admission/veto',description:'The target evaluates local admission; authorization alone never guarantees action.'},
];

export const TRACE = [
  {id:'observed',time:'2026-10-27T16:22:41Z',title:'Source-local observation',receipt:'O0',node:'node-03',phase:'kernel',text:'bpf_lsm_socket_connect() attempt observed at Node 03. Outcome and remote receipt are unverified.',transport:null},
  {id:'sealed',time:'2026-10-27T16:22:44Z',title:'Evidence object sealed',receipt:'O2',node:'node-03',phase:'evidence',text:'Normalized fixture event placed into a synthetic signed DSSE evidence object.',transport:null},
  {id:'relay-1',time:'2026-10-27T16:22:46Z',title:'Signed evidence relay · hop 1',receipt:'O2',node:'node-05',phase:'mesh',text:'Only a signed evidence frame traverses the modeled authenticated peer link Node 03 → Node 05.',transport:['node-03','node-05']},
  {id:'relay-2',time:'2026-10-27T16:22:48Z',title:'Signed evidence relay · hop 2',receipt:'O2',node:'node-07',phase:'mesh',text:'Evidence relay continues Node 05 → Node 07. RemoteObservationOnly; the remote peer receives no actuation authority.',transport:['node-05','node-07']},
  {id:'proposal',time:'2026-10-27T16:23:42Z',title:'Assessment emits proposal',receipt:'O4',node:'node-03',phase:'assessment',text:'C++ assessment emits a proposal for the source-local target. This is not authorization.',transport:null},
  {id:'capability',time:'2026-10-27T16:24:07Z',title:'Authority issues capability',receipt:'O5',node:'node-03',phase:'authority',text:'Synthetic scoped E2 capability is issued with a 30-second TTL. Authority still cannot bypass local admission.',transport:null},
  {id:'admission',time:'2026-10-27T16:24:10Z',title:'Target-local admission decision',receipt:'O6',node:'node-03',phase:'pep',text:'Independent target PEP evaluates signature, target, freshness and local safety predicates.',transport:null},
  {id:'commit',time:'2026-10-27T16:24:14Z',title:'Kernel policy commit',receipt:'O6',node:'node-03',phase:'kernel',text:'Admitted scenario only: synthetic kernel-policy commit returned a distinct receipt; not yet a behavioral proof.',transport:null,admittedOnly:true},
  {id:'effect',time:'2026-10-27T16:24:15Z',title:'Enforcement effect observed',receipt:'O6',node:'node-03',phase:'kernel',text:'Admitted scenario only: an independent synthetic effect observation is represented separately from commit.',transport:null,admittedOnly:true},
];

export function relayAt(edge, step) {
  return TRACE.slice(0,step+1).find(event =>
    event.transport?.includes(edge.a) && event.transport.includes(edge.b));
}

export const OPS = {
  coverage: [
    {id:'sensor-01',name:'Node 03 · LSM exec/connect',status:'fresh',source:'source-local observer',detail:'Recent fixture receipt; not a measured live sensor guarantee.'},
    {id:'sensor-02',name:'Node 09 · observation attachment',status:'stale',source:'observation monitor',detail:'No current local sample; do not classify as secure.'},
    {id:'sensor-03',name:'Node 07 · remote evidence',status:'partial',source:'mesh peer',detail:'Signed remote evidence exists; source-local ancestry unavailable in this fixture.'},
  ],
  drift: [
    {id:'drift-01',name:'Node 03 · E2 map state',status:'matched-in-fixture',source:'synthetic reconciliation',detail:'Desired and observed policy maps agree in the fixture; this is not a live kernel readback.'},
    {id:'drift-02',name:'Node 09 · policy readback',status:'unknown',source:'not available',detail:'Policy drift cannot be ruled out while this host is stale.'},
  ],
  resources: [
    {id:'res-01',node:'node-03',name:'Node 03 · ring buffer',status:'sampled',source:'synthetic sample',detail:'No live drop counter. Placeholder queue occupancy is not a performance measurement.'},
    {id:'res-02',node:'node-09',name:'Node 09 · broker RSS',status:'unknown',source:'not available',detail:'No fresh process RSS sample for this node.'},
  ],
  crypto: [
    {id:'crypto-01',name:'Node 03 · evidence signature',status:'verified-in-fixture',source:'synthetic DSSE',detail:'The fixture models DSSE signature verification; no real secret keys or signed live material included.'},
    {id:'crypto-02',name:'Node 05 → 07 · remote receipt',status:'remote-only',source:'mesh relay',detail:'Authenticated transport ≠ trusted analysis or permission to execute.'},
  ]
};

export function nodeDetail(id) {
  const node=NODES.find(n=>n.id===id);
  if(!node) return null;
  const lineage=LOCAL_ANCESTRY[id] ?? null;
  return {
    ...node,
    lineage,
    confidence: node.status==='stale'?'STALE / UNKNOWN':lineage?'SOURCE-LOCAL FIXTURE':'NO SOURCE-LOCAL FIXTURE',
    limitation: node.status==='stale' ? 'Sensor state is stale. Do not infer this host is safe or compromised.' :
      lineage ? 'Only Node 03 has synthetic source-local ancestry. A connect() attempt does not prove a remote session.' :
      'Local execution ancestry is unavailable for this node. Remote peer evidence must not be misrepresented as local observations.'
  };
}

export const coverageSummary = () => REGIONS.reduce((s,r)=>({expected:s.expected+r.expected,fresh:s.fresh+r.fresh,stale:s.stale+r.stale,maintenance:s.maintenance+r.maintenance}),{expected:0,fresh:0,stale:0,maintenance:0});
