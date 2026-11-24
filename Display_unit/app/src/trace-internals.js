import { NODES, TRACE } from './fixtures.js';

const LANE_HEADERS = Object.freeze(['node-03', 'node-05', 'node-07', 'node-09']);

function clampStep(stepIndex, path) {
  const normPath = path === 'veto' ? 'veto' : 'admitted';
  const last = normPath === 'veto' ? 6 : TRACE.length - 1;
  const parsed = Number.isInteger(Number(stepIndex)) ? Number(stepIndex) : 0;
  return {
    idx: Math.max(0, Math.min(last, parsed)),
    last,
    normPath,
  };
}

function rxGatesFor(nodeId, hopNote) {
  return [
    { id: 'Phi_rx-1', label: 'Frame size ceiling', detail: `${nodeId} enforces <= 65,536 B wire frame limit before protobuf decode`, status: 'pass' },
    { id: 'Phi_rx-2', label: 'Protobuf message decode', detail: 'Validates MeshEvidenceMessage wrapping MeshHeader, EvidenceObject, and payload_digest', status: 'pass' },
    { id: 'Phi_rx-3', label: 'Header structural fields', detail: 'Checks non-empty UUIDv4 message_id, non-zero sequence_dot & sender_incarnation, and recipient match', status: 'pass' },
    { id: 'Phi_rx-4', label: 'Authenticated peer SAN match', detail: 'Confirms sender_spiffe_id equals the verified tokio_rustls peer certificate SAN URI', status: 'pass' },
    { id: 'Phi_rx-5', label: 'Clock & TTL freshness bound', detail: hopNote, status: 'pass' },
    { id: 'Phi_rx-6', label: 'DSSEv1 & payload digest check', detail: 'Verifies Ed25519 DSSEv1 PAE signature and BLAKE3(evidence.payload) before any state mutation', status: 'pass' },
    { id: 'Phi_rx-7', label: 'AntiEquivocationTracker WAL', detail: 'Checks WAL_RECORD_MAGIC_V2 (2048-slot window) for conflicting digests on (sender, incarnation, seq)', status: 'pass' },
    { id: 'Phi_rx-8', label: 'EpistemicDistrustGate', detail: 'Pins TrustStatus::RemoteObservationOnly (grants_local_action_authority = false)', status: 'pass' },
  ];
}

function relayDiffRows(hop) {
  const isHop1 = hop === 1;
  return [
    {
      field: 'MeshHeader.sender_spiffe_id',
      originValue: 'node-03 peer SVID (Hop 1 sender)',
      currentValue: isHop1 ? 'node-03 peer SVID verified on node-05 ingress; re-wrapped as node-05 on forward' : 'node-05 peer SVID (Hop 2 forwarder)',
      state: 'mutated',
    },
    {
      field: 'MeshHeader.recipient_spiffe_id',
      originValue: 'node-05 peer SVID',
      currentValue: isHop1 ? 'node-05 peer SVID (next hop: node-07)' : 'node-07 peer SVID',
      state: 'mutated',
    },
    {
      field: 'MeshHeader.sequence_dot',
      originValue: '1',
      currentValue: isHop1 ? '1 (incremented to 2 by run_relay_peer_worker)' : '2',
      state: 'mutated',
    },
    {
      field: 'MeshHeader.trace_id',
      originValue: '<msg_id>',
      currentValue: '<msg_id>-relay',
      state: 'mutated',
    },
    {
      field: 'EvidenceObject (DSSEv1 PAE payload)',
      originValue: 'INC-2048/O2 ObservationEvent (node-03)',
      currentValue: 'Byte-identical (never re-signed at relays)',
      state: 'immutable',
    },
    {
      field: 'EvidenceObject.signatures',
      originValue: 'Origin Ed25519 DSSEv1 signature',
      currentValue: 'Preserved untouched across relays',
      state: 'immutable',
    },
    {
      field: 'MeshEvidenceMessage.payload_digest',
      originValue: 'BLAKE3 digest of evidence.payload',
      currentValue: 'Bitwise equal across hops (omitted in fixture)',
      state: 'immutable',
    },
  ];
}

function admissionGates(isVeto) {
  const tailStatus = isVeto ? 'skipped' : 'pass';
  return [
    { id: 'Phi_1', label: 'DSSE & schema v1', detail: 'Verifies Zone 3A DSSEv1 PAE signature, media type, field equality, and token_schema_version == 1', status: 'pass' },
    { id: 'Phi_2', label: 'Presenter DPoP binding', detail: 'Checks DPoP Ed25519 signature over O5 payload digest and execution_time_ns within 100 ms skew', status: 'pass' },
    { id: 'Phi_3', label: '5-Tuple process anchor', detail: 'Confirms host_boot_uuid matches local /proc/sys/kernel/random/boot_id and host_pid > 1 (4892)', status: 'pass' },
    { id: 'Phi_4', label: 'Canonical action & local policy', detail: 'Verifies KARGUS-CANONICAL-ACTION-V2, consequence_cert_hash, and protected CIDR/process rules', status: 'pass' },
    {
      id: 'Phi_5',
      label: 'ValidityWindow & clock uncertainty',
      detail: isVeto
        ? 'VETO (RejectedClockUncertain): ClockSyncState uncertain or dispersion > 50 ms; fails closed to SAFE_HOLD'
        : 'Confirms <= 10 s validity window (+ 100 ms skew) and clock dispersion <= 50 ms',
      status: isVeto ? 'veto' : 'pass',
    },
    { id: 'Phi_6', label: 'Incarnation & epochs', detail: 'Checks required_target_incarnation, policy_epoch, and topology_epoch', status: tailStatus },
    { id: 'Phi_7', label: 'PepReplayTracker nonce', detail: 'Confirms nonce_uuid and target_sequence_number are unseen in durable replay store', status: tailStatus },
    { id: 'Phi_8', label: 'Essential service guard', detail: 'Verifies target cgroup/unit is not marked is_essential_service', status: tailStatus },
    { id: 'Phi_9', label: 'Actuator & WAL readiness', detail: 'Checks CgroupFreezerActuator, BpfLsmKernelBackend, and durable WAL are ready', status: tailStatus },
    { id: 'Phi_10', label: 'Local blast-radius cap', detail: 'Confirms active_affected_nodes + 1 <= blast_radius_max_nodes (1)', status: tailStatus },
  ];
}

/**
 * Returns structured multi-node protocol internals for a given replay step and branch.
 * @param {number} [stepIndex=0]
 * @param {'admitted'|'veto'} [path='admitted']
 */
export function stepInternals(stepIndex = 0, path = 'admitted') {
  const { idx, normPath } = clampStep(stepIndex, path);
  const event = TRACE[idx];
  const isVeto = normPath === 'veto' && idx === 6;

  switch (idx) {
    case 0:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: 'Zone 0 -> Zone 1 · Source-local kernel observation',
        hopBadge: 'Origin · node-03',
        zoneCaption: '640 B ringbuf kargus_events (0x4B415247) -> ring_buffer__consume() · 5-tuple anchor & <te, to, tr, tp, tv>',
        subtitle: 'In-kernel eBPF LSM captures the connect() attempt into a cache-aligned ringbuf record before userspace normalization.',
        moduleRefs: [
          'kernel/bpf/src/kargus_lsm_exec.bpf.c',
          'kernel/bpf/include/kargus_bpf_common.h',
          'crates/kargus-ebpf/src/lib.rs',
          'crates/kargus-obs/src/normalizer/mod.rs',
        ],
        primaryCards: [
          {
            title: 'Zone 0 eBPF LSM & ring buffer',
            rows: [
              { key: 'LSM probe', value: 'kargus_socket_connect (lsm/socket_connect)', mono: true },
              { key: 'Ringbuf map', value: 'kargus_events (BPF_MAP_TYPE_RINGBUF, 4 MiB)', mono: true },
              { key: 'Record struct', value: 'kargus_event_record · 640 B (magic 0x4B415247)', mono: true },
              { key: 'Ingestion loop', value: 'ring_buffer__consume() 0-syscall batch (128); flags=0 waitqueue', mono: true },
              { key: 'Cgroup invariant', value: 'Walk <= 8 CO-RE parents before reserve; uncertainty -> SAFE_HOLD' },
            ],
          },
          {
            title: 'Zone 1 5-tuple anchor & clock binding',
            rows: [
              { key: 'CanonicalProcessAnchor', value: '<host_boot_uuid, cgroup_uuid, pidfd_birth_nsec, host_pid=4892, mnt_ns_id>', mono: true },
              { key: 'Local ancestry', value: 'containerd-shim -> nginx (4218) -> sh (4731) -> miner.elf (4892)', mono: true },
              { key: '5-Point coordinate', value: 'T = <te, to, tr, tp, tv> (te <= to <= tr <= tp < tv, MAX_TTL_NS = 10 s)', mono: true },
              { key: 'Payload & drops', value: 'kargus_connect_payload_raw · kargus_drops per-CPU map', mono: true },
            ],
          },
        ],
      };

    case 1:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: 'Zone 1 -> Zone 2 (local) & Mesh Sender (peer)',
        hopBadge: 'Origin fork · node-03',
        zoneCaption: 'ShardedReplayCache (16x1024) + DSSEv1 PAE seal -> local Zone 2 & peer mesh fork',
        subtitle: 'ObservationEvent O1 is deduplicated, DSSEv1-signed into EvidenceObject O2, and forked locally vs outward.',
        moduleRefs: [
          'crates/kargus-obs/src/validator/mod.rs',
          'crates/kargus-obs/src/evidence/mod.rs',
          'crates/kargus-obs/src/evidence/pae.rs',
        ],
        primaryCards: [
          {
            title: 'Zone 1 replay guard & DSSEv1 seal',
            rows: [
              { key: 'Replay cache', value: 'ShardedReplayCache (16 x 1024 slots) on (sensor_id, session_epoch, seq)', mono: true },
              { key: 'PAE framing', value: '"DSSEv1 " || len(type) || " " || type || " " || len(payload) || " " || payload', mono: true },
              { key: 'Signing identity', value: 'Ed25519 key slot + 16 B BLAKE3 key_id (omitted in fixture)' },
              { key: 'Envelope reference', value: 'INC-2048/O2 (ObservationEvent O1 -> EvidenceObject O2)', mono: true, badge: 'O2 sealed' },
            ],
          },
          {
            title: 'Node 03 internal fanout fork',
            rows: [
              { key: 'Branch A (local)', value: 'ObservationEvent O1 -> node-03 Zone 2 CausalDagEngine directly' },
              { key: 'Branch B (mesh)', value: 'EvidenceObject O2 -> node-03 Mesh Sender -> Hop 1 mTLS to node-05' },
              { key: 'Trust isolation', value: 'Peer transport carries evidence only; assessment never leaves source authority boundary' },
            ],
          },
        ],
      };

    case 2:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: 'Zone 1 -> Zone 1 · Inter-node mTLS Hop 1',
        hopBadge: 'Hop 1 · node-03 -> node-05',
        zoneCaption: 'node-05 8-gate Phi_rx + AntiEquivocation WAL_RECORD_MAGIC_V2 · header mutates, EvidenceObject stays immutable',
        subtitle: 'MeshEvidenceMessage crosses Hop 1 over tokio_rustls; node-05 verifies 8 receiver gates before forwarding.',
        moduleRefs: [
          'crates/kargus-mesh/src/transport.rs',
          'crates/kargus-mesh/src/validator.rs',
          'proto/kargus/v1/mesh.proto',
        ],
        primaryCards: [
          {
            title: 'Wire framing & mutual TLS',
            rows: [
              { key: 'Transport', value: 'tokio_rustls peer TLS + SpiffeVerifier single-SAN peer identity check', mono: true },
              { key: 'Length framing', value: 'MeshLengthPrefixedCodec (4 B prefix, 65,536 B cap, 64 conns / 8 per peer)', mono: true },
              { key: 'Relay behavior', value: 'run_relay_peer_worker wraps new hop MeshHeader; EvidenceObject is never re-signed' },
            ],
          },
          {
            title: 'Equivocation & trust assignment',
            rows: [
              { key: 'Equivocation WAL', value: 'AntiEquivocationTracker · WAL_RECORD_MAGIC_V2 (2048-slot window)', mono: true },
              { key: 'Trust assignment', value: 'TrustStatus::RemoteObservationOnly (grants_local_action_authority = false)', mono: true, badge: '0 local authority' },
              { key: 'Next hop target', value: 'Queued for Hop 2 delivery (node-05 -> node-07)' },
            ],
          },
        ],
        gatesTitle: '8-Gate Receiver Verification Phi_rx(M) on node-05',
        gates: rxGatesFor('node-05', 'Direct peer send_timestamp_ns skew <= 5 s'),
        diffTitle: 'Hop 1 Wire Diff: Mutable MeshHeader vs Immutable EvidenceObject',
        diffRows: relayDiffRows(1),
      };

    case 3:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: 'Zone 1 -> Zone 1 · Inter-node mTLS Hop 2 & assessor projection',
        hopBadge: 'Hop 2 · node-05 -> node-07',
        zoneCaption: 'node-07 Phi_rx (relayed arrival TTL) -> MeshIngressV2 -> RemoteProjectionOwner + delta-EMVR CRDT + MeshAckMessage',
        subtitle: 'node-07 validates Hop 2, isolates remote state under node-03 origin_boot, updates delta-EMVR CRDT, and sends MeshAck.',
        moduleRefs: [
          'crates/kargus-mesh/src/validator.rs',
          'contracts/protobuf/kargus/v2/mesh_ingress.proto',
          'services/kargus-assess/',
        ],
        primaryCards: [
          {
            title: 'Assessor ingress & CRDT projection',
            rows: [
              { key: 'Relayed TTL rule', value: 'Phi_rx checks relayed arrival TTL rather than cross-host CLOCK_MONOTONIC subtraction' },
              { key: 'Local UDS bridge', value: 'MeshIngressV2 -> RemoteProjectionOwner (isolated by origin_boot)', mono: true },
              { key: 'CRDT state', value: 'EpistemicMultiValueRegister delta-EMVR CRDT (DottedVersionVector)', mono: true },
            ],
          },
          {
            title: 'Authority fence & return ack',
            rows: [
              { key: 'Authority level', value: 'TrustStatus::RemoteObservationOnly · node-07 cannot propose or freeze node-03', badge: 'Remote only' },
              { key: 'Return frame', value: 'MeshAckMessage (Ok) -> node-05 -> node-03', mono: true },
            ],
          },
        ],
        gatesTitle: '8-Gate Receiver Verification Phi_rx(M) on node-07',
        gates: rxGatesFor('node-07', 'Relayed arrival TTL check (no cross-host CLOCK_MONOTONIC delta)'),
        diffTitle: 'Hop 2 Wire Diff: Relay Header Mutation vs Immutable EvidenceObject',
        diffRows: relayDiffRows(2),
      };

    case 4:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: 'Zone 2 -> Zone 3A · Source-local analytical assessment',
        hopBadge: 'Local Zone 2 · node-03',
        zoneCaption: 'Kahn DAG G_pi + 7-dim N_eff + Pearl SCM G_bar_A (Gates 1-3) -> TypedConsequenceCertificate -> O4 proposal',
        subtitle: 'Zone 2 C++ engine evaluates causal lineage, effective independence, and SCM surgery gates on node-03.',
        moduleRefs: ['services/kargus-assess/', 'proto/kargus/v1/proposal.proto'],
        primaryCards: [
          {
            title: 'Causal DAG & epistemic independence',
            rows: [
              { key: 'Causal DAG (G_pi)', value: 'Kahn BFS topological sort: containerd-shim -> nginx -> sh -> miner.elf', mono: true },
              { key: 'Independence', value: '7-dim IndependenceVector -> N_eff & Subjective Logic conflict mass' },
              { key: 'Causal parent', value: 'Joins Step 2 (sealed O2 on node-03), independent of remote relay-2' },
            ],
          },
          {
            title: 'Pearl graph surgery & authority limit',
            rows: [
              { key: 'SCM intervention', value: 'SCMEngine::perform_graph_surgery (G_bar_A) severing incoming edges', mono: true },
              { key: 'Certificate & output', value: '9-element TypedConsequenceCertificate -> ActionProposalObject (O4)', mono: true, badge: 'O4 proposal' },
              { key: 'Privilege boundary', value: 'INV-AUTH-01: Zero signing keys or kernel actuation; node-07 cannot emit O4' },
            ],
          },
        ],
        gatesTitle: 'Zone 2 SCM Consequence Gates 1-3',
        gates: [
          { id: 'Gate-1', label: 'evaluate_gate1_shield', detail: 'Verifies no critical invariant violation and affected_subgraph_size <= max_allowed_blast_radius (25)', status: 'pass' },
          { id: 'Gate-2', label: 'evaluate_gate2_robust_bounds', detail: 'Fluid queue simulation across K=5 scenarios confirms worst-case outage <= epsilon_SLO (0.05)', status: 'pass' },
          { id: 'Gate-3', label: 'compute_pareto_frontier', detail: 'Lexicographic optimal pick (min impact+cascade, max reversibility, min latency) binds O4', status: 'pass' },
        ],
      };

    case 5:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: 'Zone 3A -> Zone 3E · Bounded capability mint & DPoP',
        hopBadge: 'Zone 3A Auth · node-03',
        zoneCaption: 'PolicyEngine + CapabilityMinter -> durable sequence/conflict fence + KARGUS-CANONICAL-ACTION-V2 + DPoP',
        subtitle: 'Zone 3A policy engine checks consequence certificate integrity and mints a short-lived capability envelope.',
        moduleRefs: ['crates/kargus-auth/src/policy.rs', 'crates/kargus-auth/src/minter.rs', 'crates/kargus-auth/src/presenter.rs'],
        primaryCards: [
          {
            title: 'Policy evaluation & conflict fence',
            rows: [
              { key: 'PolicyEngine::evaluate_at', value: 'Validates cert hash, non-destructive action, 5-tuple anchor, and proposal basis', mono: true },
              { key: 'Persistent minter', value: 'mint_capability_with_persistent_sequence -> target_sequence_number + conflict_domain_fence', mono: true },
              { key: 'Action digest', value: 'KARGUS-CANONICAL-ACTION-V2 · blast_radius_max_nodes = 1', mono: true },
            ],
          },
          {
            title: 'CapabilityEnvelope (O5) & presenter DPoP',
            rows: [
              { key: 'Validity & fallback', value: 'ValidityWindow <= 10 s (30 s fixture label) · undo action · fallback_action = SAFE_HOLD', mono: true },
              { key: 'DPoP proof', value: 'PAE application/vnd.kargus.capability+proto + presenter DPoP sig over (O5 || execution_time_ns)', mono: true },
              { key: 'Separation rule', value: 'Zone 3A issuance is necessary but never sufficient; Target PEP decides independently' },
            ],
          },
        ],
      };

    case 6:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: isVeto ? 'Zone 3E Target PEP · Local admission VETO (SAFE_HOLD)' : 'Zone 3E Target PEP · 10-gate Phi_admit + TOCTOU pin',
        hopBadge: isVeto ? 'Target PEP Veto · node-03' : 'Target PEP Admit · node-03',
        zoneCaption: isVeto
          ? 'Phi_5 RejectedClockUncertain halts pipeline -> commit & effect blocked (SAFE_HOLD)'
          : 'Phi_1..Phi_10 preflight + pidfd_open / /proc/4892/stat / openat2 cgroup pin -> admitted',
        subtitle: isVeto
          ? 'Target PEP evaluates Phi_1..Phi_10 independently, rejects at Phi_5 under uncertain clock dispersion, and blocks commit/effect.'
          : 'Target PEP evaluates all 10 Phi_admit predicates locally and pins target identity/cgroup against TOCTOU races.',
        moduleRefs: ['crates/kargus-pep/src/admission.rs', 'crates/kargus-pep/src/recheck.rs', 'crates/kargus-pep/src/pipeline.rs'],
        primaryCards: [
          {
            title: 'Target PEP pipeline & TOCTOU recheck',
            rows: [
              { key: 'Pipeline order', value: 'TargetPepPipeline::execute_containment: dry-run Phi_1..Phi_10 -> lock & recheck -> live fence commit', mono: true },
              { key: 'TOCTOU pinning', value: 'pidfd_open(4892) + /proc/4892/stat starttime vs pidfd_birth_nsec + mnt/time ns + openat2 cgroup dir', mono: true },
              { key: 'Decision verdict', value: isVeto ? 'RejectedClockUncertain (SAFE_HOLD)' : 'Admitted (conflict fence committed)', badge: isVeto ? 'Vetoed' : 'Admitted' },
            ],
          },
        ],
        gatesTitle: 'Zone 3E Target PEP Admission Matrix (Phi_1..Phi_10)',
        gates: admissionGates(isVeto),
        vetoNote: isVeto
          ? 'Fail-closed target sovereignty: Phi_5 rejected the capability due to clock uncertainty (RejectedClockUncertain), preventing cgroup.freeze actuation and BPF map writes.'
          : undefined,
      };

    case 7:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: 'Zone 3E -> Zone 0 · Kernel containment commit',
        hopBadge: 'Kernel commit · node-03',
        zoneCaption: 'CgroupFreezerActuator (cgroup.freeze = "1\\n") + BpfLsmKernelBackend (kargus_denied_cgroups) -> postcondition still pending',
        subtitle: 'Admitted capability drives cgroup freeze and eBPF denied-cgroup map updates; behavioral witness remains separate.',
        moduleRefs: ['crates/kargus-pep/src/actuator/cgroup.rs', 'crates/kargus-pep/src/actuator/bpf.rs', 'kernel/bpf/src/kargus_lsm_exec.bpf.c'],
        primaryCards: [
          {
            title: 'Cgroup freezer & BPF LSM map commit',
            rows: [
              { key: 'Cgroup actuator', value: 'CgroupFreezerActuator::freeze_pinned_with_timeout rechecks contains_pid + lease, writes "1\\n" to cgroup.freeze', mono: true },
              { key: 'BPF hash map', value: 'BpfLsmKernelBackend::update_cgroup_flags -> bpf_map_update_elem(kargus_denied_cgroups)', mono: true },
              { key: 'D-state guard', value: 'PreCommitInspector + AuthorizedFallbackValidator bound freeze wait timeout' },
            ],
          },
          {
            title: 'Commit vs postcondition boundary',
            rows: [
              { key: 'Commit status', value: 'Kernel writes returned ok; target quiescence is not yet proven', badge: 'Committed' },
              { key: 'Next step', value: 'Independent ObservationOracle verifies postcondition in Step 9 (effect)' },
            ],
          },
        ],
      };

    case 8:
    default:
      return {
        stepIndex: idx,
        path: normPath,
        receipt: event.receipt,
        boundaryLabel: 'Independent Effect Witness -> Durable Audit WAL',
        hopBadge: 'Oracle & WAL · node-03',
        zoneCaption: 'ObservationOracle epoll (cgroup.events) + anti-migration guard -> ActionAuditRecord BLAKE3 WAL (KGAUDH02)',
        subtitle: 'An independent observation oracle witnesses frozen state and seals the tamper-evident BLAKE3 audit chain.',
        moduleRefs: ['crates/kargus-pep/src/oracle.rs', 'crates/kargus-pep/src/audit.rs'],
        primaryCards: [
          {
            title: 'Independent ObservationOracle witness',
            rows: [
              { key: 'Postcondition wait', value: 'ObservationOracle::verify_frozen_target_postcondition epoll-waits cgroup.events (EPOLLPRI/EPOLLERR)', mono: true },
              { key: 'Anti-migration guard', value: 'Rechecks contains_pid; auto-thaws on TargetMigrated -> ConfirmationLevel::Observed', mono: true, badge: 'Observed' },
            ],
          },
          {
            title: 'Sealed WAL audit ledger',
            rows: [
              { key: 'Hash chain', value: 'AuditLogger writes BLAKE3 hash-chained KARGUS-AUDIT-V2 ActionAuditRecord to WAL + KGAUDH02 head', mono: true },
              { key: 'Deduplication', value: 'DeduplicationStore records final O6 execution receipt' },
            ],
          },
        ],
      };
  }
}

/**
 * Returns synchronized state across all 10 fixture nodes at the given step and branch.
 * @param {number} [stepIndex=0]
 * @param {'admitted'|'veto'} [path='admitted']
 */
export function traceNodeMatrix(stepIndex = 0, path = 'admitted') {
  const { idx, normPath } = clampStep(stepIndex, path);
  const isVeto = normPath === 'veto' && idx === 6;

  return NODES.map(node => {
    if (node.id === 'node-03') {
      const artifacts = ['kargus_events (640 B)'];
      if (idx >= 1) artifacts.push('INC-2048/O2');
      if (idx >= 4) artifacts.push('Proposal O4');
      if (idx >= 5) artifacts.push('Capability O5');
      if (idx === 6) artifacts.push(isVeto ? 'Phi_5 Veto (SAFE_HOLD)' : 'Admission O6');
      if (idx >= 7 && normPath === 'admitted') artifacts.push('cgroup.freeze + BPF map');
      if (idx >= 8 && normPath === 'admitted') artifacts.push('KGAUDH02 WAL');

      const deltaByStep = [
        'Zone 0 LSM connect() -> 640 B ringbuf + 5-tuple anchor',
        'Zone 1 DSSEv1 O2 sealed; forked to Zone 2 & Hop 1 sender',
        'Sent Hop 1 MeshEvidenceMessage -> node-05',
        'Received Hop 2 MeshAckMessage (Ok) via node-05',
        'Zone 2 Kahn G_pi + SCM G_bar_A emitted Proposal O4',
        'Zone 3A PolicyEngine minted Capability O5 + DPoP',
        isVeto ? 'Zone 3E Phi_5 RejectedClockUncertain -> SAFE_HOLD' : 'Zone 3E Phi_1..Phi_10 + TOCTOU admitted O6',
        'Wrote cgroup.freeze = "1\\n" & kargus_denied_cgroups',
        'ObservationOracle witnessed freeze -> sealed KGAUDH02 WAL',
      ];
      return {
        id: node.id,
        name: node.name,
        service: node.service,
        role: 'Origin & Target',
        linkStatus: 'authenticated-in-fixture',
        custodySummary: idx === 0 ? 'Zone 0->1 observation captured' : idx >= 6 && isVeto ? 'Local SAFE_HOLD veto' : `Zones 0-3E active (step ${idx + 1})`,
        artifacts,
        authority: idx >= 5 ? (isVeto ? 'Local veto enforced' : 'Source-local target PEP') : 'Source-local fixture',
        deltaAtStep: deltaByStep[idx],
        isActiveAtStep: idx !== 3,
      };
    }

    if (node.id === 'node-05') {
      const artifacts = idx >= 2 ? ['INC-2048/O2 (hop-1)', 'WAL_RECORD_MAGIC_V2'] : [];
      if (idx >= 3) artifacts.push('MeshAckMessage');
      return {
        id: node.id,
        name: node.name,
        service: node.service,
        role: 'Relay',
        linkStatus: 'authenticated-in-fixture',
        custodySummary: idx < 2 ? 'Idle · awaiting peer frame' : idx === 2 ? 'Phi_rx verified · header mutated' : 'Relayed Hop 1 -> Hop 2 · ack forwarded',
        artifacts,
        authority: 'Relay only (0 actuation authority)',
        deltaAtStep: idx < 2 ? '0 local · 0 in · 0 out' : idx === 2 ? '8-gate Phi_rx pass; wrapped Hop 2 MeshHeader' : 'Forwarded MeshAckMessage -> node-03',
        isActiveAtStep: idx === 2 || idx === 3,
      };
    }

    if (node.id === 'node-07') {
      const artifacts = idx >= 3 ? ['INC-2048/O2 (hop-2)', 'delta-EMVR DVV', 'MeshAckMessage'] : [];
      return {
        id: node.id,
        name: node.name,
        service: node.service,
        role: 'Assessor Peer',
        linkStatus: 'authenticated-in-fixture',
        custodySummary: idx < 3 ? 'Idle · no remote projection' : 'RemoteProjectionOwner (node-03 boot scope)',
        artifacts,
        authority: 'RemoteObservationOnly (0 actuation authority)',
        deltaAtStep: idx < 3 ? '0 local · 0 in · 0 out' : idx === 3 ? 'Phi_rx pass -> MeshIngressV2 -> delta-EMVR CRDT + MeshAck' : 'Holds isolated remote projection only; cannot emit O4',
        isActiveAtStep: idx === 3,
      };
    }

    if (node.id === 'node-09') {
      return {
        id: node.id,
        name: node.name,
        service: node.service,
        role: 'Stale · Excluded',
        linkStatus: 'unknown (stale peer links)',
        custodySummary: 'Stale sensor · excluded from corroboration',
        artifacts: [],
        authority: 'Excluded · unknown',
        deltaAtStep: 'No current reading; peer links unconfirmed',
        isActiveAtStep: false,
      };
    }

    return {
      id: node.id,
      name: node.name,
      service: node.service,
      role: 'Bystander',
      linkStatus: 'authenticated-in-fixture',
      custodySummary: 'Fresh · quiescent standby',
      artifacts: [],
      authority: 'Quiescent bystander (unaffected)',
      deltaAtStep: '0 local · 0 in · 0 out',
      isActiveAtStep: false,
    };
  });
}

/**
 * Returns ordered multi-node interaction events up through stepIndex for 4-lane swimlane rendering.
 * @param {number} [stepIndex=0]
 * @param {'admitted'|'veto'} [path='admitted']
 */
export function traceSequenceLanes(stepIndex = 0, path = 'admitted') {
  const { idx, normPath } = clampStep(stepIndex, path);
  const allEvents = [
    { index: 0, receipt: 'O0', label: 'Source-local observation', fromNode: 'node-03', toNode: 'node-03', kind: 'internal', protocolNote: 'Zone 0 BPF kargus_events (640 B) -> Zone 1 ring_buffer__consume()' },
    { index: 1, receipt: 'O2', label: 'Evidence object sealed', fromNode: 'node-03', toNode: 'node-03', kind: 'internal', protocolNote: 'Zone 1 DSSEv1 PAE (O2) forks to Zone 2 & Mesh Sender' },
    { index: 2, receipt: 'O2', label: 'Signed evidence relay · hop 1', fromNode: 'node-03', toNode: 'node-05', kind: 'mtls-hop', protocolNote: 'Hop 1 mTLS MeshEvidenceMessage -> 8-gate Phi_rx + WAL_RECORD_MAGIC_V2' },
    { index: 3, receipt: 'O2', label: 'Signed evidence relay · hop 2', fromNode: 'node-05', toNode: 'node-07', kind: 'ack', protocolNote: 'Hop 2 mTLS relay (mutated MeshHeader, immutable O2) -> EMVR CRDT', ackNote: 'MeshAckMessage (Ok) -> node-05 -> node-03' },
    { index: 4, receipt: 'O4', label: 'Assessment emits proposal', fromNode: 'node-03', toNode: 'node-03', kind: 'internal', protocolNote: 'Zone 2 Kahn G_pi + N_eff + SCM G_bar_A -> ActionProposalObject (O4)' },
    { index: 5, receipt: 'O5', label: 'Authority issues capability', fromNode: 'node-03', toNode: 'node-03', kind: 'internal', protocolNote: 'Zone 3A PolicyEngine + CapabilityMinter (O5) + DPoP' },
    {
      index: 6,
      receipt: 'O6',
      label: normPath === 'veto' ? 'Target-local veto' : 'Target-local admission decision',
      fromNode: 'node-03',
      toNode: 'node-03',
      kind: normPath === 'veto' ? 'veto' : 'internal',
      protocolNote: normPath === 'veto'
        ? 'Zone 3E Target PEP Phi_5 VETO (RejectedClockUncertain) -> SAFE_HOLD'
        : 'Zone 3E Target PEP Phi_1..Phi_10 + TOCTOU pin -> Admitted (O6)',
    },
    { index: 7, receipt: 'O6', label: 'Kernel policy commit', fromNode: 'node-03', toNode: 'node-03', kind: 'internal', protocolNote: 'cgroup.freeze = "1\\n" + kargus_denied_cgroups BPF map update' },
    { index: 8, receipt: 'O6', label: 'Enforcement effect observed', fromNode: 'node-03', toNode: 'node-03', kind: 'internal', protocolNote: 'ObservationOracle epoll postcondition + ActionAuditRecord WAL (KGAUDH02)' },
  ];

  return {
    lanes: [...LANE_HEADERS],
    events: allEvents.slice(0, idx + 1),
  };
}
