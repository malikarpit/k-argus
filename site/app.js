/* K-ARGUS Interactive Architecture Lab — Zero-Dependency Client Logic */
(function () {
  "use strict";

  const ZONES = [
    { id: "z0", tag: "Zone 0", name: "Linux Kernel", sub: "eBPF LSM / XDP", color: "var(--z0)", obj: "O1" },
    { id: "z1", tag: "Zone 1", name: "Observation & Mesh", sub: "kargus-obs · mTLS", color: "var(--z1)", obj: "O2" },
    { id: "z2", tag: "Zone 2", name: "C++20 Assessor", sub: "Causal DAG · Unpriv", color: "var(--z2)", obj: "O4" },
    { id: "z3a", tag: "Zone 3A", name: "Policy Authority", sub: "kargus-auth · Minter", color: "var(--z3a)", obj: "O5" },
    { id: "z3e", tag: "Zone 3E", name: "Target PEP", sub: "kargus-pep · cgroup v2", color: "var(--z3e)", obj: "O6" },
  ];

  const SCENARIOS = {
    exec_contain: {
      finalStatus: "admit",
      vetoAt: null,
      stages: [
        {
          zone: 0,
          verdict: "CAPTURING",
          verdictClass: "verdict-active",
          zoneState: "CAPTURE O1",
          title: "eBPF LSM Hook Captures Unauthorized Execution",
          objectTag: "O1 · Raw Event (640B)",
          wireTitle: "O1 · struct kargus_event_record",
          summary:
            "A compromised worker container attempts to execute /tmp/dropper_x64. Zone 0 bprm_check_security captures a 5-tuple ProcessAnchor (boot UUID, cgroup v2 inode, birth timestamp, host PID, mount namespace) into a 64-byte cache-line aligned ring buffer.",
          invariant:
            "INV-ABI-01: Process identity binds <boot_uuid, cgroup_id, pidfd_birth_nsec, host_pid, mnt_ns_id> inside ring-0 so fast PID recycling cannot hijack downstream containment.",
          privilege: "Ring-0 Read-Only Probe",
          crypto: "64B Aligned Ringbuf",
          outcome: "Emitted -> Zone 1",
          payload: {
            object: "O1_RAW_OBSERVATION",
            hook: "lsm/bprm_check_security",
            record_bytes: 640,
            anchor: {
              host_boot_uuid: "9a4f3c1e-7b2d-4e90-b411-50e1f8c30a12",
              cgroup_v2_inode: 418922,
              pidfd_birth_nsec: 19488120499122,
              host_pid: 4821,
              mnt_ns_id: 4026532418,
            },
            payload_path: "/tmp/dropper_x64",
            ringbuf_drops: 0,
          },
        },
        {
          zone: 1,
          verdict: "SIGNING",
          verdictClass: "verdict-active",
          zoneState: "DSSE SIGNED",
          title: "Zone 1 Normalizer Enriches & Signs DSSE Evidence",
          objectTag: "O2 · Signed DSSE",
          wireTitle: "O2 · DSSE Ed25519 + BLAKE3 Envelope",
          summary:
            "kargus-obs hashes the executable via /proc/<pid>/exe after re-verifying the mount namespace inode, computes a BLAKE3 content digest, and wraps the Protobuf observation inside an Ed25519 DSSE envelope transported over SPIFFE mTLS 1.3.",
          invariant:
            "SEC-KERN-03: Binary hashing pins the exact mount namespace inode before opening /proc/<pid>/exe; signed evidence proves origin without conferring actuation authority.",
          privilege: "Unprivileged Observer",
          crypto: "Ed25519 DSSE + BLAKE3",
          outcome: "Verified -> Zone 2",
          payload: {
            object: "O2_SIGNED_EVIDENCE",
            spiffe_id: "spiffe://kargus.mesh/node/node-03/obs",
            payload_type: "application/vnd.kargus.observation.v1+protobuf",
            blake3_binary_digest: "b3:8e29f4c1a70091e2f90c3d1142ab88f0...",
            dsse_signatures: [{ keyid: "obs-k2-2026", alg: "Ed25519", sig: "base64:Q9xK...m8w==" }],
            sig_count: 1,
            max_allowed_sigs: 8,
          },
        },
        {
          zone: 2,
          verdict: "ASSESSING",
          verdictClass: "verdict-active",
          zoneState: "PROPOSAL O4",
          title: "Unprivileged C++20 Assessor Computes Consequence Certificate",
          objectTag: "O4 · Action Proposal",
          wireTitle: "O4 · ActionProposal + ConsequenceCertificate",
          summary:
            "services/kargus-assess verifies the DSSE signature across the C ABI (223.35 us, 0 heap allocs), updates the causal DAG and paraconsistent belief state, runs counterfactual blast-radius checks, and emits a zero-authority proposal O4.",
          invariant:
            "AXIOM (Assessment != Execution): Zone 2 has zero access to cgroup, LSM, or XDP sockets. Even total compromise of the C++20 engine cannot directly actuate.",
          privilege: "Unprivileged Sandbox",
          crypto: "Cross-ABI Ed25519 Check",
          outcome: "Proposed -> Zone 3A",
          payload: {
            object: "O4_ACTION_PROPOSAL",
            assessor_spiffe: "spiffe://kargus.mesh/assessor/cell-07",
            recommended_action: "CGROUP_V2_FREEZE",
            target_cgroup: "/sys/fs/cgroup/workloads/auth-worker-03",
            consequence_certificate: {
              affected_nodes: 1,
              essential_service: false,
              causal_root_evidence: "b3:8e29f4c1a70091e2...",
            },
            execution_authority: "NONE",
          },
        },
        {
          zone: 3,
          verdict: "MINTING",
          verdictClass: "verdict-active",
          zoneState: "CAPABILITY O5",
          title: "Zone 3A Policy Authority Independently Mints Scoped Capability",
          objectTag: "O5 · Capability Token",
          wireTitle: "O5 · Scoped CapabilityToken (5s Lease)",
          summary:
            "kargus-auth independently evaluates policy epochs, blast-radius ceilings, and proposer SPIFFE identity. Only after passing all policy predicates does it mint a short-lived, single-target, nonce-bound capability token O5.",
          invariant:
            "INV-AUTH-02: Capabilities are bound to one exact 5-tuple ProcessAnchor, one target cgroup, a monotonic anti-replay nonce, and a strict 5,000 ms lease TTL.",
          privilege: "Policy Authority (No Kernel Exec)",
          crypto: "Ed25519 Capability + DPoP",
          outcome: "Minted -> Zone 3E",
          payload: {
            object: "O5_CAPABILITY_TOKEN",
            issuer: "spiffe://kargus.mesh/authority/cell-07",
            audience: "spiffe://kargus.mesh/node/node-03/pep",
            action: "CGROUP_V2_FREEZE",
            nonce: "00000000-0000-0000-0000-0000000004f2",
            policy_epoch: 14,
            lease_ttl_ms: 5000,
            max_blast_radius: 1,
          },
        },
        {
          zone: 4,
          verdict: "ADMITTED & CONTAINED",
          verdictClass: "verdict-admit",
          zoneState: "CONTAINED O6",
          title: "Zone 3E Target PEP Verifies Phi_admit, Freezes Cgroup & Seals Audit",
          objectTag: "O6 · Sealed Audit",
          wireTitle: "O6 · BLAKE3 Hash-Chained Audit Receipt",
          summary:
            "kargus-pep performs local admission gate Phi_admit (dual DSSE + DPoP verification, sliding-bitmask replay check, live /proc TOCTOU pin), writes 1 to cgroup.freeze, and commits an immutable BLAKE3 hash-chained audit record O6.",
          invariant:
            "PHI_ADMIT: Actuation occurs strictly after local target-side verification and durable WAL commit. Lease expiry auto-recovers via watchdog if authority partitions.",
          privilege: "Scoped Target Actuator",
          crypto: "Dual Ed25519 + BLAKE3 WAL",
          outcome: "CONTAINED (Zero Side-Effects Outside Cgroup)",
          payload: {
            object: "O6_AUDIT_RECEIPT",
            admission_gate: "PHI_ADMIT_PASSED",
            actuator: "cgroup_v2_freeze",
            target_cgroup: "/sys/fs/cgroup/workloads/auth-worker-03",
            freeze_state: "FROZEN",
            prev_audit_hash: "b3:11a9c0f38e...",
            curr_audit_hash: "b3:7f42e81b4c...",
            watchdog_recovery_lease_ms: 5000,
          },
        },
      ],
    },

    compromised_z2: {
      finalStatus: "veto",
      vetoAt: 3,
      stages: [
        {
          zone: 0,
          verdict: "PEACETIME",
          verdictClass: "verdict-active",
          zoneState: "NO THREAT",
          title: "Zone 0 Kernel Observes Normal Peacetime Activity",
          objectTag: "O1 · Normal Exec",
          wireTitle: "O1 · Peacetime Baseline",
          summary:
            "Healthy workloads are running normally on node-03. No malicious binary execution or anomalous socket event occurred in the kernel.",
          invariant: "Zone 0 emits immutable factual observations only; it never synthesizes security verdicts.",
          privilege: "Ring-0 Read-Only Probe",
          crypto: "64B Aligned Ringbuf",
          outcome: "Normal Stream -> Zone 1",
          payload: {
            object: "O1_RAW_OBSERVATION",
            hook: "lsm/bprm_check_security",
            payload_path: "/usr/bin/healthcheck",
            status: "BENIGN_BASELINE",
          },
        },
        {
          zone: 1,
          verdict: "OBSERVED",
          verdictClass: "verdict-active",
          zoneState: "SIGNED O2",
          title: "Zone 1 Delivers Authentic Peacetime Evidence",
          objectTag: "O2 · Benign DSSE",
          wireTitle: "O2 · Benign Signed Evidence",
          summary:
            "kargus-obs signs the routine healthcheck observation with its node Ed25519 key. No anomaly or threat indicators exist in O2.",
          invariant: "Evidence signatures are bound to Zone 1 keys; Zone 2 cannot forge a Zone 1 observation signature.",
          privilege: "Unprivileged Observer",
          crypto: "Ed25519 DSSE",
          outcome: "Delivered -> Zone 2",
          payload: {
            object: "O2_SIGNED_EVIDENCE",
            spiffe_id: "spiffe://kargus.mesh/node/node-03/obs",
            binary: "/usr/bin/healthcheck",
            blake3_digest: "b3:091c77f0aa...",
          },
        },
        {
          zone: 2,
          verdict: "ATTACK INJECTED",
          verdictClass: "verdict-veto",
          zoneState: "COMPROMISED!",
          title: "Compromised Zone 2 Assessor Emits Forged Freeze Proposal",
          objectTag: "O4 · Forged Proposal",
          wireTitle: "O4 · Malicious Proposal (No Valid Evidence Proof)",
          summary:
            "Assume an attacker gains RCE inside the C++20 assessment service and tries to DoS production by proposing a fleet-wide freeze targeting postgres-primary with a fabricated evidence hash.",
          invariant: "Threat model assumption: Zone 2 is untrusted for actuation and holds zero kernel or cgroup privileges.",
          privilege: "Unprivileged (Compromised)",
          crypto: "Cannot Forge Zone 1 Key",
          outcome: "Sent -> Zone 3A Authority",
          payload: {
            object: "O4_ACTION_PROPOSAL",
            attacker_action: "CGROUP_V2_FREEZE",
            target_cgroup: "/sys/fs/cgroup/workloads/postgres-primary",
            claimed_evidence_digest: "b3:ffffffff_FABRICATED_DIGEST",
            consequence_certificate: "MISSING_OR_INVALID_SIGNATURE",
          },
        },
        {
          zone: 3,
          verdict: "FAIL-CLOSED VETO @ ZONE 3A",
          verdictClass: "verdict-veto",
          zoneState: "VETOED",
          title: "Zone 3A Authority Rejects Forged Proposal — Zero Capability Minted",
          objectTag: "DENY · No O5 Minted",
          wireTitle: "Zone 3A Policy Authority Rejection",
          summary:
            "kargus-auth refuses to mint a capability token: the referenced O2 evidence digest fails DSSE verification against Zone 1's public key ring, and the proposal violates policy invariants. Zone 3E is never even reached.",
          invariant:
            "AXIOM (Evidence != Authority): A compromised analyzer cannot turn fabricated scores into executable capabilities. Zero packets reach the target PEP.",
          privilege: "Independent Policy Authority",
          crypto: "DSSE Key-Ring Verification Failed",
          outcome: "FAIL-CLOSED VETO (0 Workloads Affected)",
          payload: {
            decision: "VETO_FAIL_CLOSED",
            rejected_at: "ZONE_3A_POLICY_AUTHORITY",
            reason_code: "ERR_UNVERIFIED_EVIDENCE_CHAIN",
            capability_minted: false,
            target_pep_notified: false,
            audit_logged: true,
          },
        },
        {
          zone: 4,
          verdict: "UNTOUCHED (BLOCKED)",
          verdictClass: "verdict-veto",
          zoneState: "UNREACHED",
          title: "Zone 3E Target PEP Never Receives a Capability Token",
          objectTag: "NO ACTUATION",
          wireTitle: "Target PEP State (Unchanged)",
          summary:
            "Because Zone 3A vetoed the forged proposal, Zone 3E never receives an O5 token and postgres-primary continues serving traffic with zero interruption.",
          invariant: "Even if the attacker bypassed Zone 3A and hit pep.sock directly, Zone 3E rejects any request lacking a valid Authority Ed25519 signature.",
          privilege: "Scoped Target Actuator",
          crypto: "Zero Valid Token Present",
          outcome: "Workload 100% Unaffected",
          payload: {
            pep_state: "IDLE_PROTECTED",
            target_workload: "postgres-primary",
            cgroup_freeze_state: "THAWED (RUNNING)",
          },
        },
      ],
    },

    dsse_replay: {
      finalStatus: "veto",
      vetoAt: 4,
      stages: [
        {
          zone: 0,
          verdict: "HISTORICAL",
          verdictClass: "verdict-active",
          zoneState: "PRIOR O1",
          title: "Previously Legitimate Event Captured Earlier in Epoch 12",
          objectTag: "O1 · Stale Event",
          wireTitle: "O1 · Historical Observation",
          summary:
            "Earlier in the session, a legitimate containment event was captured and already resolved. An on-path adversary records the signed capability envelope to replay it later.",
          invariant: "Captured envelopes carry monotonic nonces, policy epochs, and strict TTL leases.",
          privilege: "Ring-0 Read-Only Probe",
          crypto: "Historical Record",
          outcome: "Previously Processed",
          payload: {
            object: "O1_RAW_OBSERVATION",
            historical_epoch: 12,
            original_nonce: "00000000-0000-0000-0000-0000000003a1",
          },
        },
        {
          zone: 1,
          verdict: "MULTISIG CHECK",
          verdictClass: "verdict-active",
          zoneState: "SIG CEILING <= 8",
          title: "Adversary Pads Envelope with 12 Bogus Signatures (CPU DoS Attempt)",
          objectTag: "O2 · Multisig Flood",
          wireTitle: "Ingress Bounded Signature Guard",
          summary:
            "To exhaust verification CPU or sneak a replayed envelope past the mesh, the attacker appends 12 bogus DSSE signatures and replays a previously spent nonce.",
          invariant:
            "SEC-CRYPTO-04: Envelopes with >8 DSSE signatures are rejected in O(1) before cryptographic verification to prevent signature-verification CPU exhaustion.",
          privilege: "Zone 1 / Mesh Ingress",
          crypto: "O(1) Signature Fan-Out Cap",
          outcome: "Flagged / Replay Tested at PEP",
          payload: {
            attack_vector: "DSSE_MULTISIG_DOS_AND_REPLAY",
            attached_signatures: 12,
            max_allowed_signatures: 8,
            replayed_nonce: "00000000-0000-0000-0000-0000000003a1",
          },
        },
        {
          zone: 2,
          verdict: "ISOLATED",
          verdictClass: "verdict-active",
          zoneState: "NO RE-PROPOSAL",
          title: "Zone 2 Deduplication & Stale Epoch Guard Rejects Replay",
          objectTag: "O4 · None",
          wireTitle: "Zone 2 Monotonic Epoch Check",
          summary:
            "The C++20 receiver drops out-of-window and duplicate sequence envelopes before WAL write. The attacker instead attempts to inject the captured O5 token directly into Zone 3E.",
          invariant: "Deterministic replay/saturation rejection executes before durable disk writes.",
          privilege: "Unprivileged Assessor",
          crypto: "Epoch & Dedup Guard",
          outcome: "Attacker Tries Direct PEP Replay",
          payload: {
            assessor_check: "DROPPED_DUPLICATE_SEQUENCE",
            next_attacker_step: "DIRECT_REPLAY_TO_PEP_SOCK",
          },
        },
        {
          zone: 3,
          verdict: "KEY ROTATED",
          verdictClass: "verdict-active",
          zoneState: "EPOCH 14 ACTIVE",
          title: "Zone 3A Has Already Rotated to Policy Epoch 14",
          objectTag: "O5 · Replayed Token",
          wireTitle: "Stale Captured O5 Envelope",
          summary:
            "The authority's active policy epoch is now 14 and the old 5-second lease has expired. The attacker replays the stale Epoch 12 O5 token straight at kargus-pep.",
          invariant: "Zero-downtime key rotation (Theorem 24.1) retires old keys cleanly after grace expiry.",
          privilege: "Policy Authority",
          crypto: "Active Key Ring v14",
          outcome: "Replayed Envelope -> Zone 3E",
          payload: {
            replayed_token_epoch: 12,
            current_min_policy_epoch: 14,
            lease_expired: true,
          },
        },
        {
          zone: 4,
          verdict: "FAIL-CLOSED VETO @ ZONE 3E",
          verdictClass: "verdict-veto",
          zoneState: "REPLAY VETOED",
          title: "Zone 3E Sliding-Bitmask & Epoch Gate Rejects Replayed Token",
          objectTag: "VETO · Anti-Replay",
          wireTitle: "Phi_admit Replay & Multisig Rejection",
          summary:
            "kargus-pep rejects the replayed envelope on three independent checks: multisig fan-out > 8, policy_epoch < min_policy_epoch, and spent nonce bit set in persistent SlidingBitmaskReplayTracker.",
          invariant:
            "INV-PEP-REPLAY: Nonce bitmask state is crash-safe and persisted across restarts; replaying any valid historical token is mathematically impossible.",
          privilege: "Scoped Target Actuator",
          crypto: "Persistent SlidingBitmask + Epoch",
          outcome: "FAIL-CLOSED VETO (0 Actuations)",
          payload: {
            decision: "REJECTED_REPLAY_AND_STALE_EPOCH",
            failed_predicates: [
              "SIG_FANOUT_EXCEEDED (12 > 8)",
              "POLICY_EPOCH_STALE (12 < 14)",
              "NONCE_ALREADY_SPENT",
            ],
            actuation_performed: false,
          },
        },
      ],
    },

    blast_cap: {
      finalStatus: "veto",
      vetoAt: 4,
      stages: [
        {
          zone: 0,
          verdict: "CAPTURING",
          verdictClass: "verdict-active",
          zoneState: "CAPTURE O1",
          title: "Suspicious Socket Connect Detected on Core DNS Daemon",
          objectTag: "O1 · Connect Event",
          wireTitle: "O1 · kargus_connect_payload_raw",
          summary:
            "An anomalous outbound connection triggers lsm/socket_connect inside a cgroup hosting an essential cluster service (coredns-system).",
          invariant: "Zone 0 captures socket metadata without blocking essential kernel threads.",
          privilege: "Ring-0 Read-Only Probe",
          crypto: "64B Aligned Ringbuf",
          outcome: "Emitted -> Zone 1",
          payload: {
            object: "O1_RAW_OBSERVATION",
            hook: "lsm/socket_connect",
            target_service: "coredns-system",
            dst_ip: "198.51.100.42",
            dst_port: 4444,
          },
        },
        {
          zone: 1,
          verdict: "SIGNING",
          verdictClass: "verdict-active",
          zoneState: "DSSE SIGNED",
          title: "Zone 1 Signs Authentic Observation Envelope",
          objectTag: "O2 · Signed DSSE",
          wireTitle: "O2 · Valid DSSE Evidence",
          summary:
            "kargus-obs signs the socket observation legitimately and forwards it over SPIFFE mTLS.",
          invariant: "Authentic evidence still cannot override local target safety boundaries.",
          privilege: "Unprivileged Observer",
          crypto: "Ed25519 DSSE",
          outcome: "Verified -> Zone 2",
          payload: {
            object: "O2_SIGNED_EVIDENCE",
            spiffe_id: "spiffe://kargus.mesh/node/node-07/obs",
            signature_valid: true,
          },
        },
        {
          zone: 2,
          verdict: "ASSESSING",
          verdictClass: "verdict-active",
          zoneState: "PROPOSAL O4",
          title: "Zone 2 Proposes Cgroup Freeze With Stale Topology View",
          objectTag: "O4 · Action Proposal",
          wireTitle: "O4 · Freeze Proposal (Outdated Topology)",
          summary:
            "Using a slightly stale cluster topology view, Zone 2 classifies the anomaly as high risk and proposes freezing the cgroup.",
          invariant: "Zone 2 proposals are advisory hypotheses, never imperative commands.",
          privilege: "Unprivileged Assessor",
          crypto: "Zero Actuation Privilege",
          outcome: "Proposed -> Zone 3A",
          payload: {
            object: "O4_ACTION_PROPOSAL",
            recommended_action: "CGROUP_V2_FREEZE",
            target_cgroup: "/sys/fs/cgroup/system.slice/coredns.service",
          },
        },
        {
          zone: 3,
          verdict: "MINTED",
          verdictClass: "verdict-active",
          zoneState: "TOKEN O5",
          title: "Zone 3A Mints Cryptographically Valid Capability Token",
          objectTag: "O5 · Valid Token",
          wireTitle: "O5 · Signed Capability (Before Local Target Check)",
          summary:
            "Zone 3A mints a cryptographically valid capability token with blast_radius=1 and dispatches it to node-07's PEP.",
          invariant: "Even a valid Authority token is subject to independent target-local safety vetoes.",
          privilege: "Policy Authority",
          crypto: "Valid Ed25519 Signature",
          outcome: "Dispatched -> Zone 3E",
          payload: {
            object: "O5_CAPABILITY_TOKEN",
            signature_valid: true,
            action: "CGROUP_V2_FREEZE",
            lease_ttl_ms: 5000,
          },
        },
        {
          zone: 4,
          verdict: "TARGET-LOCAL VETO @ ZONE 3E",
          verdictClass: "verdict-veto",
          zoneState: "PEP VETOED",
          title: "Zone 3E Target PEP Independently Vetoes Essential Service Freeze",
          objectTag: "VETO · Phi_10 Guard",
          wireTitle: "O6 · Refusal Receipt (Essential Service Protected)",
          summary:
            "kargus-pep checks local host ground truth before actuation: coredns.service is flagged is_essential_service=true and active blast-radius budget is saturated. PEP vetoes the valid token, keeps DNS online, and emits a signed refusal receipt O6.",
          invariant:
            "PHI_10 (Target Veto Sovereignty): Local PEP always holds final fail-closed veto power over essential services and blast-radius ceilings, preventing self-inflicted fleet outages.",
          privilege: "Scoped Target Actuator",
          crypto: "Signed Refusal Receipt O6",
          outcome: "VETOED — Service Preserved & Operator Alerted",
          payload: {
            object: "O6_AUDIT_RECEIPT",
            admission_gate: "REJECTED_ESSENTIAL_SERVICE_VETO",
            token_crypto_valid: true,
            local_is_essential_service: true,
            actuation_performed: false,
            fallback_action: "EMIT_HIGH_PRIORITY_ALERT_ONLY",
          },
        },
      ],
    },
  };

  /* Cache-line ABI definitions — exact bytes from kernel/bpf/include/kargus_bpf_common.h */
  const ABI_LINES = {
    line0: {
      title: "CACHE LINE 0 · OFFSET 0..63 (64 BYTES · EVENT HEADER)",
      assertText: "_Static_assert(offsetof(anchor) == 64)",
      fields: [
        { name: "magic", off: "0..3", size: 4, span: 2, type: "unsigned int", cat: "header", group: "Event Header", desc: "Fixed magic marker (KARGUS_EVENT_MAGIC) framing every ring buffer record.", sec: "Rejects corrupted or uninitialized ringbuf reads immediately before parsing." },
        { name: "event_type", off: "4..7", size: 4, span: 2, type: "unsigned int", cat: "header", group: "Event Header", desc: "Discriminator selecting which 512B union modality occupies bytes 128..639 (EXEC, CONNECT, FILE, LIFECYCLE, MMAP).", sec: "Prevents type-confusion across the kernel-to-Rust FFI boundary." },
        { name: "timestamp_ns", off: "8..15", size: 8, span: 4, type: "unsigned long long", cat: "header", group: "Event Header", desc: "Monotonic boottime nanosecond capture timestamp (t_e) sampled inside the BPF hook.", sec: "Anchors causal ordering against wall-clock tampering and NTP jumps." },
        { name: "sequence", off: "16..23", size: 8, span: 4, type: "unsigned long long", cat: "header", group: "Event Header", desc: "Per-CPU monotonic event sequence counter.", sec: "Exposes silent event drops or ring buffer overwrites to Zone 1 and Display_unit." },
        { name: "payload_len", off: "24..27", size: 4, span: 2, type: "unsigned int", cat: "header", group: "Event Header", desc: "Bounded byte length of populated data inside the 512B payload region.", sec: "Eliminates unbounded strlen scans in userspace parsers." },
        { name: "dropped_counter", off: "28..31", size: 4, span: 2, type: "unsigned int", cat: "header", group: "Event Header", desc: "Kernel snapshot of dropped events due to ring buffer pressure.", sec: "Enforces honest visibility: K-ARGUS never claims all-clear when kernel telemetry dropped." },
        { name: "ppid", off: "32..35", size: 4, span: 2, type: "unsigned int", cat: "header", group: "Event Header", desc: "Parent process TGID observed at hook execution time.", sec: "Feeds initial parent-child hints corroborated against fork lifecycle anchors." },
        { name: "uid", off: "36..39", size: 4, span: 2, type: "unsigned int", cat: "header", group: "Event Header", desc: "Process Real User ID captured from task credentials.", sec: "Detects unexpected privilege escalation transitions across exec/cred hooks." },
        { name: "gid", off: "40..43", size: 4, span: 2, type: "unsigned int", cat: "header", group: "Event Header", desc: "Process Real Group ID captured from task credentials.", sec: "Preserves full POSIX credential context at exact hook invocation time." },
        { name: "flags", off: "44..47", size: 4, span: 2, type: "unsigned int", cat: "header", group: "Event Header", desc: "Bitfield of KARGUS_EXEC_FLAG_* attributes (e.g., memfd / unlinked / truncated flags).", sec: "Surfaces fileless execution and truncation explicitly rather than silently discarding." },
        { name: "comm[16]", off: "48..63", size: 16, span: 8, type: "char[16]", cat: "header", group: "Event Header", desc: "Null-terminated 16-byte Linux task->comm short name, completing exact byte 64.", sec: "Exact 16B tail aligns the 5-tuple ProcessAnchor cleanly on Cache Line 1 (byte 64)." },
      ],
    },
    line1: {
      title: "CACHE LINE 1 · OFFSET 64..127 (64 BYTES · 5-TUPLE ANCHOR + t_o)",
      assertText: "_Static_assert(sizeof(anchor) == 56 && offsetof(payload) == 128)",
      fields: [
        { name: "host_boot_uuid[16]", off: "64..79", size: 16, span: 8, type: "unsigned char[16]", cat: "anchor", group: "5-Tuple Process Anchor", desc: "16-byte host boot UUID sourced from /proc/sys/kernel/random/boot_id.", sec: "Prevents cross-reboot PID and monotonic timestamp collisions in multi-node correlation." },
        { name: "cgroup_uuid[16]", off: "80..95", size: 16, span: 8, type: "unsigned char[16]", cat: "anchor", group: "5-Tuple Process Anchor", desc: "Native-endian cgroup v2 inode ID stored in the first 8 bytes (16B forward-compatible slot).", sec: "Binds every event to its exact kernel cgroup v2 containment scope." },
        { name: "pidfd_birth_nsec", off: "96..103", size: 8, span: 4, type: "unsigned long long", cat: "anchor", group: "5-Tuple Process Anchor", desc: "Monotonic task creation timestamp read directly from task->start_boottime.", sec: "Kills PID-reuse TOCTOU attacks: a recycled PID gets a strictly newer birth timestamp." },
        { name: "host_pid", off: "104..107", size: 4, span: 2, type: "unsigned int", cat: "anchor", group: "5-Tuple Process Anchor", desc: "Host root-namespace process PID (never container-local PID 1).", sec: "Eliminates container PID namespace aliasing across nested workloads." },
        { name: "reserved0", off: "108..111", size: 4, span: 2, type: "unsigned int", cat: "pad", group: "Explicit ABI Alignment", desc: "Explicit 4-byte zeroed padding so mnt_ns_id sits on an exact 8-byte boundary.", sec: "Guarantees identical Rust, C, and C++ struct layouts with zero compiler-inserted padding drift." },
        { name: "mnt_ns_id", off: "112..119", size: 8, span: 4, type: "unsigned long long", cat: "anchor", group: "5-Tuple Process Anchor", desc: "Mount namespace inode (task->nsproxy->mnt_ns->ns.inum), supporting Linux 6.11+ PROC_MNT_INIT_INO.", sec: "Pinned before opening /proc/<pid>/exe so chroot or mount-namespace swaps cannot spoof binary hashes." },
        { name: "observe_time_ns", off: "120..127", size: 8, span: 4, type: "unsigned long long", cat: "pad", group: "Cache-Line 1 Tail (t_o)", desc: "Kernel ringbuf commit timestamp (t_o), closing Cache Line 1 cleanly at byte 128.", sec: "Completes the 5-point temporal causality vector (t_e, t_o, t_r, t_p, t_v) without crossing cache line 2." },
      ],
    },
    line2: {
      title: "CACHE LINES 2–9 · OFFSET 128..639 (512 BYTES · MODALITY UNION)",
      assertText: "_Static_assert(sizeof(payload) == 512 && offsetof(payload) == 128)",
      unions: {
        exec: [
          { name: "payload[512]", off: "128..639", size: 512, span: 16, type: "unsigned char[512]", cat: "payload", group: "Exec Modality (bprm_check_security)", desc: "Null-terminated executable path buffer occupying 8 contiguous 64-byte cache lines (bytes 128..639).", sec: "Fixed upper bound satisfies the eBPF verifier stack/ringbuf constraints while avoiding dynamic allocation." },
        ],
        connect: [
          { name: "family / proto / ports", off: "128..143", size: 16, span: 4, type: "u16/u32 header", cat: "header", group: "Connect Modality (socket_connect)", desc: "Address family (AF_INET / AF_INET6), transport protocol, and network-order destination port.", sec: "Supports dual-stack IPv4/IPv6 network containment policies and XDP LPM trie rules." },
          { name: "addr_v4 / addr_v6[16]", off: "144..175", size: 32, span: 5, type: "u8[16] + metadata", cat: "payload", group: "Connect Modality", desc: "Fixed-width destination IPv4/IPv6 address and socket flags.", sec: "Zero variable-length parsing in ring-0; maps directly to XDP quarantine keys." },
          { name: "reserved / path[464]", off: "176..639", size: 464, span: 7, type: "char[464]", cat: "pad", group: "Connect Modality Tail", desc: "Unix domain socket path (AF_UNIX) or zeroed alignment tail to exact 512 bytes.", sec: "Captures local IPC socket probes (e.g., rogue attempts to touch pep.sock) inside the same 640B ABI." },
        ],
        lifecycle: [
          { name: "subtype / child_pid / exit", off: "128..151", size: 24, span: 4, type: "6 x unsigned int", cat: "header", group: "Lifecycle Modality (Fork/Exit/Cred)", desc: "Lifecycle subtype (FORK=1, EXIT=2, CRED=3), child_pid, exit_code, new_uid, new_gid, and _pad.", sec: "Tracks exact process creation, exit teardown, and credential escalation without polling /proc." },
          { name: "child_anchor (56B)", off: "152..207", size: 56, span: 6, type: "struct kargus_process_anchor_raw", cat: "anchor", group: "Embedded Child 5-Tuple Anchor", desc: "Full 56-byte canonical ProcessAnchor of the forked child process.", sec: "Links parent and child identities cryptographically inside Zone 2's causal DAG." },
          { name: "_reserved[432]", off: "208..639", size: 432, span: 6, type: "unsigned char[432]", cat: "pad", group: "512B Union Padding", desc: "Zeroed padding ensuring sizeof(kargus_lifecycle_payload_raw) == 512.", sec: "Enforces uniform 640-byte ringbuf slot stride across all modalities." },
        ],
        mmap: [
          { name: "prot / flags / mmap_flags", off: "128..143", size: 16, span: 4, type: "4 x unsigned int", cat: "header", group: "Mmap W^X Modality", desc: "Memory protection bits (PROT_READ | PROT_WRITE | PROT_EXEC), MAP_ANONYMOUS/PRIVATE flags, and path_len.", sec: "Detects W^X violations and anonymous executable shellcode mappings in real time." },
          { name: "addr / len / pgoff / _res", off: "144..175", size: 32, span: 4, type: "3 x u64 + u8[8]", cat: "anchor", group: "Mapping Geometry", desc: "Requested mapping address, length, file page offset, and 8-byte header alignment padding.", sec: "Provides exact virtual memory range context for forensic replay." },
          { name: "path[464]", off: "176..639", size: 464, span: 8, type: "char[464]", cat: "payload", group: "Backing File Path", desc: "Null-terminated backing file path (empty for anonymous executable regions).", sec: "Separates legitimate shared-library loads from anonymous RWX memory injections." },
        ],
      },
    },
  };

  const QUICKSTART = {
    demo: `git clone https://github.com/malikarpit/k-argus.git
cd k-argus
make demo`,
    rust: `# Format check, Clippy (-D warnings), and all 1,151 tests across 16 crates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace`,
    cpp: `# Build Zone 2 C++20 assessment core & run all 119 CTest + 6 daemon suites
cargo build --release -p kargus-crypto
cmake -S services/kargus-assess -B services/kargus-assess/build -DCMAKE_BUILD_TYPE=Release
cmake --build services/kargus-assess/build -j
ctest --test-dir services/kargus-assess/build --output-on-failure`,
    bpf: `# Verify exact 640B record, 56B anchor, and 64B cache-line offsets
make test-bpf-layout`,
  };

  /* ---------------- Theme Toggle ---------------- */
  const htmlEl = document.documentElement;
  const savedTheme = localStorage.getItem("kargus_theme");
  if (savedTheme === "light" || savedTheme === "dark") {
    htmlEl.setAttribute("data-theme", savedTheme);
  }
  const themeBtn = document.getElementById("themeToggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = htmlEl.getAttribute("data-theme") === "dark" ? "light" : "dark";
      htmlEl.setAttribute("data-theme", next);
      localStorage.setItem("kargus_theme", next);
    });
  }

  /* ---------------- Simulator State & Renderer ---------------- */
  let activeScenarioKey = "exec_contain";
  let activeStageIdx = 0;
  let timerId = null;

  const zonesGrid = document.getElementById("zonesGrid");
  const trackProgress = document.getElementById("trackProgress");
  const simStageCounter = document.getElementById("simStageCounter");
  const simVerdictPill = document.getElementById("simVerdictPill");
  const simPlayBtn = document.getElementById("simPlayBtn");
  const simPlayLabel = document.getElementById("simPlayLabel");
  const simSpeed = document.getElementById("simSpeed");

  function stopPlayback() {
    if (timerId !== null) {
      clearInterval(timerId);
      timerId = null;
    }
    simPlayLabel.textContent = "Play Simulation";
  }

  function renderSimulator() {
    const scenario = SCENARIOS[activeScenarioKey];
    const stage = scenario.stages[activeStageIdx];
    const total = scenario.stages.length;

    simStageCounter.textContent = `STAGE ${activeStageIdx + 1} / ${total}`;
    simVerdictPill.textContent = stage.verdict;
    simVerdictPill.className = `verdict-pill ${stage.verdictClass}`;

    const progressPct = (activeStageIdx / (total - 1)) * 100;
    trackProgress.style.width = `${progressPct}%`;

    zonesGrid.innerHTML = "";
    ZONES.forEach((z, idx) => {
      const st = scenario.stages[idx];
      const isVetoedHere = scenario.vetoAt === idx && activeStageIdx >= idx;
      const isBlockedAfterVeto = scenario.vetoAt !== null && idx > scenario.vetoAt && activeStageIdx >= scenario.vetoAt;

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "zone-node";
      btn.style.setProperty("--zone-color", z.color);
      if (idx < activeStageIdx) btn.classList.add("is-visited");
      if (idx === activeStageIdx) btn.classList.add("is-current");
      if (isVetoedHere) btn.classList.add("is-vetoed");
      if (isBlockedAfterVeto) btn.classList.add("is-blocked");
      btn.setAttribute("aria-pressed", String(idx === activeStageIdx));

      btn.innerHTML = `
        <div class="zone-top">
          <span class="zone-tag">${z.tag}</span>
          <span class="zone-obj">${z.obj}</span>
        </div>
        <div class="zone-name">${z.name}</div>
        <div class="zone-sub">${z.sub}</div>
        <div class="zone-state">${idx <= activeStageIdx ? st.zoneState : "WAITING"}</div>
      `;

      btn.addEventListener("click", () => {
        stopPlayback();
        activeStageIdx = idx;
        renderSimulator();
      });
      zonesGrid.appendChild(btn);
    });

    const zInfo = ZONES[stage.zone];
    document.getElementById("inspZoneLabel").textContent = `${zInfo.tag} · ${zInfo.name}`;
    document.getElementById("inspTitle").textContent = stage.title;
    document.getElementById("inspObjectTag").textContent = stage.objectTag;
    document.getElementById("inspSummary").textContent = stage.summary;
    document.getElementById("inspInvariant").textContent = stage.invariant;
    document.getElementById("inspPrivilege").textContent = stage.privilege;
    document.getElementById("inspCrypto").textContent = stage.crypto;
    document.getElementById("inspOutcome").textContent = stage.outcome;
    document.getElementById("inspWireTitle").textContent = stage.wireTitle;
    document.getElementById("inspPayload").textContent = JSON.stringify(stage.payload, null, 2);

    const invBox = document.getElementById("inspInvariantBox");
    invBox.classList.toggle("is-veto", stage.verdictClass === "verdict-veto");
  }

  document.querySelectorAll(".scenario-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      stopPlayback();
      document.querySelectorAll(".scenario-tab").forEach((t) => {
        t.classList.remove("is-active");
        t.setAttribute("aria-selected", "false");
      });
      tab.classList.add("is-active");
      tab.setAttribute("aria-selected", "true");
      activeScenarioKey = tab.dataset.scenario;
      activeStageIdx = 0;
      renderSimulator();
    });
  });

  simPlayBtn.addEventListener("click", () => {
    if (timerId !== null) {
      stopPlayback();
      return;
    }
    const scenario = SCENARIOS[activeScenarioKey];
    if (activeStageIdx >= scenario.stages.length - 1) {
      activeStageIdx = 0;
      renderSimulator();
    }
    simPlayLabel.textContent = "Pause";
    const interval = Number(simSpeed.value) || 1500;
    timerId = setInterval(() => {
      const sc = SCENARIOS[activeScenarioKey];
      if (activeStageIdx < sc.stages.length - 1) {
        activeStageIdx += 1;
        renderSimulator();
      } else {
        stopPlayback();
      }
    }, interval);
  });

  document.getElementById("simPrevBtn").addEventListener("click", () => {
    stopPlayback();
    activeStageIdx = Math.max(0, activeStageIdx - 1);
    renderSimulator();
  });

  document.getElementById("simNextBtn").addEventListener("click", () => {
    stopPlayback();
    const max = SCENARIOS[activeScenarioKey].stages.length - 1;
    activeStageIdx = Math.min(max, activeStageIdx + 1);
    renderSimulator();
  });

  document.getElementById("simResetBtn").addEventListener("click", () => {
    stopPlayback();
    activeStageIdx = 0;
    renderSimulator();
  });

  simSpeed.addEventListener("change", () => {
    if (timerId !== null) {
      stopPlayback();
      simPlayBtn.click();
    }
  });

  /* ---------------- Kernel ABI Explorer ---------------- */
  let activeAbiLine = "line0";
  let activeUnion = "exec";
  let activeFieldIdx = 0;

  const abiByteGrid = document.getElementById("abiByteGrid");
  const unionPicker = document.getElementById("unionPicker");

  function getActiveAbiFields() {
    const cfg = ABI_LINES[activeAbiLine];
    return cfg.unions ? cfg.unions[activeUnion] : cfg.fields;
  }

  function renderAbiDetail(field) {
    document.getElementById("abiFieldGroup").textContent = field.group;
    document.getElementById("abiFieldName").textContent = field.name;
    document.getElementById("abiFieldRange").textContent = `bytes ${field.off}`;
    document.getElementById("abiFieldSize").textContent = `${field.size} B`;
    document.getElementById("abiFieldType").textContent = field.type;
    document.getElementById("abiFieldDesc").textContent = field.desc;
    document.getElementById("abiFieldSecurity").textContent = field.sec;
  }

  function renderAbi() {
    const cfg = ABI_LINES[activeAbiLine];
    const fields = getActiveAbiFields();
    if (activeFieldIdx >= fields.length) activeFieldIdx = 0;

    document.getElementById("abiLineTitle").textContent = cfg.title;
    document.getElementById("abiAssertTag").textContent = cfg.assertText;
    unionPicker.hidden = !cfg.unions;

    abiByteGrid.innerHTML = "";
    fields.forEach((f, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `byte-block cat-${f.cat}`;
      if (idx === activeFieldIdx) btn.classList.add("is-selected");
      btn.style.gridColumn = `span ${f.span}`;
      btn.setAttribute("role", "listitem");
      btn.innerHTML = `
        <span class="bb-off">${f.off}</span>
        <span class="bb-name">${f.name}</span>
        <span class="bb-size">${f.size}B</span>
      `;
      btn.addEventListener("click", () => {
        activeFieldIdx = idx;
        renderAbi();
      });
      abiByteGrid.appendChild(btn);
    });

    renderAbiDetail(fields[activeFieldIdx]);
  }

  document.querySelectorAll(".abi-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".abi-tab").forEach((t) => {
        t.classList.remove("is-active");
        t.setAttribute("aria-selected", "false");
      });
      tab.classList.add("is-active");
      tab.setAttribute("aria-selected", "true");
      activeAbiLine = tab.dataset.line;
      activeFieldIdx = 0;
      renderAbi();
    });
  });

  document.querySelectorAll("#unionPicker .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll("#unionPicker .chip").forEach((c) => c.classList.remove("is-active"));
      chip.classList.add("is-active");
      activeUnion = chip.dataset.union;
      activeFieldIdx = 0;
      renderAbi();
    });
  });

  /* ---------------- Console Screenshot Switcher ---------------- */
  const consoleShot = document.getElementById("consoleShot");
  document.querySelectorAll(".preview-switcher .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll(".preview-switcher .chip").forEach((c) => c.classList.remove("is-active"));
      chip.classList.add("is-active");
      consoleShot.src = chip.dataset.shot;
      consoleShot.alt = chip.dataset.alt;
    });
  });

  /* ---------------- Quick Start Tabs & Clipboard ---------------- */
  const qsCode = document.getElementById("qsCode");
  let activeQs = "demo";
  function renderQs() {
    qsCode.textContent = QUICKSTART[activeQs];
  }
  document.querySelectorAll(".qs-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".qs-tab").forEach((t) => {
        t.classList.remove("is-active");
        t.setAttribute("aria-selected", "false");
      });
      tab.classList.add("is-active");
      tab.setAttribute("aria-selected", "true");
      activeQs = tab.dataset.qs;
      renderQs();
    });
  });

  function bindCopy(btnId, getText) {
    const btn = document.getElementById(btnId);
    if (!btn) return;
    btn.addEventListener("click", async () => {
      const original = btn.textContent;
      try {
        await navigator.clipboard.writeText(getText());
        btn.textContent = "Copied!";
      } catch {
        btn.textContent = "Select & Copy";
      }
      setTimeout(() => {
        btn.textContent = original;
      }, 1500);
    });
  }

  bindCopy("copyWireBtn", () => document.getElementById("inspPayload").textContent);
  bindCopy("copyQsBtn", () => qsCode.textContent);

  /* Initial Render */
  renderSimulator();
  renderAbi();
  renderQs();
})();
