/* K-ARGUS Source-Accurate Four-Zone Debugger & 640B ABI Explorer
   All offsets, predicates, and enum codes mirror the repo at main. */
(function () {
  "use strict";

  const REPO = "https://github.com/malikarpit/k-argus/blob/main";

  const ZONES = [
    { id: "z0", tag: "ZONE 0", name: "Linux Kernel", sub: "eBPF LSM · 640B ringbuf", obj: "O1" },
    { id: "z1", tag: "ZONE 1", name: "Observation", sub: "kargus-obs · BLAKE3/DSSE", obj: "O2" },
    { id: "z2", tag: "ZONE 2", name: "C++20 Assessor", sub: "proto_decoder · unpriv", obj: "O4" },
    { id: "z3a", tag: "ZONE 3A", name: "Policy Authority", sub: "kargus-auth · 10s cap", obj: "O5" },
    { id: "z3e", tag: "ZONE 3E", name: "Target PEP", sub: "kargus-pep · Phi_admit", obj: "O6" },
  ];

  // Exact proto/kargus/v1/audit.proto enum codes
  const OUTCOMES = {
    ADMIT: { name: "EXECUTION_OUTCOME_ADMITTED_AND_ENFORCED", code: 1, cls: "is-admit" },
    DRY_RUN: { name: "EXECUTION_OUTCOME_DRY_RUN_ADMITTED", code: 2, cls: "is-warn" },
    SIG_INVALID: { name: "EXECUTION_OUTCOME_REJECTED_SIGNATURE_INVALID", code: 3, cls: "is-veto" },
    PRESENTER: { name: "EXECUTION_OUTCOME_REJECTED_PRESENTER_MISMATCH", code: 4, cls: "is-veto" },
    TARGET: { name: "EXECUTION_OUTCOME_REJECTED_TARGET_MISMATCH", code: 5, cls: "is-veto" },
    LEASE: { name: "EXECUTION_OUTCOME_REJECTED_LEASE_EXPIRED", code: 7, cls: "is-veto" },
    STALE_EPOCH: { name: "EXECUTION_OUTCOME_REJECTED_STALE_POLICY_EPOCH", code: 8, cls: "is-veto" },
    REPLAY: { name: "EXECUTION_OUTCOME_REJECTED_NONCE_REPLAYED", code: 9, cls: "is-veto" },
    LOCAL_VETO: { name: "EXECUTION_OUTCOME_REJECTED_LOCAL_INVARIANT_VETO", code: 10, cls: "is-veto" },
    UNAVAIL: { name: "EXECUTION_OUTCOME_REJECTED_ACTUATOR_UNAVAILABLE", code: 11, cls: "is-veto" },
    BLAST: { name: "EXECUTION_OUTCOME_REJECTED_BLAST_RADIUS_EXCEEDED", code: 12, cls: "is-veto" },
    CLOCK: { name: "EXECUTION_OUTCOME_REJECTED_CLOCK_UNCERTAIN", code: 19, cls: "is-veto" },
  };

  // Exact 10 predicates from crates/kargus-pep/src/admission.rs
  const GATES = [
    {
      id: "Φ_1",
      title: "DSSE Integrity & 20-Field Binding",
      detail: "Ed25519 PAE + schema version check",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L83-L160`,
      label: "admission.rs#L83",
      test: (f) => (f.has("zone2_forge") ? { outcome: OUTCOMES.SIG_INVALID, why: "bad Ed25519 / unverified O2 evidence chain" } : null),
    },
    {
      id: "Φ_2",
      title: "Presenter DPoP Proof",
      detail: "BLAKE3(O5) || t_exec · ≤100ms skew",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L165-L196`,
      label: "admission.rs#L165",
      test: (f) => (f.has("drop_dpop") ? { outcome: OUTCOMES.PRESENTER, why: "missing/skewed DPoP signature (>100ms)" } : null),
    },
    {
      id: "Φ_3",
      title: "5-Tuple ProcessAnchor Match",
      detail: "boot_uuid, cgroup, birth_ns, pid, mnt_ns",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L199-L225`,
      label: "admission.rs#L199",
      test: (f) => (f.has("pid_reuse") ? { outcome: OUTCOMES.TARGET, why: "pidfd_birth_nsec drifted (PID recycled)" } : null),
    },
    {
      id: "Φ_4",
      title: "Action & Resource Scope Bounds",
      detail: "ADR-0024 kill ban · protected CIDRs",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L228-L372`,
      label: "admission.rs#L239",
      test: (f) => {
        if (f.has("proc_terminate")) return { outcome: OUTCOMES.LOCAL_VETO, why: "PROCESS_TERMINATE banned locally (ADR-0024)" };
        if (f.has("mgmt_cidr")) return { outcome: OUTCOMES.LOCAL_VETO, why: "10.0.0.0/8 overlaps protected mgmt plane" };
        return null;
      },
    },
    {
      id: "Φ_5",
      title: "Freshness & Lease Ceiling",
      detail: "MAX_LEASE_DURATION_NS = 10s · adjtimex ≤50ms",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L375-L428`,
      label: "admission.rs#L401",
      test: (f) => {
        if (f.has("clock_uncertain")) return { outcome: OUTCOMES.CLOCK, why: "adjtimex(2) uncertainty > 50,000,000 ns" };
        if (f.has("lease_expired")) return { outcome: OUTCOMES.LEASE, why: "lease exceeds 10,000 ms ceiling or expired" };
        return null;
      },
    },
    {
      id: "Φ_6",
      title: "Policy / Topology / Incarnation Epoch",
      detail: "policy_epoch ≥ min · exact topology",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L431-L452`,
      label: "admission.rs#L444",
      test: (f) => (f.has("stale_epoch") ? { outcome: OUTCOMES.STALE_EPOCH, why: "token policy_epoch 12 < min_policy_epoch 14" } : null),
    },
    {
      id: "Φ_7",
      title: "Sliding-Bitmask Replay Filter",
      detail: "Read-only pre-commit check (1,024-bit)",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L455-L478`,
      label: "admission.rs#L457",
      test: (f) => (f.has("nonce_replay") ? { outcome: OUTCOMES.REPLAY, why: "nonce UUID / seq bit already set" } : null),
    },
    {
      id: "Φ_8",
      title: "Local Essential-Service Veto",
      detail: "is_essential_service && != SAFE_HOLD",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L481-L486`,
      label: "admission.rs#L483",
      test: (f) => (f.has("essential_svc") ? { outcome: OUTCOMES.LOCAL_VETO, why: "coredns marked is_essential_service=true" } : null),
    },
    {
      id: "Φ_9",
      title: "Actuator & Durable WAL Readiness",
      detail: "dry_run_mode exempt from WAL bit",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L489-L495`,
      label: "admission.rs#L493",
      test: (f) => (!f.has("dry_run") && f.has("wal_offline") ? { outcome: OUTCOMES.UNAVAIL, why: "durable_backend_ready() == false" } : null),
    },
    {
      id: "Φ_10",
      title: "Blast-Radius Ceiling",
      detail: "active_affected_nodes + 1 ≤ max",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L498-L506`,
      label: "admission.rs#L500",
      test: (f) => (f.has("blast_exceeded") ? { outcome: OUTCOMES.BLAST, why: "requested affected nodes (2) > max (1)" } : null),
    },
  ];

  // Exact 640-byte kargus_event_record offsets from kernel/bpf/include/kargus_bpf_common.h
  const ABI_LINES = {
    line0: {
      title: "CACHE LINE 0 · OFFSET 0..63 (64 BYTES · EVENT HEADER)",
      assertText: "_Static_assert(offsetof(anchor) == 64)",
      fields: [
        { name: "magic", off: "0..3", start: 0, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Event Header", desc: "Fixed marker KARGUS_EVENT_MAGIC (0x4B415247, ASCII \"KARG\").", sec: "Rejects uninitialized or corrupted ring buffer frames before parsing." },
        { name: "event_type", off: "4..7", start: 4, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Event Header", desc: "Discriminator selecting union variant at bytes 128..639 (1=EXEC, 2=CONNECT, 3=FILE, 4=LIFECYCLE, 5=MMAP).", sec: "Prevents cross-language type confusion across the C/Rust FFI boundary." },
        { name: "timestamp_ns", off: "8..15", start: 8, size: 8, span: 4, type: "unsigned long long", cat: "hdr", group: "Event Header", desc: "Monotonic boottime capture timestamp (t_e) sampled in the BPF hook.", sec: "Preserves causal ordering independent of wall-clock NTP jumps." },
        { name: "sequence", off: "16..23", start: 16, size: 8, span: 4, type: "unsigned long long", cat: "hdr", group: "Event Header", desc: "Monotonic per-CPU ringbuf sequence number.", sec: "Exposes gaps or dropped frames downstream to Zone 1 and Display_unit." },
        { name: "payload_len", off: "24..27", start: 24, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Event Header", desc: "Bounded byte length of populated payload inside bytes 128..639.", sec: "Eliminates unbounded strlen() scans in userspace decoders." },
        { name: "dropped_counter", off: "28..31", start: 28, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Event Header", desc: "Kernel snapshot of dropped ringbuf events under burst pressure.", sec: "Enforces honest visibility: never reports all-clear when telemetry dropped." },
        { name: "ppid", off: "32..35", start: 32, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Event Header", desc: "Parent process TGID captured at hook invocation.", sec: "Provides initial lineage hint corroborated against fork lifecycle records." },
        { name: "uid", off: "36..39", start: 36, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Event Header", desc: "Real user ID from task credentials.", sec: "Flags unexpected privilege transitions across exec/cred events." },
        { name: "gid", off: "40..43", start: 40, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Event Header", desc: "Real group ID from task credentials.", sec: "Completes POSIX credential context at capture time." },
        { name: "flags", off: "44..47", start: 44, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Event Header", desc: "KARGUS_EXEC_FLAG_* bitfield (FILELESS, PATH_TRUNCATED, INTERPRETER, ATTEMPT, COMMITTED, FAILED).", sec: "Surfaces memfd/fileless execution and truncation explicitly." },
        { name: "comm[16]", off: "48..63", start: 48, size: 16, span: 8, type: "char[16]", cat: "hdr", group: "Event Header", desc: "Null-terminated 16-byte Linux task->comm short name, closing byte 63.", sec: "Aligns the 5-tuple ProcessAnchor cleanly to Cache Line 1 (offset 64)." },
      ],
    },
    line1: {
      title: "CACHE LINE 1 · OFFSET 64..127 (64 BYTES · 5-TUPLE ANCHOR + t_o)",
      assertText: "_Static_assert(sizeof(anchor) == 56 && offsetof(payload) == 128)",
      fields: [
        { name: "host_boot_uuid[16]", off: "64..79", start: 64, size: 16, span: 8, type: "unsigned char[16]", cat: "anc", group: "5-Tuple Process Anchor", desc: "16-byte host boot ID from /proc/sys/kernel/random/boot_id.", sec: "Prevents cross-reboot PID and monotonic timestamp collisions." },
        { name: "cgroup_uuid[16]", off: "80..95", start: 80, size: 16, span: 8, type: "unsigned char[16]", cat: "anc", group: "5-Tuple Process Anchor", desc: "First 8 bytes hold native-endian cgroup v2 inode ID (16B forward-compatible slot).", sec: "Scopes every event and capability strictly to one cgroup v2." },
        { name: "pidfd_birth_nsec", off: "96..103", start: 96, size: 8, span: 4, type: "unsigned long long", cat: "anc", group: "5-Tuple Process Anchor", desc: "Monotonic task creation timestamp read from task->start_boottime.", sec: "Defeats PID-reuse TOCTOU: recycled PIDs always receive a newer birth timestamp (verified in recheck.rs via pidfd + nsfs 0x6e736673)." },
        { name: "host_pid", off: "104..107", start: 104, size: 4, span: 2, type: "unsigned int", cat: "anc", group: "5-Tuple Process Anchor", desc: "Host root-namespace PID (never container-local PID 1).", sec: "Eliminates PID-namespace aliasing across nested containers." },
        { name: "reserved0", off: "108..111", start: 108, size: 4, span: 2, type: "unsigned int", cat: "pad", group: "Explicit ABI Alignment", desc: "Explicit 4-byte zeroed padding aligning mnt_ns_id on an 8-byte boundary.", sec: "Locks identical struct layout across C, Rust, and C++20 compilers." },
        { name: "mnt_ns_id", off: "112..119", start: 112, size: 8, span: 4, type: "unsigned long long", cat: "anc", group: "5-Tuple Process Anchor", desc: "Mount namespace inode (task->nsproxy->mnt_ns->ns.inum).", sec: "Pinned before opening /proc/<pid>/exe so chroot/mount swaps cannot spoof digests." },
        { name: "observe_time_ns", off: "120..127", start: 120, size: 8, span: 4, type: "unsigned long long", cat: "pad", group: "Cache Line 1 Tail (t_o)", desc: "Kernel ringbuf commit timestamp (t_o), unioned with _reserved_pad[8].", sec: "Completes the temporal causality vector without spilling into Cache Line 2." },
      ],
    },
    line2: {
      title: "CACHE LINES 2–9 · OFFSET 128..639 (512 BYTES · 5-MODALITY UNION)",
      assertText: "_Static_assert(sizeof(*_payload_raw) == 512 && offsetof == 128)",
      unions: {
        exec: [
          { name: "payload[512]", off: "128..639", start: 128, size: 512, span: 16, type: "unsigned char[512]", cat: "pay", group: "Exec Modality (bprm_check_security)", desc: "Null-terminated executable path buffer filling 8 contiguous 64B cache lines.", sec: "Fixed upper bound satisfies eBPF verifier stack and ringbuf constraints." },
        ],
        connect: [
          { name: "family", off: "128..129", start: 128, size: 2, span: 2, type: "unsigned short", cat: "hdr", group: "Connect Modality", desc: "Address family (AF_INET, AF_INET6, AF_UNIX, etc.).", sec: "Prevents misinterpreting non-IP sockaddr structures." },
          { name: "dport", off: "130..131", start: 130, size: 2, span: 2, type: "unsigned short", cat: "hdr", group: "Connect Modality", desc: "Destination port in host byte order.", sec: "Canonical host-endian representation across x86_64 and arm64." },
          { name: "addrlen", off: "132..135", start: 132, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Connect Modality", desc: "Raw sockaddr length passed to connect(2).", sec: "Surfaces truncated sockaddr blind spots explicitly." },
          { name: "connect_flags", off: "136..139", start: 136, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Connect Modality", desc: "KARGUS_CONNECT_FLAG_* (TRUNCATED, NON_IP, UNSPEC, ZERO_ENDPOINT).", sec: "Marks ambiguous endpoints instead of silently dropping." },
          { name: "protocol", off: "140..143", start: 140, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Connect Modality", desc: "IP transport protocol (IPPROTO_TCP=6, IPPROTO_UDP=17).", sec: "Enables protocol-scoped XDP containment rules." },
          { name: "dst_ip[16]", off: "144..159", start: 144, size: 16, span: 6, type: "unsigned char[16]", cat: "pay", group: "Connect Modality", desc: "IPv4 (first 4 bytes) or IPv6 (full 16 bytes) destination address.", sec: "Maps directly into dual-stack XDP LPM trie keys." },
          { name: "unix_path[108]", off: "160..267", start: 160, size: 108, span: 8, type: "char[108]", cat: "pay", group: "Connect Modality (AF_UNIX)", desc: "UNIX domain socket path when family == AF_UNIX.", sec: "Detects unauthorized probes against local control sockets such as pep.sock." },
          { name: "_reserved[372]", off: "268..639", start: 268, size: 372, span: 8, type: "unsigned char[372]", cat: "pad", group: "512B Union Padding", desc: "Zeroed tail padding ensuring exact 512-byte union stride.", sec: "Maintains uniform 640B record stride across all modalities." },
        ],
        file: [
          { name: "open_flags", off: "128..131", start: 128, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "File Modality (file_open)", desc: "Kernel file->f_flags passed at open time.", sec: "Distinguishes read-only inspection from write/truncate intent." },
          { name: "mode", off: "132..135", start: 132, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "File Modality (file_open)", desc: "File mode / permission bits.", sec: "Flags world-writable or setuid-adjacent modifications." },
          { name: "file_flags", off: "136..139", start: 136, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "File Modality (file_open)", desc: "KARGUS_FILE_FLAG_* (PATH_TRUNCATED, DELETED, ANONYMOUS, DIRECTORY, WRITE_INTENT).", sec: "Surfaces deleted/memfd/write-intent opens cleanly." },
          { name: "path_len", off: "140..143", start: 140, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "File Modality (file_open)", desc: "Length of null-terminated path string.", sec: "Bounds userspace decoding strictly." },
          { name: "inode", off: "144..151", start: 144, size: 8, span: 4, type: "unsigned long long", cat: "anc", group: "File Identity", desc: "Target file inode number.", sec: "Prevents path-rename aliasing inside security correlation." },
          { name: "dev", off: "152..159", start: 152, size: 8, span: 4, type: "unsigned long long", cat: "anc", group: "File Identity", desc: "Target file device ID.", sec: "Pairs with inode for globally unique host file identity." },
          { name: "_reserved[16]", off: "160..175", start: 160, size: 16, span: 4, type: "unsigned char[16]", cat: "pad", group: "Header Padding", desc: "16-byte padding to align path buffer at byte 48 of union.", sec: "Keeps exact 512B layout parity with mmap_payload." },
          { name: "path[464]", off: "176..639", start: 176, size: 464, span: 12, type: "char[464]", cat: "pay", group: "Target File Path", desc: "Null-terminated file path string.", sec: "Supports bounded path policy checks without dynamic allocation." },
        ],
        lifecycle: [
          { name: "lifecycle_subtype", off: "128..131", start: 128, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Lifecycle Modality", desc: "FORK=1, EXIT=2, or CRED=3.", sec: "Tracks exact task birth, exit, and credential transitions." },
          { name: "child_pid", off: "132..135", start: 132, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Lifecycle Modality", desc: "Target or child host PID.", sec: "Pairs with embedded child_anchor for race-free lineage." },
          { name: "exit_code", off: "136..139", start: 136, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Lifecycle Modality", desc: "Process exit code / termination signal.", sec: "Feeds causal DAG process retirement." },
          { name: "new_uid", off: "140..143", start: 140, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Lifecycle Modality", desc: "New effective UID on CRED transition.", sec: "Detects privilege escalation without polling /proc." },
          { name: "new_gid", off: "144..147", start: 144, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Lifecycle Modality", desc: "New effective GID on CRED transition.", sec: "Records group privilege changes accurately." },
          { name: "_pad", off: "148..151", start: 148, size: 4, span: 2, type: "unsigned int", cat: "pad", group: "Alignment Pad", desc: "4-byte alignment pad before child_anchor.", sec: "Places child_anchor on an exact 8-byte boundary." },
          { name: "child_anchor (56B)", off: "152..207", start: 152, size: 56, span: 6, type: "struct kargus_process_anchor_raw", cat: "anc", group: "Embedded Child 5-Tuple Anchor", desc: "Full 56-byte canonical ProcessAnchor of the forked child.", sec: "Prevents orphan/PID-reuse spoofing in Zone 2's causal DAG." },
          { name: "_reserved[432]", off: "208..639", start: 208, size: 432, span: 14, type: "unsigned char[432]", cat: "pad", group: "512B Union Padding", desc: "Zeroed tail padding ensuring sizeof == 512.", sec: "Preserves uniform 640B ringbuf slot stride." },
        ],
        mmap: [
          { name: "prot", off: "128..131", start: 128, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Mmap W^X Modality", desc: "PROT_READ | PROT_WRITE | PROT_EXEC protection bits.", sec: "Detects simultaneous WRITE+EXEC (W^X) violations." },
          { name: "flags", off: "132..135", start: 132, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Mmap W^X Modality", desc: "MAP_SHARED / MAP_PRIVATE / MAP_ANONYMOUS flags.", sec: "Distinguishes anonymous executable regions from file-backed libraries." },
          { name: "mmap_flags", off: "136..139", start: 136, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Mmap W^X Modality", desc: "KARGUS_MMAP_FLAG_* (WX_VIOLATION, FILELESS, PATH_TRUNCATED, RANGE_UNAVAILABLE).", sec: "Surfaces ABI gaps and fileless shellcode explicitly." },
          { name: "path_len", off: "140..143", start: 140, size: 4, span: 2, type: "unsigned int", cat: "hdr", group: "Mmap W^X Modality", desc: "Backing path byte length.", sec: "Bounds userspace decoding." },
          { name: "addr", off: "144..151", start: 144, size: 8, span: 3, type: "unsigned long long", cat: "anc", group: "Mapping Geometry", desc: "Requested virtual address or hint.", sec: "Captures memory layout context for forensic replay." },
          { name: "len", off: "152..159", start: 152, size: 8, span: 3, type: "unsigned long long", cat: "anc", group: "Mapping Geometry", desc: "Requested mapping length in bytes.", sec: "Sizes suspicious anonymous allocations." },
          { name: "pgoff", off: "160..167", start: 160, size: 8, span: 3, type: "unsigned long long", cat: "anc", group: "Mapping Geometry", desc: "File offset in pages.", sec: "Tracks non-zero library offsets." },
          { name: "_reserved[8]", off: "168..175", start: 168, size: 8, span: 3, type: "unsigned char[8]", cat: "pad", group: "Header Padding", desc: "8-byte pad bringing header to 48 bytes.", sec: "Aligns path[464] consistently across modalities." },
          { name: "path[464]", off: "176..639", start: 176, size: 464, span: 12, type: "char[464]", cat: "pay", group: "Backing File Path", desc: "Null-terminated backing path (empty for anonymous mmap).", sec: "Separates normal shared libraries from fileless code injection." },
        ],
      },
    },
  };

  const PRESETS = {
    clean: { stage: 4, faults: [] },
    comp_z2: { stage: 3, faults: ["zone2_forge"] },
    replay_stale: { stage: 4, faults: ["multisig_flood", "stale_epoch", "nonce_replay"] },
    essential_veto: { stage: 4, faults: ["essential_svc"] },
  };

  /* ---------------- State ---------------- */
  let activeFaults = new Set();
  let activeStage = 4;
  let wireFormat = "json";
  let timerId = null;

  let activeAbiLine = "line0";
  let activeUnion = "exec";
  let activeFieldIdx = 0;

  // Mini 128-cell slice representing SlidingBitmaskReplayTracker (bitmask: [u64; 16])
  let baseSeq = 1042;
  const committedBits = new Set([101, 102, 103, 107, 109]);
  let lastDryBit = null;

  const $ = (id) => document.getElementById(id);

  function evaluatePipeline() {
    const z2Drop = activeFaults.has("multisig_flood");
    const z3aVeto = activeFaults.has("zone2_forge") && !z2Drop;
    let firstFailIdx = -1;
    let firstFail = null;

    const gateResults = GATES.map((g, i) => {
      if (z2Drop || z3aVeto) return { gate: g, status: "skip", info: null };
      if (firstFailIdx !== -1) return { gate: g, status: "skip", info: null };
      const res = g.test(activeFaults);
      if (res) {
        firstFailIdx = i;
        firstFail = { gate: g, ...res };
        return { gate: g, status: "fail", info: res };
      }
      if (i === 8 && activeFaults.has("dry_run") && activeFaults.has("wal_offline")) {
        return { gate: g, status: "warn", info: { why: "bypassed in dry_run_mode (no mutation)" } };
      }
      return { gate: g, status: "pass", info: null };
    });

    let outcome = activeFaults.has("dry_run") ? OUTCOMES.DRY_RUN : OUTCOMES.ADMIT;
    let failLink = `${REPO}/crates/kargus-pep/src/admission.rs#L72-L530`;
    let failLabel = "admission.rs#L72 ↗";
    let upstreamMsg = "";

    if (z2Drop) {
      outcome = OUTCOMES.SIG_INVALID;
      failLink = `${REPO}/services/kargus-assess/src/proto_decoder.cpp#L960-L1010`;
      failLabel = "proto_decoder.cpp#L960 ↗";
      upstreamMsg = "UPSTREAM DROP @ ZONE 2 (C++20): proto_decoder.cpp:960 rejects envelopes with signatures.size() >= 8 before Ed25519 verification runs. (Note: admission.rs checks .is_empty() only; Zone 3A live_basis.rs:350 enforces == 1.)";
    } else if (firstFail) {
      outcome = firstFail.outcome;
      failLink = firstFail.gate.src;
      failLabel = `${firstFail.gate.label} ↗`;
    }

    return { z2Drop, z3aVeto, gateResults, firstFail, outcome, failLink, failLabel, upstreamMsg };
  }

  function buildWirePayload(evalRes) {
    const birth = activeFaults.has("pid_reuse") ? 19488991044318 : 19488120499122;
    const base = {
      0: {
        object: "O1_RAW_OBSERVATION",
        magic: "0x4B415247 (\"KARG\")",
        record_bytes: 640,
        hook: activeFaults.has("mgmt_cidr") ? "lsm/socket_connect" : "lsm/bprm_check_security",
        dropped_counter: 0,
        anchor_offset: 64,
        anchor: {
          host_boot_uuid: "9a4f3c1e-7b2d-4e90-b411-50e1f8c30a12",
          cgroup_id: 418922,
          pidfd_birth_nsec: birth,
          host_pid: 4821,
          mnt_ns_id: 4026532418,
        },
        payload_offset: 128,
        path: activeFaults.has("essential_svc") ? "/usr/bin/coredns" : "/tmp/dropper_x64",
      },
      1: {
        object: "O2_SIGNED_EVIDENCE",
        spiffe_id: "spiffe://kargus.mesh/node/node-03/obs",
        blake3_digest: "b3:8e29f4c1a70091e2f90c3d1142ab88f0",
        sig_count: activeFaults.has("multisig_flood") ? 12 : 1,
        zone2_max_sigs: 8,
        dsse_alg: "Ed25519",
      },
      2: {
        object: evalRes.z2Drop ? "DROPPED_AT_PROTO_DECODER" : "O4_ACTION_PROPOSAL",
        assessor: "services/kargus-assess (C++20, unprivileged)",
        execution_authority: "NONE",
        decision: evalRes.z2Drop ? "REJECT: signatures.size() >= 8 (proto_decoder.cpp:960)" : "FORWARD_TO_ZONE_3A",
        recommended_action: activeFaults.has("proc_terminate") ? "PROCESS_TERMINATE" : "CGROUP_V2_FREEZE",
        forged_evidence: activeFaults.has("zone2_forge"),
      },
      3: {
        object: evalRes.z2Drop ? "UNREACHED" : evalRes.z3aVeto ? "VETOED_AT_ZONE_3A" : "O5_CAPABILITY_TOKEN",
        policy_epoch: activeFaults.has("stale_epoch") ? 12 : 14,
        min_policy_epoch: 14,
        lease_ttl_ms: activeFaults.has("lease_expired") ? 14000 : 5000,
        max_lease_ceiling_ms: 10000,
        target_resource: activeFaults.has("mgmt_cidr") ? "10.0.0.0/8" : "",
        nonce_uuid: activeFaults.has("nonce_replay") ? "00000000-0000-0000-0000-000000000439" : `00000000-0000-0000-0000-00000000${baseSeq.toString(16).padStart(4, "0")}`,
        blast_radius_max_nodes: 1,
        active_affected_nodes: activeFaults.has("blast_exceeded") ? 1 : 0,
      },
      4: {
        object: "O6_ACTION_AUDIT_RECORD",
        outcome: evalRes.outcome.name,
        outcome_code: evalRes.outcome.code,
        dry_run_mode: activeFaults.has("dry_run"),
        is_essential_service: activeFaults.has("essential_svc"),
        durable_wal_ready: !activeFaults.has("wal_offline"),
        clock_uncertainty_ns: activeFaults.has("clock_uncertain") ? 84000000 : 4200000,
        dpop_present: !activeFaults.has("drop_dpop"),
        failing_gate: evalRes.z2Drop ? "ZONE_2_PROTO_DECODER" : evalRes.firstFail ? evalRes.firstFail.gate.id : null,
        actuation_performed: evalRes.outcome.code === 1,
      },
    };
    return base[activeStage];
  }

  function buildHexDump() {
    const birthHex = activeFaults.has("pid_reuse") ? "9e 3c f2 89 bb 11 00 00" : "a2 d6 82 55 bb 11 00 00";
    return [
      "0000: 47 52 41 4b 01 00 00 00  88 9a 12 55 bb 11 00 00  |KARG.......U....|  magic=0x4B415247",
      "0010: 12 04 00 00 00 00 00 00  0e 00 00 00 00 00 00 00  |................|  seq=1042 len=14",
      "0020: d4 12 00 00 00 00 00 00  00 00 00 00 10 00 00 00  |................|  ppid uid gid flags",
      "0030: 64 72 6f 70 70 65 72 00  00 00 00 00 00 00 00 00  |dropper.........|  comm[16]",
      "0040: 9a 4f 3c 1e 7b 2d 4e 90  b4 11 50 e1 f8 c3 0a 12  |.O<.{-N...P.....|  host_boot_uuid[16]",
      "0050: 5a 64 06 00 00 00 00 00  00 00 00 00 00 00 00 00  |Zd..............|  cgroup_uuid[16]",
      `0060: ${birthHex}  d5 12 00 00 00 00 00 00  |................|  ${activeFaults.has("pid_reuse") ? "!! PID_BIRTH DRIFT !!" : "pidfd_birth_nsec + pid"}`,
      "0070: f2 01 00 f0 00 00 00 00  99 a4 12 55 bb 11 00 00  |...........U....|  mnt_ns_id + t_o",
      "0080: 2f 74 6d 70 2f 64 72 6f  70 70 65 72 5f 78 36 34  |/tmp/dropper_x64|  payload[0..15] (512B)",
    ].join("\n");
  }

  function renderBitGrid(evalRes) {
    const grid = $("bitGrid");
    grid.innerHTML = "";
    const replayIdx = 109;
    const collide = activeFaults.has("nonce_replay");
    const isDry = activeFaults.has("dry_run");
    const headIdx = baseSeq % 128;

    for (let i = 0; i < 128; i++) {
      const cell = document.createElement("div");
      cell.className = "bit-cell";
      if (committedBits.has(i)) cell.classList.add("b-set");
      if (collide && i === replayIdx) cell.className = "bit-cell b-collide";
      else if (isDry && lastDryBit === i && !committedBits.has(i)) cell.className = "bit-cell b-dry";
      cell.title = `bit ${i} (seq ${baseSeq - (headIdx - i)})`;
      grid.appendChild(cell);
    }

    $("replaySeq").textContent = String(baseSeq);
    const status = $("replayStatus");
    if (collide) {
      status.textContent = "COLLISION: bit 109 already set → REJECTED_NONCE_REPLAYED (9)";
      status.style.color = "var(--veto)";
    } else if (isDry) {
      status.textContent = "dry_run_mode: 0 bitmask mutations (INV-AUTH-05)";
      status.style.color = "var(--warn)";
    } else if (evalRes.outcome.code === 1) {
      status.textContent = "Committed cleanly after Φ_1..Φ_10 passed.";
      status.style.color = "var(--admit)";
    } else {
      status.textContent = "Vetoed prior to commit — replay bitmask unchanged.";
      status.style.color = "var(--muted)";
    }
  }

  function renderAll() {
    const evalRes = evaluatePipeline();

    // Global outcome pill
    const outEl = $("globalOutcome");
    outEl.textContent = `${evalRes.outcome.name} (${evalRes.outcome.code})`;
    outEl.className = `outcome-code ${evalRes.outcome.cls}`;

    // Fault buttons
    document.querySelectorAll(".fault-btn").forEach((b) => {
      b.setAttribute("aria-pressed", String(activeFaults.has(b.dataset.fault)));
    });

    // Preset highlight matches activeFaults exactly
    document.querySelectorAll(".preset-btn").forEach((b) => {
      const p = PRESETS[b.dataset.preset];
      const exact = p && p.faults.length === activeFaults.size && p.faults.every((f) => activeFaults.has(f));
      b.classList.toggle("is-active", Boolean(exact));
    });

    // Stepper
    $("stageCounter").textContent = `STAGE ${activeStage + 1}/5`;
    const stepper = $("zoneStepper");
    stepper.innerHTML = "";
    ZONES.forEach((z, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "zone-cell";

      let stateText = "PASS";
      let stateCls = "s-pass";
      const vetoHere = (evalRes.z2Drop && idx === 2) || (evalRes.z3aVeto && idx === 3) || (!evalRes.z2Drop && !evalRes.z3aVeto && evalRes.firstFail && idx === 4);
      const blockedAfter = (evalRes.z2Drop && idx > 2) || (evalRes.z3aVeto && idx > 3);

      if (blockedAfter) {
        stateText = "UNREACHED";
        stateCls = "s-wait";
        btn.classList.add("is-blocked");
      } else if (idx > activeStage) {
        stateText = "WAIT";
        stateCls = "s-wait";
      } else if (vetoHere) {
        stateText = "VETO";
        stateCls = "s-veto";
        btn.classList.add("is-veto");
      } else if (idx === 4 && activeFaults.has("dry_run") && !evalRes.firstFail) {
        stateText = "DRY-RUN";
        stateCls = "s-warn";
      }

      if (idx === activeStage) btn.classList.add("is-current");
      btn.innerHTML = `
        <div class="zc-top"><span>${z.tag}</span><span class="zc-obj">${z.obj}</span></div>
        <div class="zc-name">${z.name}</div>
        <div class="zc-state ${stateCls}">${stateText}</div>
      `;
      btn.addEventListener("click", () => {
        stopPlay();
        activeStage = idx;
        syncHash();
        renderAll();
      });
      stepper.appendChild(btn);
    });

    // Upstream notice
    const notice = $("upstreamNotice");
    if (evalRes.upstreamMsg) {
      notice.hidden = false;
      notice.textContent = evalRes.upstreamMsg;
    } else {
      notice.hidden = true;
    }

    // Failing source link
    const srcEl = $("failingSourceLink");
    srcEl.href = evalRes.failLink;
    srcEl.textContent = evalRes.failLabel;

    // Gate list
    const list = $("gateList");
    list.innerHTML = "";
    evalRes.gateResults.forEach((r) => {
      const li = document.createElement("li");
      li.className = `gate-row g-${r.status}`;
      const statusMap = { pass: "PASS", fail: "VETO", skip: "SKIP", warn: "EXEMPT" };
      const detailText = r.info && r.info.why ? r.info.why : r.gate.detail;
      li.innerHTML = `
        <span class="g-id">${r.gate.id}</span>
        <span class="g-status">${statusMap[r.status]}</span>
        <span class="g-desc"><strong>${r.gate.title}</strong><span>${detailText}</span></span>
        <a class="g-link" href="${r.gate.src}" target="_blank" rel="noopener noreferrer">src ↗</a>
      `;
      list.appendChild(li);
    });

    // Wire inspector
    const z = ZONES[activeStage];
    $("wireTitle").textContent = `${z.obj} · ${z.name}`;
    $("wireSub").textContent = z.sub;
    $("wirePayload").textContent = wireFormat === "hex" ? buildHexDump() : JSON.stringify(buildWirePayload(evalRes), null, 2);

    // Replay bitmask
    renderBitGrid(evalRes);

    // Re-sync ABI highlight with active faults
    renderAbi();
  }

  /* ---------------- ABI Grid ---------------- */
  function activeFaultFieldStart() {
    if (activeFaults.has("pid_reuse")) return 96; // pidfd_birth_nsec
    return null;
  }

  function getAbiFields() {
    const cfg = ABI_LINES[activeAbiLine];
    return cfg.unions ? cfg.unions[activeUnion] : cfg.fields;
  }

  function renderAbi() {
    const cfg = ABI_LINES[activeAbiLine];
    const fields = getAbiFields();
    if (activeFieldIdx >= fields.length) activeFieldIdx = 0;

    $("abiRulerTitle").textContent = cfg.title;
    $("abiAssertLabel").textContent = cfg.assertText;
    $("unionBar").hidden = !cfg.unions;

    const faultStart = activeFaultFieldStart();
    const grid = $("byteGrid");
    grid.innerHTML = "";
    fields.forEach((f, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `byte-block cat-${f.cat}`;
      if (idx === activeFieldIdx) btn.classList.add("is-selected");
      if (faultStart !== null && f.start === faultStart) btn.classList.add("is-fault");
      btn.style.gridColumn = `span ${f.span}`;
      btn.setAttribute("role", "listitem");
      btn.innerHTML = `<span class="bb-off">${f.off}</span><span class="bb-name">${f.name}</span><span class="bb-size">${f.size}B</span>`;
      btn.addEventListener("click", () => {
        activeFieldIdx = idx;
        renderAbi();
      });
      grid.appendChild(btn);
    });

    const f = fields[activeFieldIdx];
    $("abiFieldGroup").textContent = f.group;
    $("abiFieldRange").textContent = `bytes ${f.off}`;
    $("abiFieldName").textContent = f.name;
    $("abiFieldSize").textContent = `${f.size} B`;
    $("abiFieldType").textContent = f.type;
    $("abiFieldOff").textContent = String(f.start);
    $("abiFieldDesc").textContent = f.desc;
    $("abiFieldSec").textContent = f.sec;
  }

  /* ---------------- URL Hash Sync ---------------- */
  function syncHash() {
    const parts = [];
    if (activeFaults.size) parts.push(`fault=${[...activeFaults].join(",")}`);
    parts.push(`step=${activeStage}`);
    history.replaceState(null, "", `#${parts.join("&")}`);
  }

  function loadHash() {
    const raw = window.location.hash.replace(/^#/, "");
    if (!raw) return;
    const params = new URLSearchParams(raw);
    const f = params.get("fault");
    if (f) activeFaults = new Set(f.split(",").filter(Boolean));
    const s = parseInt(params.get("step"), 10);
    if (!Number.isNaN(s) && s >= 0 && s <= 4) activeStage = s;
    if (activeFaults.has("pid_reuse")) {
      activeAbiLine = "line1";
      activeFieldIdx = 2;
      syncAbiTabs();
    }
  }

  /* ---------------- Playback ---------------- */
  function stopPlay() {
    if (timerId !== null) {
      clearInterval(timerId);
      timerId = null;
    }
    const b = $("btnPlay");
    b.textContent = "PLAY";
    b.classList.remove("is-playing");
  }

  function togglePlay() {
    if (timerId !== null) {
      stopPlay();
      return;
    }
    if (activeStage >= 4) activeStage = 0;
    const b = $("btnPlay");
    b.textContent = "PAUSE";
    b.classList.add("is-playing");
    renderAll();
    timerId = setInterval(() => {
      if (activeStage < 4) {
        activeStage += 1;
        syncHash();
        renderAll();
      } else {
        stopPlay();
      }
    }, 1100);
  }

  function applyPreset(name) {
    stopPlay();
    const p = PRESETS[name];
    if (!p) return;
    activeFaults = new Set(p.faults);
    activeStage = p.stage;
    document.querySelectorAll(".preset-btn").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.preset === name);
    });
    if (activeFaults.has("pid_reuse")) {
      activeAbiLine = "line1";
      activeFieldIdx = 2;
      syncAbiTabs();
    }
    syncHash();
    renderAll();
  }

  function syncAbiTabs() {
    document.querySelectorAll(".abi-tab").forEach((t) => {
      const on = t.dataset.line === activeAbiLine;
      t.classList.toggle("is-active", on);
      t.setAttribute("aria-selected", String(on));
    });
  }

  /* ---------------- Event Bindings ---------------- */
  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
  });

  document.querySelectorAll(".fault-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      stopPlay();
      const key = btn.dataset.fault;
      if (activeFaults.has(key)) activeFaults.delete(key);
      else activeFaults.add(key);

      document.querySelectorAll(".preset-btn").forEach((p) => p.classList.remove("is-active"));
      if (key === "pid_reuse" && activeFaults.has("pid_reuse")) {
        activeAbiLine = "line1";
        activeFieldIdx = 2;
        syncAbiTabs();
      }
      if (key === "multisig_flood" && activeFaults.has("multisig_flood")) activeStage = 2;
      else activeStage = 4;
      syncHash();
      renderAll();
    });
  });

  $("btnPrev").addEventListener("click", () => { stopPlay(); activeStage = Math.max(0, activeStage - 1); syncHash(); renderAll(); });
  $("btnNext").addEventListener("click", () => { stopPlay(); activeStage = Math.min(4, activeStage + 1); syncHash(); renderAll(); });
  $("btnPlay").addEventListener("click", togglePlay);
  $("btnReset").addEventListener("click", () => { lastDryBit = null; applyPreset("clean"); });

  document.querySelectorAll(".fmt-btn[data-fmt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      wireFormat = btn.dataset.fmt;
      document.querySelectorAll(".fmt-btn[data-fmt]").forEach((b) => b.classList.toggle("is-active", b === btn));
      renderAll();
    });
  });

  $("commitReplayBtn").addEventListener("click", () => {
    const evalRes = evaluatePipeline();
    baseSeq += 1;
    const bit = baseSeq % 128;
    if (activeFaults.has("dry_run")) {
      lastDryBit = bit;
    } else if (evalRes.outcome.code === 1) {
      committedBits.add(bit);
    }
    renderAll();
  });

  document.querySelectorAll(".abi-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      activeAbiLine = tab.dataset.line;
      activeFieldIdx = 0;
      syncAbiTabs();
      renderAbi();
    });
  });

  document.querySelectorAll(".union-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeUnion = btn.dataset.union;
      activeFieldIdx = 0;
      document.querySelectorAll(".union-btn").forEach((b) => b.classList.toggle("is-active", b === btn));
      renderAbi();
    });
  });

  function bindCopy(id, fn) {
    const el = $(id);
    if (!el) return;
    el.addEventListener("click", async () => {
      const orig = el.textContent;
      try {
        await navigator.clipboard.writeText(fn());
        el.textContent = "COPIED";
      } catch {
        el.textContent = "SELECT";
      }
      setTimeout(() => { el.textContent = orig; }, 1300);
    });
  }
  bindCopy("copyWireBtn", () => $("wirePayload").textContent);
  bindCopy("copyRunBtn", () => $("runBlock").textContent);

  document.addEventListener("keydown", (e) => {
    if (["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
    if (e.key === "ArrowLeft") { stopPlay(); activeStage = Math.max(0, activeStage - 1); syncHash(); renderAll(); }
    else if (e.key === "ArrowRight") { stopPlay(); activeStage = Math.min(4, activeStage + 1); syncHash(); renderAll(); }
    else if (e.key === " ") { e.preventDefault(); togglePlay(); }
    else if (e.key.toLowerCase() === "r") { lastDryBit = null; applyPreset("clean"); }
    else if (e.key === "1") applyPreset("clean");
    else if (e.key === "2") applyPreset("comp_z2");
    else if (e.key === "3") applyPreset("replay_stale");
    else if (e.key === "4") applyPreset("essential_veto");
  });

  loadHash();
  renderAll();
})();
