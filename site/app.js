/* K-ARGUS Interactive Visual Engineering Essay — Client Engine
   Zero external dependencies; all specs grounded in the repo at main. */
(function () {
  "use strict";

  const REPO = "https://github.com/malikarpit/k-argus/blob/main";
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);

  /* =========================================================================
     FIGURE 1: Animated 4-Zone Packet Flow + Live Causal DAG + Phi_1..Phi_10
     ========================================================================= */
  const GATES = [
    { id: "Φ_1", label: "DSSE Integrity & 20-field binding", src: `${REPO}/crates/kargus-pep/src/admission.rs#L83-L160`, ref: "admission.rs#L83" },
    { id: "Φ_2", label: "Presenter DPoP proof (≤100ms skew)", src: `${REPO}/crates/kargus-pep/src/admission.rs#L165-L196`, ref: "admission.rs#L165" },
    { id: "Φ_3", label: "5-tuple ProcessAnchor match", src: `${REPO}/crates/kargus-pep/src/admission.rs#L199-L225`, ref: "admission.rs#L199" },
    { id: "Φ_4", label: "Action bounds & ADR-0024 kill ban", src: `${REPO}/crates/kargus-pep/src/admission.rs#L228-L372`, ref: "admission.rs#L239" },
    { id: "Φ_5", label: "Freshness & ≤10s lease ceiling", src: `${REPO}/crates/kargus-pep/src/admission.rs#L375-L428`, ref: "admission.rs#L401" },
    { id: "Φ_6", label: "Policy/topology/incarnation epoch", src: `${REPO}/crates/kargus-pep/src/admission.rs#L431-L452`, ref: "admission.rs#L444" },
    { id: "Φ_7", label: "1,024-bit sliding replay tracker", src: `${REPO}/crates/kargus-pep/src/admission.rs#L455-L478`, ref: "admission.rs#L457" },
    { id: "Φ_8", label: "Local essential-service veto", src: `${REPO}/crates/kargus-pep/src/admission.rs#L481-L486`, ref: "admission.rs#L483" },
    { id: "Φ_9", label: "Actuator & durable WAL readiness", src: `${REPO}/crates/kargus-pep/src/admission.rs#L489-L495`, ref: "admission.rs#L493" },
    { id: "Φ_10", label: "Blast-radius ceiling check", src: `${REPO}/crates/kargus-pep/src/admission.rs#L498-L506`, ref: "admission.rs#L500" },
  ];

  // Waypoint coordinates gliding cleanly along chamber top rail (y=45, zero text overlap)
  const WAYPOINTS = [
    { x: 113, y: 45, tag: "O1", color: "#4b4e57" },
    { x: 329, y: 45, tag: "O2", color: "#1d4ed8" },
    { x: 560, y: 45, tag: "O4", color: "#059669" },
    { x: 791, y: 45, tag: "O5", color: "#b45309" },
    { x: 1007, y: 45, tag: "O6", color: "#0f766e" },
  ];

  const SCENARIOS = {
    clean: {
      stopZone: 4,
      failGate: -1,
      dryRun: false,
      outcome: "ADMITTED_AND_ENFORCED (1)",
      outcomeCls: "is-admit",
      summary: "All 10 target-side admission predicates pass — cgroup.freeze executes and O6 audit seals cleanly.",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L528`,
      ref: "admission.rs#L528",
      dag: { verdict: "AFFECTED NODES: 1 / MAX 1", n2: "auth-worker-03", n3sub: "lsm/bprm_check", n3: "/tmp/dropper_x64", n4sub: "ADMITTED O6", n4: "CGROUP_V2_FREEZE", ok: true },
    },
    comp_z2: {
      stopZone: 3,
      failGate: -1,
      dryRun: false,
      outcome: "REJECTED_SIGNATURE_INVALID (3)",
      outcomeCls: "is-veto",
      summary: "Compromised Zone 2 emits a fabricated proposal — Zone 3A refuses to mint O5 because O2 evidence fails DSSE verification.",
      src: `${REPO}/crates/kargus-auth/src/live_basis.rs#L350`,
      ref: "live_basis.rs#L350",
      dag: { verdict: "FORGED O4 · BLOCKED @ Z3A", n2: "postgres-primary", n3sub: "FORGED DIGEST", n3: "unverified O2 ref", n4sub: "NO O5 MINTED", n4: "VETOED @ ZONE 3A", ok: false },
    },
    multisig: {
      stopZone: 2,
      failGate: -1,
      dryRun: false,
      outcome: "REJECTED_SIGNATURE_INVALID (3)",
      outcomeCls: "is-veto",
      summary: "Adversary pads O2 with 12 bogus signatures — Zone 2 C++20 proto_decoder.cpp:960 drops in O(1) before Ed25519 verification.",
      src: `${REPO}/services/kargus-assess/src/proto_decoder.cpp#L960-L1010`,
      ref: "proto_decoder.cpp#L960",
      dag: { verdict: "sig_count = 12 >= 8 · DROPPED", n2: "auth-worker-03", n3sub: "DSSE FANOUT DOS", n3: "12 signatures", n4sub: "Z2 EARLY DROP", n4: "std::nullopt", ok: false },
    },
    pid_reuse: {
      stopZone: 4,
      failGate: 2,
      dryRun: false,
      outcome: "REJECTED_TARGET_MISMATCH (5)",
      outcomeCls: "is-veto",
      summary: "PID 4821 exited and was recycled before enforcement — Φ_3 detects pidfd_birth_nsec drift and aborts cleanly.",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L199-L225`,
      ref: "admission.rs#L199",
      dag: { verdict: "BIRTH DRIFT · TOCTOU ABORT", n2: "pid 4821 (NEW)", n3sub: "bytes 96..103", n3: "birth_nsec mismatch", n4sub: "Φ_3 VETO", n4: "NO ACTUATION", ok: false },
    },
    essential: {
      stopZone: 4,
      failGate: 7,
      dryRun: false,
      outcome: "REJECTED_LOCAL_INVARIANT_VETO (10)",
      outcomeCls: "is-veto",
      summary: "Authority token is cryptographically valid, yet Zone 3E Φ_8 independently vetoes freezing essential service coredns.",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L481-L486`,
      ref: "admission.rs#L483",
      dag: { verdict: "is_essential_service = true", n2: "coredns.service", n3sub: "lsm/socket_connect", n3: "198.51.100.42:4444", n4sub: "Φ_8 LOCAL VETO", n4: "SERVICE PRESERVED", ok: false },
    },
    replay: {
      stopZone: 4,
      failGate: 5,
      dryRun: false,
      outcome: "REJECTED_STALE_POLICY_EPOCH (8)",
      outcomeCls: "is-veto",
      summary: "Captured Epoch 12 envelope replayed under active Epoch 14 — Φ_6 short-circuits before Φ_7 bitmask replay check.",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L431-L452`,
      ref: "admission.rs#L444",
      dag: { verdict: "epoch 12 < min_epoch 14", n2: "auth-worker-03", n3sub: "REPLAYED TOKEN", n3: "stale epoch + nonce", n4sub: "Φ_6 / Φ_7 VETO", n4: "0 ACTUATIONS", ok: false },
    },
    dry_run: {
      stopZone: 4,
      failGate: -1,
      dryRun: true,
      outcome: "DRY_RUN_ADMITTED (2)",
      outcomeCls: "is-warn",
      summary: "dry_run_mode evaluates every predicate without touching the durable replay bitmask or kernel cgroup (INV-AUTH-05).",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L511-L514`,
      ref: "admission.rs#L511",
      dag: { verdict: "SIDE-EFFECTS: 0 MUTATIONS", n2: "auth-worker-03", n3sub: "SIMULATION ONLY", n3: "/tmp/dropper_x64", n4sub: "DRY-RUN PASS", n4: "NO CGROUP WRITE", ok: true },
    },
  };

  let curScKey = "clean";
  let playing = !reducedMotion;
  let progress = 0; // 0..stopZone
  let lastTs = 0;
  let selectedGate = 0;

  function renderPhiBar(sc) {
    const bar = $("phiOpticalBar");
    bar.innerHTML = "";
    GATES.forEach((g, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "phi-node";
      btn.setAttribute("role", "listitem");

      let st = "PASS";
      if (sc.stopZone < 4) {
        btn.classList.add("is-skip");
        st = "SKIP";
      } else if (sc.failGate !== -1 && idx === sc.failGate) {
        btn.classList.add("is-fail");
        st = "VETO";
      } else if (sc.failGate !== -1 && idx > sc.failGate) {
        btn.classList.add("is-skip");
        st = "SKIP";
      } else if (sc.dryRun && idx === 8) {
        btn.classList.add("is-warn");
        st = "EXEMPT";
      } else {
        btn.classList.add("is-pass");
      }

      btn.innerHTML = `<strong>${g.id}</strong><span>${st}</span>`;
      btn.addEventListener("click", () => {
        selectedGate = idx;
        $("phiDetailLine").innerHTML = `${g.id} — ${g.label} · <a href="${g.src}" target="_blank" rel="noopener noreferrer">${g.ref} ↗</a>`;
      });
      bar.appendChild(btn);
    });

    const activeIdx = sc.failGate !== -1 ? sc.failGate : selectedGate;
    const g = GATES[activeIdx];
    $("phiDetailLine").innerHTML = `${g.id} — ${g.label} · <a href="${g.src}" target="_blank" rel="noopener noreferrer">${g.ref} ↗</a>`;
  }

  function applyScenarioUI(key) {
    curScKey = key;
    const sc = SCENARIOS[key];
    document.querySelectorAll(".sc-btn").forEach((b) => {
      const on = b.dataset.sc === key;
      b.classList.toggle("is-active", on);
      b.setAttribute("aria-selected", String(on));
    });

    $("flowSummaryText").textContent = sc.summary;
    const badge = $("flowOutcomeBadge");
    badge.textContent = sc.outcome;
    badge.className = `outcome-pill mono ${sc.outcomeCls}`;
    const srcLink = $("flowSourceLink");
    srcLink.href = sc.src;
    srcLink.textContent = `${sc.ref} ↗`;

    // Update Causal DAG
    $("dagVerdictText").textContent = sc.dag.verdict;
    $("dagVerdictText").setAttribute("fill", sc.dag.ok ? "#059669" : "#dc2626");
    $("dagNode2Title").textContent = sc.dag.n2;
    $("dagNode3Sub").textContent = sc.dag.n3sub;
    $("dagNode3Title").textContent = sc.dag.n3;
    $("dagNode4Sub").textContent = sc.dag.n4sub;
    $("dagNode4Title").textContent = sc.dag.n4;
    const n4Rect = document.querySelector("#dag-n4 rect");
    if (n4Rect) {
      n4Rect.setAttribute("fill", sc.dryRun ? "#fffbeb" : sc.dag.ok ? "#ecfdf5" : "#fef2f2");
      n4Rect.setAttribute("stroke", sc.dryRun ? "#b45309" : sc.dag.ok ? "#059669" : "#dc2626");
    }
    const n4Sub = $("dagNode4Sub");
    if (n4Sub) n4Sub.setAttribute("fill", sc.dryRun ? "#b45309" : sc.dag.ok ? "#047857" : "#dc2626");

    renderPhiBar(sc);
    progress = reducedMotion ? sc.stopZone : 0;
    updatePacketVisual();
  }

  function updatePacketVisual() {
    const sc = SCENARIOS[curScKey];
    const seg = Math.min(sc.stopZone, Math.floor(progress));
    const nextSeg = Math.min(sc.stopZone, seg + 1);
    const frac = progress - seg;
    const a = WAYPOINTS[seg];
    const b = WAYPOINTS[nextSeg];
    const x = a.x + (b.x - a.x) * frac;
    const y = a.y + (b.y - a.y) * frac;

    const pkt = $("packetDot");
    pkt.setAttribute("transform", `translate(${x.toFixed(1)}, ${y.toFixed(1)})`);
    const isVetoed = sc.outcomeCls === "is-veto" && progress >= sc.stopZone - 0.02;
    const fillCol = isVetoed ? "#dc2626" : sc.dryRun ? "#b45309" : a.color;
    pkt.querySelectorAll("circle")[1].setAttribute("fill", fillCol);
    pkt.querySelectorAll("circle")[0].setAttribute("fill", isVetoed ? "rgba(220,38,38,0.18)" : "rgba(29,78,216,0.14)");
    $("packetTag").textContent = a.tag;

    const burst = $("vetoBurst");
    if (isVetoed) {
      const stopPt = WAYPOINTS[sc.stopZone];
      burst.setAttribute("opacity", "1");
      $("vetoRing").setAttribute("cx", String(stopPt.x));
      $("vetoRing").setAttribute("cy", String(stopPt.y));
      $("vetoLabel").setAttribute("x", String(stopPt.x));
      $("vetoLabel").textContent = sc.stopZone === 2 ? "DROPPED @ Z2" : sc.stopZone === 3 ? "VETOED @ Z3A" : `VETO @ Φ_${sc.failGate + 1}`;
    } else {
      burst.setAttribute("opacity", "0");
    }

    // Highlight active/vetoed chambers & pause downstream buses on veto
    for (let b = 0; b < 4; b++) {
      const busEl = $(`bus-${b}`);
      if (!busEl) continue;
      busEl.classList.toggle("is-halted", isVetoed && b >= sc.stopZone);
    }
    for (let i = 0; i < 5; i++) {
      const rect = document.querySelector(`#chamber-${i} rect`);
      if (!rect) continue;
      if (isVetoed && i === sc.stopZone) {
        rect.setAttribute("stroke", "#dc2626");
        rect.setAttribute("stroke-width", "2.2");
      } else if (i === seg) {
        rect.setAttribute("stroke", "#1d4ed8");
        rect.setAttribute("stroke-width", "2");
      } else {
        rect.setAttribute("stroke", "#cbc6b8");
        rect.setAttribute("stroke-width", "1.5");
      }
    }
  }

  function tickFlow(ts) {
    if (!lastTs) lastTs = ts;
    const dt = Math.min(0.05, (ts - lastTs) / 1000);
    lastTs = ts;
    const sc = SCENARIOS[curScKey];
    if (playing) {
      progress += dt * 0.95;
      if (progress > sc.stopZone + 0.9) {
        progress = 0;
      }
      updatePacketVisual();
    }
    requestAnimationFrame(tickFlow);
  }

  document.querySelectorAll(".sc-btn").forEach((b) => {
    b.addEventListener("click", () => applyScenarioUI(b.dataset.sc));
  });
  $("flowPlayBtn").addEventListener("click", () => {
    playing = !playing;
    $("flowPlayBtn").textContent = playing ? "Pause" : "Play";
  });
  $("flowStepBtn").addEventListener("click", () => {
    playing = false;
    $("flowPlayBtn").textContent = "Play";
    const sc = SCENARIOS[curScKey];
    progress = progress >= sc.stopZone ? 0 : Math.min(sc.stopZone, Math.floor(progress) + 1);
    updatePacketVisual();
  });
  $("flowReplayBtn").addEventListener("click", () => {
    progress = 0;
    playing = true;
    $("flowPlayBtn").textContent = "Pause";
    updatePacketVisual();
  });

  /* =========================================================================
     FIGURE 2: Interactive Layered DSSE / Capability Envelope Dissection
     ========================================================================= */
  const ENV_LAYERS = [
    {
      tag: "LAYER 1 / 5",
      title: "SPIFFE mTLS 1.3 Transport",
      src: `${REPO}/crates/kargus-mesh/src/lib.rs`,
      ref: "kargus-mesh",
      desc: "Mutually authenticated TLS 1.3 channel enforcing strict single-URI SPIFFE SAN verification between Zone 1, Zone 2, Zone 3A, and Zone 3E.",
      fields: "spiffe_id: spiffe://kargus.mesh/node/node-03/obs\npolicy:    single-URI SAN required · TLS 1.3 only\nrole:      channel authenticity (≠ execution authority)",
      tamperOutcome: "Handshake dropped: untrusted/multi-SAN peer certificate rejected before payload decoding.",
    },
    {
      tag: "LAYER 2 / 5",
      title: "DSSE PAE v1 Framing",
      src: `${REPO}/services/kargus-assess/src/proto_decoder.cpp#L1010-L1020`,
      ref: "proto_decoder.cpp#L1010",
      desc: "Dead Simple Signing Envelope Pre-Authentication Encoding binds payload_type and payload length unambiguously, preventing cross-type signature confusion.",
      fields: "format:    \"DSSEv1 <len(type)> <type> <len(payload)> \"\ntype:      application/vnd.kargus.capability+proto\nlimit:     stack buffer (0 heap allocations in Zone 2)",
      tamperOutcome: "REJECTED_SIGNATURE_INVALID (3) — mismatched payload_type fails Φ_1 (admission.rs#L83).",
    },
    {
      tag: "LAYER 3 / 5",
      title: "Ed25519 Authority Signature",
      src: `${REPO}/services/kargus-assess/src/proto_decoder.cpp#L960`,
      ref: "proto_decoder.cpp#L960",
      desc: "Pure RFC 8032 Ed25519 signature verified against RotatablePublicKeyRing (OpenSSL 3.x ↔ ed25519-dalek). Zone 2 caps fan-out at <= 8 signatures; Zone 3A live_basis.rs:350 requires exactly 1.",
      fields: "alg:       Ed25519 (64-byte signature)\nkey_ring:  zero-downtime active/grace/revoked rotation\nfan_out:   <= 8 @ Zone 2 · == 1 @ Zone 3A",
      tamperOutcome: "REJECTED_SIGNATURE_INVALID (3) — forged/padded envelope rejected in O(1) at Zone 2 or Φ_1.",
    },
    {
      tag: "LAYER 4 / 5",
      title: "Presenter DPoP Proof-of-Possession",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L165-L196`,
      ref: "admission.rs#L165",
      desc: "Binds the forwarded O5 capability token to the exact presenter key and execution timestamp so stolen tokens cannot be replayed by another service.",
      fields: "message:   BLAKE3(envelope.payload) || t_exec (40 B)\nskew_max:  CLOCK_SKEW_TOLERANCE_NS = 100,000,000 ns\nbinding:   BLAKE3(presenter_pk) == presenter_key_hash",
      tamperOutcome: "REJECTED_PRESENTER_MISMATCH (4) — missing, mismatched, or >100 ms skewed DPoP rejected at Φ_2.",
    },
    {
      tag: "LAYER 5 / 5",
      title: "Protobuf O5 CapabilityToken",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L132-L154`,
      ref: "admission.rs#L132",
      desc: "Signed zero-ambiguity inner payload. All 20 identity, target, epoch, nonce, lease, recovery, and consequence-certificate fields are compared byte-for-byte against the decoded envelope.",
      fields: "lease_cap: MAX_LEASE_DURATION_NS = 10,000 ms\ntarget:    5-tuple ProcessAnchor (host_pid > 1)\nepochs:    policy_epoch >= min && exact topology\nanti-rep:  nonce_uuid + 1,024-bit SlidingBitmask",
      tamperOutcome: "REJECTED_SIGNATURE_INVALID (3) / REJECTED_LEASE_EXPIRED (7) — any mutated token field breaks Φ_1/Φ_5 binding.",
    },
  ];

  let activeLayer = 4;
  const tamperedLayers = new Set();

  function renderEnvelope() {
    document.querySelectorAll(".env-layer").forEach((el) => {
      const idx = Number(el.dataset.layer);
      el.classList.toggle("is-selected", idx === activeLayer);
      el.classList.toggle("is-tampered", tamperedLayers.has(idx));
    });
    const info = ENV_LAYERS[activeLayer];
    $("envLayerTag").textContent = info.tag;
    $("envSrcLink").href = info.src;
    $("envSrcLink").textContent = `${info.ref} ↗`;
    $("envTitle").textContent = info.title;
    $("envDesc").textContent = info.desc;
    $("envFields").innerHTML = info.fields.replace(/\n/g, "<br />");

    const verdict = $("envVerdict");
    if (tamperedLayers.has(activeLayer)) {
      verdict.className = "env-verdict is-fail mono";
      verdict.textContent = `TAMPER DETECTED → ${info.tamperOutcome}`;
    } else if (tamperedLayers.size > 0) {
      verdict.className = "env-verdict is-fail mono";
      verdict.textContent = `OUTER/INNER LAYER COMPROMISED (${tamperedLayers.size} active) → Actuation blocked fail-closed.`;
    } else {
      verdict.className = "env-verdict is-ok mono";
      verdict.textContent = "VERIFIED — All 5 envelope layers intact and cryptographically bound.";
    }
  }

  document.querySelectorAll(".env-layer").forEach((el) => {
    const activate = (e) => {
      e.stopPropagation();
      activeLayer = Number(el.dataset.layer);
      renderEnvelope();
    };
    el.addEventListener("click", activate);
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        activate(e);
      }
    });
  });
  $("envTamperBtn").addEventListener("click", () => {
    tamperedLayers.add(activeLayer);
    renderEnvelope();
  });
  $("envResetBtn").addEventListener("click", () => {
    tamperedLayers.clear();
    renderEnvelope();
  });

  /* =========================================================================
     FIGURE 3: Expanded 10-Layer 640B Cache-Line Memory Slab
     ========================================================================= */
  const SLAB_DATA = {
    line0: {
      title: "CACHE LINE 0 · OFFSET 0..63 (64 BYTES)",
      note: "Header Metadata",
      fields: [
        { name: "magic", off: "0..3", start: 0, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Fixed marker KARGUS_EVENT_MAGIC (0x4B415247, ASCII \"KARG\").", sec: "Rejects uninitialized or corrupted ring buffer frames before parsing." },
        { name: "event_type", off: "4..7", start: 4, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Union discriminator: 1=EXEC, 2=CONNECT, 3=FILE, 4=LIFECYCLE, 5=MMAP.", sec: "Prevents cross-language type confusion across the C/Rust FFI boundary." },
        { name: "timestamp_ns", off: "8..15", start: 8, size: 8, span: 4, cat: "hdr", type: "unsigned long long", desc: "Monotonic boottime capture stamp (t_e) sampled inside the BPF hook.", sec: "Immune to wall-clock NTP jumps and tampering." },
        { name: "sequence", off: "16..23", start: 16, size: 8, span: 4, cat: "hdr", type: "unsigned long long", desc: "Per-CPU monotonic ringbuf sequence number.", sec: "Exposes dropped frames honestly downstream." },
        { name: "payload_len", off: "24..27", start: 24, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Populated byte count inside bytes 128..639.", sec: "Eliminates unbounded strlen() scans in userspace." },
        { name: "dropped_counter", off: "28..31", start: 28, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Kernel snapshot of dropped events under burst pressure.", sec: "Never reports all-clear when ringbuf dropped telemetry." },
        { name: "ppid", off: "32..35", start: 32, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Parent TGID at hook execution time.", sec: "Corroborated against fork lifecycle records." },
        { name: "uid", off: "36..39", start: 36, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Real user ID from task credentials.", sec: "Detects privilege escalation transitions." },
        { name: "gid", off: "40..43", start: 40, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Real group ID from task credentials.", sec: "Completes POSIX credential context." },
        { name: "flags", off: "44..47", start: 44, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "KARGUS_EXEC_FLAG_* bitfield (FILELESS, TRUNCATED, INTERPRETER, FAILED).", sec: "Surfaces memfd/fileless execution explicitly." },
        { name: "comm[16]", off: "48..63", start: 48, size: 16, span: 8, cat: "hdr", type: "char[16]", desc: "Null-terminated Linux task->comm short name closing byte 63.", sec: "Aligns the 5-tuple ProcessAnchor cleanly to Cache Line 1 (offset 64)." },
      ],
    },
    line1: {
      title: "CACHE LINE 1 · OFFSET 64..127 (64 BYTES)",
      note: "56B ProcessAnchor + t_o",
      fields: [
        { name: "host_boot_uuid[16]", off: "64..79", start: 64, size: 16, span: 8, cat: "anc", type: "unsigned char[16]", desc: "16-byte host boot UUID from /proc/sys/kernel/random/boot_id.", sec: "Eliminates cross-reboot PID and monotonic timestamp collisions." },
        { name: "cgroup_uuid[16]", off: "80..95", start: 80, size: 16, span: 8, cat: "anc", type: "unsigned char[16]", desc: "First 8 bytes hold native-endian cgroup v2 inode ID.", sec: "Scopes every observation and capability to one cgroup v2." },
        { name: "pidfd_birth_nsec", off: "96..103", start: 96, size: 8, span: 4, cat: "anc", type: "unsigned long long", desc: "Monotonic task creation timestamp read from task->start_boottime.", sec: "Defeats PID-reuse TOCTOU: recycled PIDs always receive a newer birth stamp, verified in recheck.rs via pidfd + nsfs 0x6e736673." },
        { name: "host_pid", off: "104..107", start: 104, size: 4, span: 2, cat: "anc", type: "unsigned int", desc: "Host root-namespace PID (never container-local PID 1).", sec: "Eliminates PID-namespace aliasing." },
        { name: "reserved0", off: "108..111", start: 108, size: 4, span: 2, cat: "pad", type: "unsigned int", desc: "Explicit 4-byte zero padding aligning mnt_ns_id on 8 bytes.", sec: "Locks identical C, Rust, and C++20 struct layouts." },
        { name: "mnt_ns_id", off: "112..119", start: 112, size: 8, span: 4, cat: "anc", type: "unsigned long long", desc: "Mount namespace inode (task->nsproxy->mnt_ns->ns.inum).", sec: "Pinned before opening /proc/<pid>/exe to defeat mount swaps." },
        { name: "observe_time_ns", off: "120..127", start: 120, size: 8, span: 4, cat: "pad", type: "unsigned long long", desc: "Ringbuf commit timestamp (t_o), unioned with _reserved_pad[8].", sec: "Closes Cache Line 1 cleanly at byte 128." },
      ],
    },
    line2: {
      title: "CACHE LINES 2–9 · OFFSET 128..639 (512 BYTES)",
      note: "5-Modality Union",
      unions: {
        exec: [
          { name: "payload[512]", off: "128..639", start: 128, size: 512, span: 16, cat: "pay", type: "unsigned char[512]", desc: "Null-terminated executable path buffer filling 8 contiguous 64B cache lines.", sec: "Bounded size satisfies eBPF verifier constraints." },
        ],
        connect: [
          { name: "family", off: "128..129", start: 128, size: 2, span: 2, cat: "hdr", type: "unsigned short", desc: "Address family (AF_INET, AF_INET6, AF_UNIX).", sec: "Prevents misinterpreting non-IP sockaddr buffers." },
          { name: "dport", off: "130..131", start: 130, size: 2, span: 2, cat: "hdr", type: "unsigned short", desc: "Destination port in host byte order.", sec: "Canonical endian representation." },
          { name: "addrlen", off: "132..135", start: 132, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Length of raw sockaddr passed to connect(2).", sec: "Exposes truncated sockaddr blind spots." },
          { name: "connect_flags", off: "136..139", start: 136, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "KARGUS_CONNECT_FLAG_* (TRUNCATED, NON_IP, UNSPEC, ZERO_ENDPOINT).", sec: "Explicit uncertainty instead of silent drops." },
          { name: "protocol", off: "140..143", start: 140, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Transport protocol (IPPROTO_TCP=6, IPPROTO_UDP=17).", sec: "Protocol-scoped XDP containment." },
          { name: "dst_ip[16]", off: "144..159", start: 144, size: 16, span: 6, cat: "pay", type: "unsigned char[16]", desc: "IPv4 (first 4 bytes) or full IPv6 destination address.", sec: "Maps straight to dual-stack XDP LPM trie keys." },
          { name: "unix_path[108]", off: "160..267", start: 160, size: 108, span: 8, cat: "pay", type: "char[108]", desc: "UNIX domain socket path when family == AF_UNIX.", sec: "Catches rogue probes against local sockets like pep.sock." },
          { name: "_reserved[372]", off: "268..639", start: 268, size: 372, span: 8, cat: "pad", type: "unsigned char[372]", desc: "Zeroed tail padding ensuring exact 512B union size.", sec: "Uniform 640B ringbuf slot stride." },
        ],
        file: [
          { name: "open_flags", off: "128..131", start: 128, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Kernel file->f_flags.", sec: "Separates read-only inspection from write/truncate intent." },
          { name: "mode", off: "132..135", start: 132, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "File permission mode bits.", sec: "Flags unsafe write/setuid operations." },
          { name: "file_flags", off: "136..139", start: 136, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "KARGUS_FILE_FLAG_* (TRUNCATED, DELETED, ANONYMOUS, DIRECTORY, WRITE_INTENT).", sec: "Marks deleted/anonymous opens explicitly." },
          { name: "path_len", off: "140..143", start: 140, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Length of null-terminated file path.", sec: "Bounds userspace decoding." },
          { name: "inode", off: "144..151", start: 144, size: 8, span: 4, cat: "anc", type: "unsigned long long", desc: "Target file inode number.", sec: "Prevents path-rename aliasing." },
          { name: "dev", off: "152..159", start: 152, size: 8, span: 4, cat: "anc", type: "unsigned long long", desc: "Target device ID.", sec: "Unique (dev, inode) host identity." },
          { name: "_reserved[16]", off: "160..175", start: 160, size: 16, span: 4, cat: "pad", type: "unsigned char[16]", desc: "Header padding aligning path[464] at offset 48.", sec: "Matches mmap_payload layout." },
          { name: "path[464]", off: "176..639", start: 176, size: 464, span: 12, cat: "pay", type: "char[464]", desc: "Null-terminated target file path.", sec: "Zero-alloc path evaluation." },
        ],
        lifecycle: [
          { name: "lifecycle_subtype", off: "128..131", start: 128, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "FORK=1, EXIT=2, CRED=3.", sec: "Tracks task birth, exit, and cred shifts." },
          { name: "child_pid", off: "132..135", start: 132, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Child/target host PID.", sec: "Pairs with embedded child_anchor." },
          { name: "exit_code", off: "136..139", start: 136, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Process exit status or signal.", sec: "Drives DAG node retirement." },
          { name: "new_uid", off: "140..143", start: 140, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "New effective UID on CRED transition.", sec: "Detects privilege escalation." },
          { name: "new_gid", off: "144..147", start: 144, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "New effective GID on CRED transition.", sec: "Tracks group escalation." },
          { name: "_pad", off: "148..151", start: 148, size: 4, span: 2, cat: "pad", type: "unsigned int", desc: "4-byte alignment padding.", sec: "Aligns child_anchor on 8 bytes." },
          { name: "child_anchor (56B)", off: "152..207", start: 152, size: 56, span: 6, cat: "anc", type: "struct kargus_process_anchor_raw", desc: "Full 56-byte canonical ProcessAnchor of child.", sec: "Prevents orphan/PID-reuse spoofing in DAG." },
          { name: "_reserved[432]", off: "208..639", start: 208, size: 432, span: 14, cat: "pad", type: "unsigned char[432]", desc: "Zeroed tail padding to 512 bytes.", sec: "Uniform 640B record stride." },
        ],
        mmap: [
          { name: "prot", off: "128..131", start: 128, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "PROT_READ | PROT_WRITE | PROT_EXEC bits.", sec: "Catches W^X violations in real time." },
          { name: "flags", off: "132..135", start: 132, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "MAP_SHARED / PRIVATE / ANONYMOUS flags.", sec: "Flags anonymous executable regions." },
          { name: "mmap_flags", off: "136..139", start: 136, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "KARGUS_MMAP_FLAG_* bits.", sec: "Surfaces fileless shellcode and ABI gaps." },
          { name: "path_len", off: "140..143", start: 140, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Backing file path byte length.", sec: "Bounds userspace decoding." },
          { name: "addr", off: "144..151", start: 144, size: 8, span: 3, cat: "anc", type: "unsigned long long", desc: "Requested mapping address.", sec: "Forensic memory layout context." },
          { name: "len", off: "152..159", start: 152, size: 8, span: 3, cat: "anc", type: "unsigned long long", desc: "Requested mapping size.", sec: "Sizes suspicious anonymous regions." },
          { name: "pgoff", off: "160..167", start: 160, size: 8, span: 3, cat: "anc", type: "unsigned long long", desc: "File offset in pages.", sec: "Tracks library offsets." },
          { name: "_reserved[8]", off: "168..175", start: 168, size: 8, span: 3, cat: "pad", type: "unsigned char[8]", desc: "8-byte pad aligning path[464].", sec: "Matches file_payload alignment." },
          { name: "path[464]", off: "176..639", start: 176, size: 464, span: 12, cat: "pay", type: "char[464]", desc: "Null-terminated backing path.", sec: "Separates shared libs from fileless memory." },
        ],
      },
    },
  };

  let curSlab = "line0";
  let curUnion = "exec";
  let curFieldIdx = 0;
  let simPidRecycle = false;

  function renderSlab() {
    const cfg = SLAB_DATA[curSlab];
    const fields = cfg.unions ? cfg.unions[curUnion] : cfg.fields;
    if (curFieldIdx >= fields.length) curFieldIdx = 0;

    document.querySelectorAll(".slab-slice").forEach((s) => {
      const on = s.dataset.slab === curSlab;
      s.classList.toggle("is-active", on);
      s.setAttribute("aria-selected", String(on));
    });
    $("unionTabs").hidden = !cfg.unions;
    $("slabTitle").textContent = cfg.title;
    $("slabModalityNote").textContent = cfg.unions ? `Union: ${curUnion}` : cfg.note;

    const grid = $("slabByteGrid");
    grid.innerHTML = "";
    fields.forEach((f, idx) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = `sb-cell c-${f.cat}`;
      if (idx === curFieldIdx) b.classList.add("is-sel");
      if (simPidRecycle && f.start === 96) b.classList.add("is-pid-fault");
      b.style.gridColumn = `span ${f.span}`;
      b.setAttribute("role", "listitem");
      b.innerHTML = `<span class="sb-off">${f.off}</span><span class="sb-nm">${f.name}</span><span class="sb-sz">${f.size}B</span>`;
      b.addEventListener("click", () => { curFieldIdx = idx; renderSlab(); });
      grid.appendChild(b);
    });

    const f = fields[curFieldIdx];
    $("sfName").textContent = f.name;
    $("sfMeta").textContent = `bytes ${f.off} · ${f.size} B · ${f.type}`;
    $("sfDesc").textContent = f.desc;
    $("sfSec").textContent = simPidRecycle && f.start === 96
      ? "PID RECYCLE SIMULATION: captured birth_nsec=19488120499122 ≠ live=19488991044318 → Φ_3 rejects REJECTED_TARGET_MISMATCH (5)."
      : f.sec;
  }

  document.querySelectorAll(".slab-slice").forEach((s) => {
    s.addEventListener("click", () => { curSlab = s.dataset.slab; curFieldIdx = 0; renderSlab(); });
  });
  document.querySelectorAll(".u-btn").forEach((b) => {
    b.addEventListener("click", () => {
      curUnion = b.dataset.union;
      curFieldIdx = 0;
      document.querySelectorAll(".u-btn").forEach((x) => x.classList.toggle("is-active", x === b));
      renderSlab();
    });
  });
  $("pidRecycleBtn").addEventListener("click", () => {
    simPidRecycle = !simPidRecycle;
    $("pidRecycleBtn").setAttribute("aria-pressed", String(simPidRecycle));
    if (simPidRecycle) { curSlab = "line1"; curFieldIdx = 2; }
    renderSlab();
  });

  /* =========================================================================
     FIGURE 4: Interactive RSS Telemetry Hover & Leaky Baseline Toggle
     ========================================================================= */
  let showLeaky = false;
  $("toggleLeakyBtn").addEventListener("click", () => {
    showLeaky = !showLeaky;
    const btn = $("toggleLeakyBtn");
    btn.setAttribute("aria-pressed", String(showLeaky));
    btn.textContent = showLeaky ? "Hide leaky baseline" : "Show leaky baseline";
    $("leakyLine").setAttribute("opacity", showLeaky ? "1" : "0");
    $("leakyLabel").setAttribute("opacity", showLeaky ? "1" : "0");
  });

  const rssHit = $("rssHit");
  const rssSvg = $("rssChart");
  rssHit.addEventListener("mousemove", (e) => {
    const pt = rssSvg.getBoundingClientRect();
    const relX = Math.max(0, Math.min(1, ((e.clientX - pt.left) / pt.width * 520 - 56) / 444));
    const svgX = 56 + relX * 444;
    const calls = Math.round(relX * 2500);
    $("rssCross").setAttribute("x1", svgX.toFixed(1));
    $("rssCross").setAttribute("x2", svgX.toFixed(1));
    $("rssCross").setAttribute("opacity", "0.5");
    $("rssDot").setAttribute("cx", svgX.toFixed(1));
    $("rssDot").setAttribute("opacity", "1");
    $("rssTooltip").textContent = `call #${calls.toLocaleString()} · K-ARGUS RSS: 14,448 KB (Δ 0 KB)${showLeaky ? ` · leaky baseline ≈ +${Math.round(relX * 152)} KB` : ""}`;
  });
  rssHit.addEventListener("mouseleave", () => {
    $("rssCross").setAttribute("opacity", "0");
    $("rssDot").setAttribute("opacity", "0");
    $("rssTooltip").textContent = "Hover chart to scrub 2,500-call burst";
  });

  /* ---------------- Console Screenshot Switcher & Copy ---------------- */
  document.querySelectorAll(".shot-tabs .t-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".shot-tabs .t-btn").forEach((x) => x.classList.toggle("is-active", x === b));
      $("consoleImg").src = b.dataset.shot;
      $("consoleImg").alt = b.dataset.alt;
    });
  });

  $("copyReproBtn").addEventListener("click", async () => {
    const btn = $("copyReproBtn");
    try {
      await navigator.clipboard.writeText($("reproCode").textContent);
      btn.textContent = "Copied!";
    } catch {
      btn.textContent = "Select & Copy";
    }
    setTimeout(() => { btn.textContent = "Copy"; }, 1400);
  });

  /* Subtle motion & scroll chrome (zero scroll-height mutation!) */
  const barEl = $("readProgress");
  let scrollRaf = 0;
  const updateScrollChrome = () => {
    scrollRaf = 0;
    const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    if (barEl) barEl.style.transform = `scaleX(${Math.min(1, Math.max(0, window.scrollY / max)).toFixed(4)})`;
    // Active nav spy
    const probe = window.scrollY + 140;
    const navLinks = document.querySelectorAll(".mast-nav a[href^='#']");
    let activeId = "";
    document.querySelectorAll("main section[id]").forEach((sec) => {
      if (sec.offsetTop <= probe) activeId = sec.id;
    });
    navLinks.forEach((a) => a.classList.toggle("is-current", a.getAttribute("href") === `#${activeId}`));
  };
  window.addEventListener("scroll", () => {
    if (!scrollRaf) scrollRaf = requestAnimationFrame(updateScrollChrome);
  }, { passive: true });
  window.addEventListener("resize", updateScrollChrome, { passive: true });

  // Smooth JS scrolling only on explicit hash anchor clicks (keeps wheel/trackpad scrolling native)
  document.querySelectorAll("a[href^='#']").forEach((a) => {
    a.addEventListener("click", (e) => {
      const id = a.getAttribute("href").slice(1);
      const target = id ? document.getElementById(id) : null;
      if (!target) return;
      e.preventDefault();
      target.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "start" });
      history.replaceState(null, "", `#${id}`);
    });
  });

  // Pointer spotlight tracking on dark proof cells
  document.querySelectorAll(".proof-cell").forEach((el) => {
    el.addEventListener("pointermove", (e) => {
      const r = el.getBoundingClientRect();
      el.style.setProperty("--mx", `${(e.clientX - r.left).toFixed(0)}px`);
      el.style.setProperty("--my", `${(e.clientY - r.top).toFixed(0)}px`);
    });
  });

  // One-shot IntersectionObserver reveals (never hides again on scroll up!)
  if (!reducedMotion && "IntersectionObserver" in window) {
    const plates = document.querySelectorAll(".essay-band .plate");
    const io = new IntersectionObserver((entries) => {
      entries.forEach((en) => {
        if (!en.isIntersecting) return;
        en.target.classList.add("is-visible");
        en.target.classList.remove("reveal-wait");
        io.unobserve(en.target);
      });
    }, { threshold: 0.08 });
    plates.forEach((p) => {
      const rect = p.getBoundingClientRect();
      if (rect.top > window.innerHeight * 0.95) p.classList.add("reveal-wait");
      io.observe(p);
    });

    const latBar = $("latencyBar");
    if (latBar) {
      const lio = new IntersectionObserver((entries) => {
        entries.forEach((en) => {
          if (!en.isIntersecting) return;
          latBar.classList.remove("pre-grow");
          lio.unobserve(en.target);
        });
      }, { threshold: 0.25 });
      if (latBar.getBoundingClientRect().top > window.innerHeight) latBar.classList.add("pre-grow");
      lio.observe(latBar);
    }
  }

  /* Initial Render */
  applyScenarioUI("clean");
  renderEnvelope();
  renderSlab();
  updateScrollChrome();
  if (reducedMotion) $("flowPlayBtn").textContent = "Play";
  requestAnimationFrame(tickFlow);
})();
