/* K-ARGUS Reactive Architecture Engine — Single-Source Coupled State Graph
   Every control (Scenario, Policy Sliders, Envelope Tamper, Slab PID Recycle, Burst Rate)
   evaluates against one deterministic model grounded in the repo at main. */
(function () {
  "use strict";

  const REPO = "https://github.com/malikarpit/k-argus/blob/main";
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);

  /* =========================================================================
     UNIFIED REACTIVE STATE (Single Source of Truth)
     ========================================================================= */
  const STATE = {
    scenario: "clean",
    sigCount: 1,       // Zone 2 cap <= 8 (proto_decoder.cpp:960); Zone 3A == 1 (live_basis.rs:350)
    leaseMs: 4000,     // Max 10,000 ms (admission.rs:401)
    skewMs: 12,        // Max 100 ms (admission.rs:165)
    epochDelta: 0,     // >= 0 required (admission.rs:444)
    pidRecycled: false,
    isEssential: false,
    forgedZ2: false,
    dryRun: false,
    burstRate: 1000,   // Pool baseline: 2,673.8 events/s
    tamperedLayers: new Set(),
    activeLayer: 4,
    curSlab: "line0",
    curUnion: "exec",
    curFieldIdx: 0,
    showLeaky: false,
    selectedGate: 0,
  };

  const SCENARIO_PRESETS = {
    clean:     { sigCount: 1, leaseMs: 4000, skewMs: 12, epochDelta: 0,  pidRecycled: false, isEssential: false, forgedZ2: false, dryRun: false, union: "exec" },
    comp_z2:   { sigCount: 1, leaseMs: 4000, skewMs: 12, epochDelta: 0,  pidRecycled: false, isEssential: false, forgedZ2: true,  dryRun: false, union: "exec" },
    multisig:  { sigCount: 12, leaseMs: 4000, skewMs: 12, epochDelta: 0, pidRecycled: false, isEssential: false, forgedZ2: false, dryRun: false, union: "exec" },
    pid_reuse: { sigCount: 1, leaseMs: 4000, skewMs: 12, epochDelta: 0,  pidRecycled: true,  isEssential: false, forgedZ2: false, dryRun: false, union: "lifecycle" },
    essential: { sigCount: 1, leaseMs: 4000, skewMs: 12, epochDelta: 0,  pidRecycled: false, isEssential: true,  forgedZ2: false, dryRun: false, union: "connect" },
    replay:    { sigCount: 1, leaseMs: 4000, skewMs: 12, epochDelta: -2, pidRecycled: false, isEssential: false, forgedZ2: false, dryRun: false, union: "file" },
    dry_run:   { sigCount: 1, leaseMs: 4000, skewMs: 12, epochDelta: 0,  pidRecycled: false, isEssential: false, forgedZ2: false, dryRun: true,  union: "exec" },
  };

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

  const WAYPOINTS = [
    { x: 113, y: 45, tag: "O1", color: "#4b4e57" },
    { x: 329, y: 45, tag: "O2", color: "#1d4ed8" },
    { x: 560, y: 45, tag: "O4", color: "#059669" },
    { x: 791, y: 45, tag: "O5", color: "#b45309" },
    { x: 1007, y: 45, tag: "O6", color: "#0f766e" },
  ];

  /* Deterministic Policy Evaluator — derives EVERY downstream UI state */
  function evaluateSystem() {
    const faults = new Set(STATE.tamperedLayers);
    // Automatic envelope layer fault linking from policy inputs
    if (STATE.sigCount > 8 || STATE.forgedZ2) faults.add(2);
    if (STATE.skewMs > 100) faults.add(3);
    if (STATE.leaseMs > 10000 || STATE.epochDelta < 0 || STATE.pidRecycled) faults.add(4);

    let stopZone = 4;
    let failGate = -1;
    let outcome = "ADMITTED_AND_ENFORCED (1)";
    let outcomeCls = "is-admit";
    let shortTag = "ADMIT · Z3E";
    let summary = "All 10 target-side admission predicates pass — cgroup.freeze executes and O6 audit seals cleanly.";
    let src = `${REPO}/crates/kargus-pep/src/admission.rs#L528`;
    let ref = "admission.rs#L528";
    let dag = { verdict: "AFFECTED NODES: 1 / MAX 1", n2: "auth-worker-03", n3sub: "lsm/bprm_check", n3: "/tmp/dropper_x64", n4sub: "ADMITTED O6", n4: "CGROUP_V2_FREEZE", ok: true };

    if (STATE.tamperedLayers.has(0)) {
      stopZone = 1; outcome = "TLS_HANDSHAKE_DROPPED"; outcomeCls = "is-veto"; shortTag = "DROP @ Z1";
      summary = "Envelope L1 SPIFFE mTLS 1.3 peer certificate tampered — channel terminated before payload decoding.";
      src = `${REPO}/crates/kargus-mesh/src/lib.rs`; ref = "kargus-mesh";
      dag = { verdict: "INVALID SPIFFE SAN · DROP", n2: "untrusted-peer", n3sub: "L1 mTLS 1.3", n3: "multi-SAN cert", n4sub: "Z1 DROP", n4: "NO O2 RELAY", ok: false };
    } else if (STATE.sigCount > 8) {
      stopZone = 2; outcome = "REJECTED_SIGNATURE_INVALID (3)"; outcomeCls = "is-veto"; shortTag = "DROP @ Z2";
      summary = `O2 carries ${STATE.sigCount} signatures (> 8 cap) — C++20 proto_decoder.cpp:960 drops in O(1) before Ed25519 verification.`;
      src = `${REPO}/services/kargus-assess/src/proto_decoder.cpp#L960-L1010`; ref = "proto_decoder.cpp#L960";
      dag = { verdict: `sig_count = ${STATE.sigCount} > 8 · DROPPED`, n2: "auth-worker-03", n3sub: "DSSE FANOUT DOS", n3: `${STATE.sigCount} signatures`, n4sub: "Z2 EARLY DROP", n4: "std::nullopt", ok: false };
    } else if (STATE.forgedZ2 || STATE.tamperedLayers.has(1)) {
      stopZone = 3; outcome = "REJECTED_SIGNATURE_INVALID (3)"; outcomeCls = "is-veto"; shortTag = "VETO @ Z3A";
      summary = STATE.forgedZ2
        ? "Compromised Zone 2 emits a forged O4 proposal — Zone 3A refuses to mint O5 without valid O2 DSSE proof."
        : "Envelope L2 DSSE PAE v1 payload framing mutated — Zone 3A rejects signature confusion fail-closed.";
      src = `${REPO}/crates/kargus-auth/src/live_basis.rs#L350`; ref = "live_basis.rs#L350";
      dag = { verdict: "FORGED O4 · BLOCKED @ Z3A", n2: "postgres-primary", n3sub: "INVALID DSSE", n3: "unverified O2 ref", n4sub: "NO O5 MINTED", n4: "VETOED @ ZONE 3A", ok: false };
    } else if (STATE.sigCount > 1 && !STATE.forgedZ2) {
      stopZone = 3; outcome = "REJECTED_MULTISIG_AT_Z3A (3)"; outcomeCls = "is-veto"; shortTag = "VETO @ Z3A";
      summary = `Zone 2 decoded ${STATE.sigCount} signatures (≤ 8), yet Zone 3A live_basis.rs:350 strictly enforces signatures.len() == 1.`;
      src = `${REPO}/crates/kargus-auth/src/live_basis.rs#L350`; ref = "live_basis.rs#L350";
      dag = { verdict: `Z3A REQUIRES == 1 (got ${STATE.sigCount})`, n2: "auth-worker-03", n3sub: "MULTI-SIG POLICY", n3: `${STATE.sigCount} Ed25519 sigs`, n4sub: "NO O5 MINTED", n4: "VETOED @ ZONE 3A", ok: false };
    } else if (STATE.tamperedLayers.has(2) || STATE.tamperedLayers.has(4)) {
      failGate = 0; outcome = "REJECTED_SIGNATURE_INVALID (3)"; outcomeCls = "is-veto"; shortTag = "VETO @ Φ_1";
      summary = "Mutated L3 Ed25519 signature or L5 CapabilityToken breaks 20-field byte-for-byte binding at Φ_1.";
      src = `${REPO}/crates/kargus-pep/src/admission.rs#L83-L160`; ref = "admission.rs#L83";
      dag = { verdict: "20-FIELD BINDING BROKEN", n2: "auth-worker-03", n3sub: "TAMPERED O5", n3: "hash mismatch", n4sub: "Φ_1 VETO", n4: "NO ACTUATION", ok: false };
    } else if (STATE.skewMs > 100 || STATE.tamperedLayers.has(3)) {
      failGate = 1; outcome = "REJECTED_PRESENTER_MISMATCH (4)"; outcomeCls = "is-veto"; shortTag = "VETO @ Φ_2";
      summary = `Presenter DPoP clock skew is ${STATE.skewMs} ms (> 100 ms limit) or tampered — rejected at Φ_2.`;
      src = `${REPO}/crates/kargus-pep/src/admission.rs#L165-L196`; ref = "admission.rs#L165";
      dag = { verdict: `DPoP skew ${STATE.skewMs}ms > 100ms`, n2: "auth-worker-03", n3sub: "L4 DPoP PROOF", n3: "clock/key drift", n4sub: "Φ_2 VETO", n4: "NO ACTUATION", ok: false };
    } else if (STATE.pidRecycled) {
      failGate = 2; outcome = "REJECTED_TARGET_MISMATCH (5)"; outcomeCls = "is-veto"; shortTag = "VETO @ Φ_3";
      summary = "PID 4821 exited and was recycled before enforcement — Φ_3 detects pidfd_birth_nsec drift (bytes 96..103) and aborts.";
      src = `${REPO}/crates/kargus-pep/src/admission.rs#L199-L225`; ref = "admission.rs#L199";
      dag = { verdict: "BIRTH DRIFT · TOCTOU ABORT", n2: "pid 4821 (NEW)", n3sub: "bytes 96..103", n3: "birth_nsec mismatch", n4sub: "Φ_3 VETO", n4: "NO ACTUATION", ok: false };
    } else if (STATE.leaseMs > 10000) {
      failGate = 4; outcome = "REJECTED_LEASE_EXPIRED (7)"; outcomeCls = "is-veto"; shortTag = "VETO @ Φ_5";
      summary = `Requested lease ${STATE.leaseMs.toLocaleString()} ms exceeds MAX_LEASE_DURATION_NS (10,000 ms) — rejected at Φ_5.`;
      src = `${REPO}/crates/kargus-pep/src/admission.rs#L375-L428`; ref = "admission.rs#L401";
      dag = { verdict: `LEASE ${(STATE.leaseMs/1000).toFixed(1)}s > 10.0s MAX`, n2: "auth-worker-03", n3sub: "O5 CAPABILITY", n3: "overlong lease", n4sub: "Φ_5 VETO", n4: "NO ACTUATION", ok: false };
    } else if (STATE.epochDelta < 0) {
      failGate = 5; outcome = "REJECTED_STALE_POLICY_EPOCH (8)"; outcomeCls = "is-veto"; shortTag = "VETO @ Φ_6";
      summary = `Captured Epoch ${14 + STATE.epochDelta} replayed under active Epoch 14 — Φ_6 short-circuits before Φ_7 replay ring.`;
      src = `${REPO}/crates/kargus-pep/src/admission.rs#L431-L452`; ref = "admission.rs#L444";
      dag = { verdict: `epoch ${14 + STATE.epochDelta} < min_epoch 14`, n2: "auth-worker-03", n3sub: "REPLAYED TOKEN", n3: "stale epoch + nonce", n4sub: "Φ_6 / Φ_7 VETO", n4: "0 ACTUATIONS", ok: false };
    } else if (STATE.isEssential) {
      failGate = 7; outcome = "REJECTED_LOCAL_INVARIANT_VETO (10)"; outcomeCls = "is-veto"; shortTag = "VETO @ Φ_8";
      summary = "Authority token is cryptographically valid, yet Zone 3E Φ_8 independently vetoes freezing essential service coredns.";
      src = `${REPO}/crates/kargus-pep/src/admission.rs#L481-L486`; ref = "admission.rs#L483";
      dag = { verdict: "is_essential_service = true", n2: "coredns.service", n3sub: "lsm/socket_connect", n3: "198.51.100.42:4444", n4sub: "Φ_8 LOCAL VETO", n4: "SERVICE PRESERVED", ok: false };
    } else if (STATE.dryRun) {
      outcome = "DRY_RUN_ADMITTED (2)"; outcomeCls = "is-warn"; shortTag = "DRY-RUN · 0 MUT";
      summary = "dry_run_mode evaluates every predicate without touching the durable replay bitmask or kernel cgroup (INV-AUTH-05).";
      src = `${REPO}/crates/kargus-pep/src/admission.rs#L511-L514`; ref = "admission.rs#L511";
      dag = { verdict: "SIDE-EFFECTS: 0 MUTATIONS", n2: "auth-worker-03", n3sub: "SIMULATION ONLY", n3: "/tmp/dropper_x64", n4sub: "DRY-RUN PASS", n4: "NO CGROUP WRITE", ok: true };
    }

    // Telemetry math: exact measured 223.35 µs for 1 sig; linear modeled scaling when sigCount > 1 (capped at 8 before Z2 drop)
    const effectiveSigs = Math.min(8, STATE.sigCount);
    const estUs = STATE.sigCount > 8 ? 14.0 : 223.35 * (STATE.sigCount === 1 ? 1 : 0.92 + 0.08 * effectiveSigs * 8 / 8 * 0.95);
    const scaledUs = STATE.sigCount > 8 ? 14.0 : (STATE.sigCount === 1 ? 223.35 : Number((223.35 * effectiveSigs).toFixed(2)));
    const headroom = 1000 / scaledUs;
    const cpuUtil = (STATE.burstRate * scaledUs) / 10000; // % of 1 core (1,000,000 µs/s)
    const poolUtil = (STATE.burstRate / 2673.8) * 100;

    return { faults, stopZone, failGate, outcome, outcomeCls, shortTag, summary, src, ref, dag, scaledUs, headroom, cpuUtil, poolUtil, estUs };
  }

  let playing = !reducedMotion;
  let progress = 0;
  let lastTs = 0;
  let lastEval = evaluateSystem();

  function pulseLinkNode(id) {
    const el = $(id);
    if (!el) return;
    el.classList.remove("is-pulse");
    void el.offsetWidth;
    el.classList.add("is-pulse");
    setTimeout(() => el.classList.remove("is-pulse"), 260);
  }

  function syncControlsToState() {
    $("slSigCount").value = String(STATE.sigCount);
    $("slLeaseMs").value = String(STATE.leaseMs);
    $("slSkewMs").value = String(STATE.skewMs);
    $("slEpochD").value = String(STATE.epochDelta);
    $("slBurstRate").value = String(STATE.burstRate);
    $("lblSigCount").textContent = String(STATE.sigCount);
    $("lblLeaseMs").textContent = `${STATE.leaseMs.toLocaleString()} ms`;
    $("lblSkewMs").textContent = `${STATE.skewMs} ms`;
    $("lblEpochD").textContent = `${STATE.epochDelta >= 0 ? "+" : ""}${STATE.epochDelta}`;
    $("lblBurstRate").textContent = `${STATE.burstRate.toLocaleString()} ev/s`;
    $("chkPidReuse").setAttribute("aria-pressed", String(STATE.pidRecycled));
    $("chkEssential").setAttribute("aria-pressed", String(STATE.isEssential));
    $("chkForgedZ2").setAttribute("aria-pressed", String(STATE.forgedZ2));
    $("chkDryRun").setAttribute("aria-pressed", String(STATE.dryRun));
    $("pidRecycleBtn").setAttribute("aria-pressed", String(STATE.pidRecycled));
  }

  function renderAll(restartFlow = false) {
    const ev = evaluateSystem();
    lastEval = ev;
    syncControlsToState();

    // ---- 01: Flow, DAG & Φ_1..Φ_10 ----
    $("flowSummaryText").textContent = ev.summary;
    const badge = $("flowOutcomeBadge");
    badge.textContent = ev.outcome;
    badge.className = `outcome-pill mono ${ev.outcomeCls}`;
    const srcLink = $("flowSourceLink");
    srcLink.href = ev.src;
    srcLink.textContent = `${ev.ref} ↗`;

    $("dagVerdictText").textContent = ev.dag.verdict;
    $("dagVerdictText").setAttribute("fill", ev.dag.ok ? "#059669" : "#dc2626");
    $("dagNode2Title").textContent = ev.dag.n2;
    $("dagNode3Sub").textContent = ev.dag.n3sub;
    $("dagNode3Title").textContent = ev.dag.n3;
    $("dagNode4Sub").textContent = ev.dag.n4sub;
    $("dagNode4Title").textContent = ev.dag.n4;
    const n4Rect = document.querySelector("#dag-n4 rect");
    if (n4Rect) {
      n4Rect.setAttribute("fill", STATE.dryRun && ev.dag.ok ? "#fffbeb" : ev.dag.ok ? "#ecfdf5" : "#fef2f2");
      n4Rect.setAttribute("stroke", STATE.dryRun && ev.dag.ok ? "#b45309" : ev.dag.ok ? "#059669" : "#dc2626");
    }
    const n4Sub = $("dagNode4Sub");
    if (n4Sub) n4Sub.setAttribute("fill", STATE.dryRun && ev.dag.ok ? "#b45309" : ev.dag.ok ? "#047857" : "#dc2626");

    renderPhiBar(ev);
    if (restartFlow) progress = reducedMotion ? ev.stopZone : 0;
    else progress = Math.min(progress, ev.stopZone);
    updatePacketVisual();

    // ---- 02: Concentric Envelope ----
    renderEnvelope(ev);

    // ---- 03: 640B Memory Slab ----
    renderSlab();

    // ---- 04: Coupled Telemetry & Burst Simulator ----
    renderTelemetry(ev);

    // ---- Live Link Graph Bar ----
    const intact = 5 - ev.faults.size;
    $("lgValFlow").textContent = ev.shortTag;
    $("lgNodeFlow").className = `lg-node ${ev.outcomeCls === "is-admit" ? "is-ok" : ev.outcomeCls === "is-warn" ? "is-warn" : "is-fail"}`;

    $("lgValEnv").textContent = intact === 5 ? "5/5 intact" : `${intact}/5 (${ev.faults.size} fault)`;
    $("lgNodeEnv").className = `lg-node ${intact === 5 ? "is-ok" : "is-fail"}`;

    $("lgValSlab").textContent = `${STATE.curUnion} · ${STATE.pidRecycled ? "birth DRIFT" : "birth OK"}`;
    $("lgNodeSlab").className = `lg-node ${STATE.pidRecycled ? "is-fail" : "is-ok"}`;

    $("lgValTel").textContent = STATE.sigCount > 8
      ? "14 µs O(1) drop"
      : `${ev.scaledUs.toFixed(1)} µs (${ev.headroom.toFixed(1)}×)`;
    $("lgNodeTel").className = `lg-node ${ev.cpuUtil > 95 ? "is-fail" : ev.cpuUtil > 65 || STATE.sigCount > 1 ? "is-warn" : "is-ok"}`;

    ["lgNodeFlow", "lgNodeEnv", "lgNodeSlab", "lgNodeTel"].forEach(pulseLinkNode);
  }

  function renderPhiBar(ev) {
    const bar = $("phiOpticalBar");
    bar.innerHTML = "";
    GATES.forEach((g, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "phi-node";
      btn.setAttribute("role", "listitem");

      let st = "PASS";
      if (ev.stopZone < 4) { btn.classList.add("is-skip"); st = "SKIP"; }
      else if (ev.failGate !== -1 && idx === ev.failGate) { btn.classList.add("is-fail"); st = "VETO"; }
      else if (ev.failGate !== -1 && idx > ev.failGate) { btn.classList.add("is-skip"); st = "SKIP"; }
      else if (STATE.dryRun && ev.outcomeCls === "is-warn" && idx === 8) { btn.classList.add("is-warn"); st = "EXEMPT"; }
      else btn.classList.add("is-pass");

      btn.innerHTML = `<strong>${g.id}</strong><span>${st}</span>`;
      btn.addEventListener("click", () => {
        STATE.selectedGate = idx;
        $("phiDetailLine").innerHTML = `${g.id} — ${g.label} · <a href="${g.src}" target="_blank" rel="noopener noreferrer">${g.ref} ↗</a>`;
      });
      bar.appendChild(btn);
    });
    const activeIdx = ev.failGate !== -1 ? ev.failGate : STATE.selectedGate;
    const g = GATES[activeIdx];
    $("phiDetailLine").innerHTML = `${g.id} — ${g.label} · <a href="${g.src}" target="_blank" rel="noopener noreferrer">${g.ref} ↗</a>`;
  }

  function updatePacketVisual() {
    const ev = lastEval;
    const seg = Math.min(ev.stopZone, Math.floor(progress));
    const nextSeg = Math.min(ev.stopZone, seg + 1);
    const frac = progress - seg;
    const a = WAYPOINTS[seg];
    const b = WAYPOINTS[nextSeg];
    const x = a.x + (b.x - a.x) * frac;
    const y = a.y + (b.y - a.y) * frac;

    const pkt = $("packetDot");
    pkt.setAttribute("transform", `translate(${x.toFixed(1)}, ${y.toFixed(1)})`);
    const isVetoed = ev.outcomeCls === "is-veto" && progress >= ev.stopZone - 0.02;
    const fillCol = isVetoed ? "#dc2626" : STATE.dryRun && ev.outcomeCls === "is-warn" ? "#b45309" : a.color;
    pkt.querySelectorAll("circle")[1].setAttribute("fill", fillCol);
    pkt.querySelectorAll("circle")[0].setAttribute("fill", isVetoed ? "rgba(220,38,38,0.18)" : "rgba(29,78,216,0.14)");
    $("packetTag").textContent = a.tag;

    const burst = $("vetoBurst");
    if (isVetoed) {
      const stopPt = WAYPOINTS[ev.stopZone];
      burst.setAttribute("opacity", "1");
      $("vetoRing").setAttribute("cx", String(stopPt.x));
      $("vetoRing").setAttribute("cy", String(stopPt.y));
      $("vetoLabel").setAttribute("x", String(stopPt.x));
      $("vetoLabel").textContent = ev.stopZone === 1 ? "DROP @ Z1" : ev.stopZone === 2 ? "DROPPED @ Z2" : ev.stopZone === 3 ? "VETOED @ Z3A" : `VETO @ Φ_${ev.failGate + 1}`;
    } else {
      burst.setAttribute("opacity", "0");
    }

    for (let b = 0; b < 4; b++) {
      const busEl = $(`bus-${b}`);
      if (busEl) busEl.classList.toggle("is-halted", isVetoed && b >= ev.stopZone);
    }
    for (let i = 0; i < 5; i++) {
      const rect = document.querySelector(`#chamber-${i} rect`);
      if (!rect) continue;
      if (isVetoed && i === ev.stopZone) { rect.setAttribute("stroke", "#dc2626"); rect.setAttribute("stroke-width", "2.2"); }
      else if (i === seg) { rect.setAttribute("stroke", "#1d4ed8"); rect.setAttribute("stroke-width", "2"); }
      else { rect.setAttribute("stroke", "#cbc6b8"); rect.setAttribute("stroke-width", "1.5"); }
    }
  }

  function tickFlow(ts) {
    if (!lastTs) lastTs = ts;
    const dt = Math.min(0.05, (ts - lastTs) / 1000);
    lastTs = ts;
    if (playing) {
      progress += dt * 0.95;
      if (progress > lastEval.stopZone + 0.9) progress = 0;
      updatePacketVisual();
    }
    requestAnimationFrame(tickFlow);
  }

  /* =========================================================================
     FIGURE 2: Concentric Envelope (syncs bidirectionally with policy!)
     ========================================================================= */
  const ENV_LAYERS = [
    {
      tag: "LAYER 1 / 5", title: "SPIFFE mTLS 1.3 Transport",
      src: `${REPO}/crates/kargus-mesh/src/lib.rs`, ref: "kargus-mesh",
      desc: "Mutually authenticated TLS 1.3 channel enforcing strict single-URI SPIFFE SAN verification between Zone 1, Zone 2, Zone 3A, and Zone 3E.",
      fields: () => "spiffe_id: spiffe://kargus.mesh/node/node-03/obs\npolicy:    single-URI SAN required · TLS 1.3 only\nrole:      channel authenticity (≠ execution authority)",
      tamperOutcome: "Handshake dropped: untrusted/multi-SAN peer certificate rejected before payload decoding.",
    },
    {
      tag: "LAYER 2 / 5", title: "DSSE PAE v1 Framing",
      src: `${REPO}/services/kargus-assess/src/proto_decoder.cpp#L1010-L1020`, ref: "proto_decoder.cpp#L1010",
      desc: "Dead Simple Signing Envelope Pre-Authentication Encoding binds payload_type and payload length unambiguously, preventing cross-type signature confusion.",
      fields: () => "format:    \"DSSEv1 <len(type)> <type> <len(payload)> \"\ntype:      application/vnd.kargus.capability+proto\nlimit:     stack buffer (0 heap allocations in Zone 2)",
      tamperOutcome: "REJECTED_SIGNATURE_INVALID (3) — mismatched payload_type fails Φ_1 (admission.rs#L83).",
    },
    {
      tag: "LAYER 3 / 5", title: "Ed25519 Authority Signature",
      src: `${REPO}/services/kargus-assess/src/proto_decoder.cpp#L960`, ref: "proto_decoder.cpp#L960",
      desc: "Pure RFC 8032 Ed25519 signature verified against RotatablePublicKeyRing (OpenSSL 3.x ↔ ed25519-dalek). Zone 2 caps fan-out at <= 8; Zone 3A requires == 1.",
      fields: () => `alg:       Ed25519 (64-byte signature)\nsig_count: ${STATE.sigCount} (Z2 cap <=8 · Z3A ==1) ${STATE.sigCount > 8 ? "← EXCEEDS Z2!" : STATE.sigCount > 1 ? "← REJECTED @ Z3A" : "✓"}\nforged_O2: ${STATE.forgedZ2 ? "TRUE (forged!)" : "false ✓"}`,
      tamperOutcome: "REJECTED_SIGNATURE_INVALID (3) — forged/padded envelope rejected in O(1) at Zone 2 or Φ_1.",
    },
    {
      tag: "LAYER 4 / 5", title: "Presenter DPoP Proof-of-Possession",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L165-L196`, ref: "admission.rs#L165",
      desc: "Binds the forwarded O5 capability token to the exact presenter key and execution timestamp so stolen tokens cannot be replayed by another service.",
      fields: () => `message:   BLAKE3(envelope.payload) || t_exec (40 B)\nclock_skew:${String(STATE.skewMs).padStart(4)} ms (max 100 ms) ${STATE.skewMs > 100 ? "← EXCEEDS!" : "✓"}\nbinding:   BLAKE3(presenter_pk) == presenter_key_hash`,
      tamperOutcome: "REJECTED_PRESENTER_MISMATCH (4) — missing, mismatched, or >100 ms skewed DPoP rejected at Φ_2.",
    },
    {
      tag: "LAYER 5 / 5", title: "Protobuf O5 CapabilityToken",
      src: `${REPO}/crates/kargus-pep/src/admission.rs#L132-L154`, ref: "admission.rs#L132",
      desc: "Signed zero-ambiguity inner payload. All 20 identity, target, epoch, nonce, lease, recovery, and consequence-certificate fields are checked byte-for-byte.",
      fields: () => `lease_ms:  ${STATE.leaseMs.toLocaleString()} ms (max 10,000 ms) ${STATE.leaseMs > 10000 ? "← OVERLONG!" : "✓"}\nepoch:     ${14 + STATE.epochDelta} vs min 14 ${STATE.epochDelta < 0 ? "← STALE!" : "✓"}\nbirth_ns:  ${STATE.pidRecycled ? "DRIFTED (TOCTOU!) ✗" : "matches pidfd ✓"}\nmode:      ${STATE.dryRun ? "DRY_RUN (0 mutations)" : "ENFORCE (cgroup.freeze)"}`,
      tamperOutcome: "REJECTED_SIGNATURE_INVALID (3) / LEASE_EXPIRED (7) — mutated token field breaks Φ_1/Φ_3/Φ_5/Φ_6.",
    },
  ];

  function renderEnvelope(ev) {
    document.querySelectorAll(".env-layer").forEach((el) => {
      const idx = Number(el.dataset.layer);
      el.classList.toggle("is-selected", idx === STATE.activeLayer);
      el.classList.toggle("is-tampered", ev.faults.has(idx));
    });
    const info = ENV_LAYERS[STATE.activeLayer];
    $("envLayerTag").textContent = info.tag;
    $("envSrcLink").href = info.src;
    $("envSrcLink").textContent = `${info.ref} ↗`;
    $("envTitle").textContent = info.title;
    $("envDesc").textContent = info.desc;
    $("envFields").innerHTML = info.fields().replace(/\n/g, "<br />");

    const verdict = $("envVerdict");
    if (ev.faults.has(STATE.activeLayer)) {
      verdict.className = "env-verdict is-fail mono";
      verdict.textContent = `FAULT ACTIVE → ${info.tamperOutcome}`;
    } else if (ev.faults.size > 0) {
      verdict.className = "env-verdict is-fail mono";
      verdict.textContent = `LINKED FAULT (${ev.faults.size} layer${ev.faults.size > 1 ? "s" : ""}) → ${ev.outcome}.`;
    } else {
      verdict.className = "env-verdict is-ok mono";
      verdict.textContent = "VERIFIED — All 5 envelope layers intact and cryptographically bound.";
    }
  }

  /* =========================================================================
     FIGURE 3: 640B Cache-Line Memory Slab
     ========================================================================= */
  const SLAB_DATA = {
    line0: {
      title: "CACHE LINE 0 · OFFSET 0..63 (64 BYTES)", note: "Header Metadata",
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
      title: "CACHE LINE 1 · OFFSET 64..127 (64 BYTES)", note: "56B ProcessAnchor + t_o",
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
      title: "CACHE LINES 2–9 · OFFSET 128..639 (512 BYTES)", note: "5-Modality Union",
      unions: {
        exec: [{ name: "payload[512]", off: "128..639", start: 128, size: 512, span: 16, cat: "pay", type: "unsigned char[512]", desc: "Null-terminated executable path buffer filling 8 contiguous 64B cache lines.", sec: "Bounded size satisfies eBPF verifier constraints." }],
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
          { name: "file_flags", off: "136..139", start: 136, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "KARGUS_FILE_FLAG_* bits.", sec: "Marks deleted/anonymous opens explicitly." },
          { name: "path_len", off: "140..143", start: 140, size: 4, span: 2, cat: "hdr", type: "unsigned int", desc: "Length of null-terminated file path.", sec: "Bounds userspace decoding." },
          { name: "inode", off: "144..151", start: 144, size: 8, span: 4, cat: "anc", type: "unsigned long long", desc: "Target file inode number.", sec: "Prevents path-rename aliasing." },
          { name: "dev", off: "152..159", start: 152, size: 8, span: 4, cat: "anc", type: "unsigned long long", desc: "Target device ID.", sec: "Unique (dev, inode) host identity." },
          { name: "_reserved[16]", off: "160..175", start: 160, size: 16, span: 4, cat: "pad", type: "unsigned char[16]", desc: "Header padding aligning path[464].", sec: "Matches mmap_payload layout." },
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

  function renderSlab() {
    const cfg = SLAB_DATA[STATE.curSlab];
    const fields = cfg.unions ? cfg.unions[STATE.curUnion] : cfg.fields;
    if (STATE.curFieldIdx >= fields.length) STATE.curFieldIdx = 0;

    document.querySelectorAll(".slab-slice").forEach((s) => {
      const on = s.dataset.slab === STATE.curSlab;
      s.classList.toggle("is-active", on);
      s.setAttribute("aria-selected", String(on));
    });
    document.querySelectorAll(".u-btn").forEach((x) => x.classList.toggle("is-active", x.dataset.union === STATE.curUnion));
    $("unionTabs").hidden = !cfg.unions;
    $("slabTitle").textContent = cfg.title;
    $("slabModalityNote").textContent = cfg.unions ? `Union: ${STATE.curUnion}` : cfg.note;

    const grid = $("slabByteGrid");
    grid.innerHTML = "";
    fields.forEach((f, idx) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = `sb-cell c-${f.cat}`;
      if (idx === STATE.curFieldIdx) b.classList.add("is-sel");
      if (STATE.pidRecycled && f.start === 96) b.classList.add("is-pid-fault");
      b.style.gridColumn = `span ${f.span}`;
      b.setAttribute("role", "listitem");
      b.innerHTML = `<span class="sb-off">${f.off}</span><span class="sb-nm">${f.name}</span><span class="sb-sz">${f.size}B</span>`;
      b.addEventListener("click", () => { STATE.curFieldIdx = idx; renderSlab(); });
      grid.appendChild(b);
    });

    const f = fields[STATE.curFieldIdx];
    $("sfName").textContent = f.name;
    $("sfMeta").textContent = `bytes ${f.off} · ${f.size} B · ${f.type}`;
    $("sfDesc").textContent = f.desc;
    $("sfSec").textContent = STATE.pidRecycled && f.start === 96
      ? "PID RECYCLE SIMULATION: captured birth_nsec=19488120499122 ≠ live=19488991044318 → Φ_3 rejects REJECTED_TARGET_MISMATCH (5)."
      : f.sec;
  }

  /* =========================================================================
     FIGURE 4: Dynamic Telemetry & Burst Simulator (real baseline + modeled scaling)
     ========================================================================= */
  function renderTelemetry(ev) {
    const isDrop = STATE.sigCount > 8;
    const widthPx = Math.min(480, Math.max(8, (ev.scaledUs / 1000) * 480));
    const bar = $("latencyBar");
    if (bar) {
      bar.setAttribute("width", widthPx.toFixed(1));
      bar.setAttribute("fill", isDrop ? "#059669" : ev.scaledUs > 1000 ? "#dc2626" : ev.scaledUs > 650 ? "#b45309" : "#1d4ed8");
    }
    const valTxt = $("latBarVal");
    if (valTxt) {
      const tx = Math.min(350, 20 + widthPx + 10);
      valTxt.setAttribute("x", tx.toFixed(1));
      valTxt.setAttribute("fill", isDrop ? "#047857" : ev.scaledUs > 1000 ? "#dc2626" : ev.scaledUs > 650 ? "#b45309" : "#1d4ed8");
      valTxt.textContent = isDrop
        ? `~14 µs O(1) drop (no Ed25519)`
        : `${ev.scaledUs.toFixed(2)} µs (~${Math.round(1000000 / ev.scaledUs).toLocaleString()}/s)`;
    }

    $("latHeadline").innerHTML = isDrop
      ? `O(1) early drop <span class="cc-unit">(${STATE.sigCount} sigs &gt; 8 cap)</span>`
      : STATE.sigCount === 1
        ? `223.35 µs / call <span class="cc-unit">measured (1 sig)</span>`
        : `~${ev.scaledUs.toFixed(0)} µs / call <span class="cc-unit">est. (${STATE.sigCount} sigs × 223.35 µs)</span>`;

    const badge = $("latBadge");
    if (isDrop) { badge.className = "cc-badge mono"; badge.textContent = "DoS shielded ✓"; }
    else if (ev.scaledUs > 1000) { badge.className = "cc-badge is-fail mono"; badge.textContent = `${ev.headroom.toFixed(2)}× over budget`; }
    else if (ev.scaledUs > 650) { badge.className = "cc-badge is-warn mono"; badge.textContent = `${ev.headroom.toFixed(2)}× headroom`; }
    else { badge.className = "cc-badge mono"; badge.textContent = `${ev.headroom.toFixed(2)}× headroom`; }

    $("latBarLbl").textContent = isDrop
      ? "Modeled: Z2 proto_decoder.cpp:960 rejects >8 sigs before OpenSSL Ed25519"
      : STATE.sigCount === 1
        ? "Measured: OpenSSL 3.x ↔ ed25519-dalek (558.38 ms / 2,500 calls)"
        : `Modeled linear scaling: ${STATE.sigCount} signatures × 223.35 µs measured baseline`;

    $("lblCpuUtil").textContent = `${Math.min(999, ev.cpuUtil).toFixed(1)}%`;
    $("lblPoolUtil").textContent = `${Math.min(999, ev.poolUtil).toFixed(1)}%`;
    $("lblTelemetryMode").textContent = isDrop
      ? "Mode: Z2 DoS guard active"
      : STATE.sigCount === 1
        ? "Mode: 1-sig baseline (measured)"
        : `Mode: ${STATE.sigCount}-sig projection (est.)`;
    $("latFootLeft").innerHTML = `<strong>Burst load:</strong> ${STATE.burstRate.toLocaleString()} / 2,673.8 pool ev/s`;
    $("latFootRight").innerHTML = ev.poolUtil > 100
      ? `<strong style="color:#dc2626">Ring pressure:</strong> backpressure drop counter++`
      : `<strong>Leaked slots:</strong> 0`;
  }

  /* =========================================================================
     EVENT WIRING — Every Interaction Flows Through renderAll()
     ========================================================================= */
  document.querySelectorAll(".sc-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const key = b.dataset.sc;
      const preset = SCENARIO_PRESETS[key];
      if (!preset) return;
      STATE.scenario = key;
      STATE.sigCount = preset.sigCount;
      STATE.leaseMs = preset.leaseMs;
      STATE.skewMs = preset.skewMs;
      STATE.epochDelta = preset.epochDelta;
      STATE.pidRecycled = preset.pidRecycled;
      STATE.isEssential = preset.isEssential;
      STATE.forgedZ2 = preset.forgedZ2;
      STATE.dryRun = preset.dryRun;
      STATE.tamperedLayers.clear();
      STATE.curUnion = preset.union;
      if (preset.pidRecycled) { STATE.curSlab = "line1"; STATE.curFieldIdx = 2; }
      else if (preset.union !== "exec") { STATE.curSlab = "line2"; STATE.curFieldIdx = 0; }
      document.querySelectorAll(".sc-btn").forEach((x) => {
        const on = x === b;
        x.classList.toggle("is-active", on);
        x.setAttribute("aria-selected", String(on));
      });
      renderAll(true);
    });
  });

  const clearScenarioActive = () => {
    document.querySelectorAll(".sc-btn").forEach((x) => { x.classList.remove("is-active"); x.setAttribute("aria-selected", "false"); });
  };

  $("slSigCount").addEventListener("input", (e) => { clearScenarioActive(); STATE.sigCount = Number(e.target.value); renderAll(false); });
  $("slLeaseMs").addEventListener("input", (e) => { clearScenarioActive(); STATE.leaseMs = Number(e.target.value); renderAll(false); });
  $("slSkewMs").addEventListener("input", (e) => { clearScenarioActive(); STATE.skewMs = Number(e.target.value); renderAll(false); });
  $("slEpochD").addEventListener("input", (e) => { clearScenarioActive(); STATE.epochDelta = Number(e.target.value); renderAll(false); });
  $("slBurstRate").addEventListener("input", (e) => { STATE.burstRate = Number(e.target.value); renderAll(false); });

  $("chkPidReuse").addEventListener("click", () => {
    clearScenarioActive(); STATE.pidRecycled = !STATE.pidRecycled;
    if (STATE.pidRecycled) { STATE.curSlab = "line1"; STATE.curFieldIdx = 2; }
    renderAll(false);
  });
  $("chkEssential").addEventListener("click", () => { clearScenarioActive(); STATE.isEssential = !STATE.isEssential; renderAll(false); });
  $("chkForgedZ2").addEventListener("click", () => { clearScenarioActive(); STATE.forgedZ2 = !STATE.forgedZ2; renderAll(false); });
  $("chkDryRun").addEventListener("click", () => { clearScenarioActive(); STATE.dryRun = !STATE.dryRun; renderAll(false); });

  $("flowPlayBtn").addEventListener("click", () => {
    playing = !playing;
    $("flowPlayBtn").textContent = playing ? "Pause" : "Play";
  });
  $("flowStepBtn").addEventListener("click", () => {
    playing = false; $("flowPlayBtn").textContent = "Play";
    progress = progress >= lastEval.stopZone ? 0 : Math.min(lastEval.stopZone, Math.floor(progress) + 1);
    updatePacketVisual();
  });
  $("flowReplayBtn").addEventListener("click", () => {
    progress = 0; playing = true; $("flowPlayBtn").textContent = "Pause"; updatePacketVisual();
  });

  document.querySelectorAll(".env-layer").forEach((el) => {
    const activate = (e) => { e.stopPropagation(); STATE.activeLayer = Number(el.dataset.layer); renderEnvelope(lastEval); };
    el.addEventListener("click", activate);
    el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); activate(e); } });
  });
  $("envTamperBtn").addEventListener("click", () => { clearScenarioActive(); STATE.tamperedLayers.add(STATE.activeLayer); renderAll(false); });
  $("envResetBtn").addEventListener("click", () => { STATE.tamperedLayers.clear(); STATE.forgedZ2 = false; STATE.sigCount = 1; STATE.skewMs = 12; STATE.leaseMs = 4000; STATE.epochDelta = 0; STATE.pidRecycled = false; renderAll(false); });

  document.querySelectorAll(".slab-slice").forEach((s) => {
    s.addEventListener("click", () => { STATE.curSlab = s.dataset.slab; STATE.curFieldIdx = 0; renderSlab(); });
  });
  document.querySelectorAll(".u-btn").forEach((b) => {
    b.addEventListener("click", () => { STATE.curUnion = b.dataset.union; STATE.curFieldIdx = 0; renderAll(false); });
  });
  $("pidRecycleBtn").addEventListener("click", () => {
    clearScenarioActive(); STATE.pidRecycled = !STATE.pidRecycled;
    if (STATE.pidRecycled) { STATE.curSlab = "line1"; STATE.curFieldIdx = 2; }
    renderAll(false);
  });

  $("toggleLeakyBtn").addEventListener("click", () => {
    STATE.showLeaky = !STATE.showLeaky;
    const btn = $("toggleLeakyBtn");
    btn.setAttribute("aria-pressed", String(STATE.showLeaky));
    btn.textContent = STATE.showLeaky ? "Hide leaky baseline" : "Show leaky baseline";
    $("leakyLine").setAttribute("opacity", STATE.showLeaky ? "1" : "0");
    $("leakyLabel").setAttribute("opacity", STATE.showLeaky ? "1" : "0");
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
    $("rssTooltip").textContent = `call #${calls.toLocaleString()} · K-ARGUS RSS: 14,448 KB (Δ 0 KB)${STATE.showLeaky ? ` · leaky baseline ≈ +${Math.round(relX * 152)} KB` : ""}`;
  });
  rssHit.addEventListener("mouseleave", () => {
    $("rssCross").setAttribute("opacity", "0");
    $("rssDot").setAttribute("opacity", "0");
    $("rssTooltip").textContent = "Hover chart to scrub 2,500-call burst";
  });

  document.querySelectorAll(".shot-tabs .t-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".shot-tabs .t-btn").forEach((x) => x.classList.toggle("is-active", x === b));
      $("consoleImg").src = b.dataset.shot;
      $("consoleImg").alt = b.dataset.alt;
    });
  });

  $("copyReproBtn").addEventListener("click", async () => {
    const btn = $("copyReproBtn");
    try { await navigator.clipboard.writeText($("reproCode").textContent); btn.textContent = "Copied!"; }
    catch { btn.textContent = "Select & Copy"; }
    setTimeout(() => { btn.textContent = "Copy"; }, 1400);
  });

  /* Subtle scroll chrome (zero scroll-height mutation) */
  const barEl = $("readProgress");
  let scrollRaf = 0;
  const updateScrollChrome = () => {
    scrollRaf = 0;
    const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    if (barEl) barEl.style.transform = `scaleX(${Math.min(1, Math.max(0, window.scrollY / max)).toFixed(4)})`;
    const probe = window.scrollY + 140;
    let activeId = "";
    document.querySelectorAll("main section[id]").forEach((sec) => { if (sec.offsetTop <= probe) activeId = sec.id; });
    document.querySelectorAll(".mast-nav a[href^='#']").forEach((a) => {
      a.classList.toggle("is-current", a.getAttribute("href") === `#${activeId}`);
    });
  };
  window.addEventListener("scroll", () => { if (!scrollRaf) scrollRaf = requestAnimationFrame(updateScrollChrome); }, { passive: true });
  window.addEventListener("resize", updateScrollChrome, { passive: true });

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

  document.querySelectorAll(".proof-cell").forEach((el) => {
    el.addEventListener("pointermove", (e) => {
      const r = el.getBoundingClientRect();
      el.style.setProperty("--mx", `${(e.clientX - r.left).toFixed(0)}px`);
      el.style.setProperty("--my", `${(e.clientY - r.top).toFixed(0)}px`);
    });
  });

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
    plates.forEach((p) => { if (p.getBoundingClientRect().top > window.innerHeight * 0.95) p.classList.add("reveal-wait"); io.observe(p); });
  }

  /* Initial Render */
  renderAll(true);
  updateScrollChrome();
  if (reducedMotion) $("flowPlayBtn").textContent = "Play";
  requestAnimationFrame(tickFlow);
})();
