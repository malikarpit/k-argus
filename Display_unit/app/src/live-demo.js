import { html, copyHashMarkup } from './helpers.js';
import { destinations, destinationGroups } from './destinations.js';
import { backlogDestinations, liveDemoTabs } from './routes.js';
import { canUseLiveDemoApi, demoRunExportHref } from './live-demo-api.js';

const TAB_META = {
  presentation: {
    label: 'Presentation',
    title: 'Live incident walkthrough',
    subtitle: 'Observe real eBPF LSM events, DSSE ingress, C++ counterfactuals, and scoped cgroup containment on kargus-demo.',
  },
  workloads: {
    label: 'Workloads',
    title: 'Guest workloads & uploads',
    subtitle: 'Run the 6 allowlisted workload recipes or execute a confined script/ELF64 sample inside network-isolated kargus-demo.',
  },
  investigation: {
    label: 'Investigation',
    title: 'Process & anchor investigation',
    subtitle: 'Inspect 5-tuple ProcessAnchors, parent relationships, and correlated kargus-obs / kargus-assess / kargus-auth records.',
  },
  consequences: {
    label: 'Consequences',
    title: 'Counterfactual consequence analysis',
    subtitle: 'Evaluate security benefit, availability impact, reversibility, and Safety Gates 1–2 from C++ kargus_demo_explain.',
  },
  authority: {
    label: 'Authority & Effect',
    title: 'Authority refusal & scoped proof',
    subtitle: 'Keep kargus-auth refusals separate from the scoped proof PEP, then verify all 5 physical containment and recovery oracles.',
  },
  lab: {
    label: 'Challenge Lab',
    title: 'Architecture challenge lab',
    subtitle: 'Run the 15 component proofs across 4 security pillars and inject bounded guest service faults.',
  },
  runs: {
    label: 'Runs & Evidence',
    title: 'Runs, P13 packets & capabilities',
    subtitle: 'Review run history, staleness checks, the 10-capability register, and export sealed P13 evidence packets.',
  },
  environment: {
    label: 'Environment',
    title: 'Guest environment & resources',
    subtitle: 'Manage the isolated kargus-demo Lima VM and inspect systemd MemoryCurrent, PIDs, and kernel BPF attachment state.',
  },
};

const STAGES = [
  ['workload', 'Workload'],
  ['observation', 'Observation'],
  ['evidence', 'Evidence'],
  ['assessment', 'Assessment'],
  ['authority', 'Authority'],
  ['admission', 'Admission'],
  ['effect', 'Effect'],
  ['recovery', 'Recovery'],
];

const READINESS_LABELS = [
  ['vm', 'Linux guest'],
  ['bpf', 'BPF hook'],
  ['signed_ingress', 'Signed ingress'],
  ['authority', 'Authority'],
  ['proof_pep', 'Proof PEP'],
  ['normal_pep', 'Normal PEP'],
  ['workloads', 'Workloads'],
];

const FALLBACK_SCENARIOS = [
  { id: 'benign', name: 'Benign baseline', description: 'Measure the disposable application before an incident.' },
  { id: 'incident', name: 'Service compromise', description: 'A service spawns a shell, executes from /tmp, contacts a guest-only sink and attempts a protected-file open.' },
  { id: 'temp_exec', name: 'Temporary payload', description: 'A harmless long-running executable exercises the temporary-directory detection rule.' },
  { id: 'connect', name: 'Outbound attempt', description: 'Connect to the isolated guest sink. A connection alone may not match a threat rule.' },
  { id: 'file_access', name: 'Credential access attempt', description: 'Attempt to open /etc/shadow without reading its contents; show the actual result.' },
  { id: 'fileless', name: 'Fileless execution', description: 'Execute a harmless memfd sample; inspect actual kernel coverage.' },
];

const DEFAULT_PILLARS = [
  {
    id: 'provenance',
    name: 'Provenance & Evidence',
    attack: 'Spoofed, truncated, or tampered telemetry bytes injected between kernel observation and broker ingestion.',
    invariant: 'Ed25519 DSSE envelopes verify exact received bytes and reject tampered evidence before Zone 2 admission.',
    challenges: ['evidence', 'tampering'],
  },
  {
    id: 'mesh',
    name: 'Authenticated Mesh',
    attack: 'Rogue peer impersonation, revoked peer keys, mutated relay frames, or expired telemetry replay across nodes.',
    invariant: 'mTLS peers enforce identity, key revocation, immutable relay bytes, and expiry gates with zero remote execution authority.',
    challenges: ['mesh', 'rogue_peer', 'key_revocation', 'immutable_relay', 'expiry_gate'],
  },
  {
    id: 'assessment',
    name: 'Assessment & Consequences',
    attack: 'Correlated single-source flooding, missing process ancestry, unsafe containment tradeoffs, or malformed action certificates.',
    invariant: 'Effective-support calculus, counterfactual safety gates, and strict certificate parsing bound assessment without granting actuation.',
    challenges: ['support', 'consequences', 'certificate', 'missing_ancestry'],
  },
  {
    id: 'enforcement',
    name: 'Authorization & Target PEP',
    attack: 'Out-of-scope capability tokens, delivery ACK spoofing, or replayed containment authorizations at the target PEP.',
    invariant: 'Target PEP independently validates signature, scope, nonce freshness, and target veto before any kernel actuation.',
    challenges: ['veto', 'wrong_scope', 'ack_vs_effect', 'replay'],
  },
];

const CHALLENGE_NAMES = {
  evidence: 'Exact DSSE received-byte verification',
  tampering: 'Adversarial evidence tampering matrix',
  missing_ancestry: 'Missing ancestry fail-closed test',
  mesh: 'Two-node mTLS zero action authority',
  rogue_peer: 'Spoofed peer rejected without admission',
  key_revocation: 'Peer key rotation and revocation',
  immutable_relay: 'Immutable relay A -> B -> C',
  expiry_gate: 'Relay drops expired evidence',
  support: 'Effective support N_eff calculus',
  consequences: 'Counterfactual evaluator bounds',
  veto: 'Target veto dry-run suite',
  wrong_scope: 'Negative gate: wrong scope',
  ack_vs_effect: 'Delivery ack is not admission',
  certificate: 'Consequence certificate binding',
  replay: 'PEP negative matrix & replay guard',
};

function fmtTime(iso) {
  if (!iso) return 'Unavailable';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().slice(11, 19) + ' UTC';
}

function fmtBytesMiB(val) {
  if (val === null || val === undefined || !/^\d+$/.test(String(val))) return 'Unavailable';
  return (Number(val) / 1048576).toFixed(1) + ' MiB';
}

function toneClass(kind) {
  const s = String(kind || '').toUpperCase();
  if (['READY', 'PASSED', 'COMPLETED', 'LIVE', 'PERMITTED', 'ACTIVE', 'OBSERVED', 'GOOD'].includes(s)) return 'status-good';
  if (['FAILED', 'BLOCKED', 'VETOED', 'ERROR', 'STOPPED'].includes(s)) return 'status-danger';
  if (['DEGRADED', 'PARTIAL', 'STALE', 'UNKNOWN', 'BRIDGED', 'STARTING', 'RUNNING', 'WARNING'].includes(s)) return 'status-warn';
  return 'status-info';
}

function badge(label, toneSource = label) {
  return `<span class="status-tag ${toneClass(toneSource)}">${html(label)}</span>`;
}

function svgMeterBar(value, max = 1, { threshold = null, threshold2 = null, label = '' } = {}) {
  const safeMax = max > 0 ? max : 1;
  const num = Number(value);
  const clamped = Number.isFinite(num) ? Math.max(0, Math.min(safeMax, num)) : 0;
  const pct = ((clamped / safeMax) * 100).toFixed(1);
  const t1 = threshold !== null ? ((Math.min(safeMax, threshold) / safeMax) * 100).toFixed(1) : null;
  const t2 = threshold2 !== null ? ((Math.min(safeMax, threshold2) / safeMax) * 100).toFixed(1) : null;
  return `<svg class="ld-bar-svg" viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="${html(label)}">
    <rect class="ld-bar-track" x="0" y="1" width="100" height="8" rx="2"/>
    <rect class="ld-bar-fill" x="0" y="1" width="${pct}" height="8" rx="2"/>
    ${t1 !== null ? `<line class="ld-bar-tick" x1="${t1}" y1="0" x2="${t1}" y2="10"/>` : ''}
    ${t2 !== null ? `<line class="ld-bar-tick is-hard" x1="${t2}" y1="0" x2="${t2}" y2="10"/>` : ''}
  </svg>`;
}

function getDemoState(state) {
  return state.liveDemo ?? {};
}

function getSnapshot(state) {
  return getDemoState(state).snapshot ?? {
    version: 'kargus.demo.v1',
    commit: '',
    source_fingerprint: '',
    environment: { status: canUseLiveDemoApi() ? 'NOT_CHECKED' : 'OFFLINE', readiness: {} },
    jobs: [],
    runs: [],
    scenarios: FALLBACK_SCENARIOS,
    challenges: Object.entries(CHALLENGE_NAMES).map(([id, name]) => ({ id, name, kind: 'COMPONENT' })),
    pillars: DEFAULT_PILLARS,
    capabilities: [],
    display_resources: null,
  };
}

function isBusy(snap) {
  const status = snap.environment?.status;
  return Boolean(snap.active_job) || status === 'STARTING' || status === 'NOT_CHECKED';
}

function isNativeReady(snap) {
  const r = snap.environment?.readiness || {};
  return Boolean(r.bpf && r.workloads);
}

function isProofReady(snap) {
  const r = snap.environment?.readiness || {};
  return Boolean(r.proof_pep && r.workloads);
}

function getProcessList(state) {
  const demo = getDemoState(state);
  const snap = getSnapshot(state);
  if (demo.run?.processes?.length) return demo.run.processes;
  return snap.environment?.processes || [];
}

function getSelectedProcess(state) {
  const ps = getProcessList(state);
  const pid = state.liveDemoPid ? String(state.liveDemoPid) : '';
  return ps.find(p => String(p.pid) === pid) || ps.find(p => p.label === 'worker') || ps[0] || null;
}

function getMergedRows(state) {
  const demo = getDemoState(state);
  const interval = demo.interval || 'all';
  const sourceMode = demo.sourceMode || 'all';
  const stageFilter = demo.stageFilter || 'all';
  const run = demo.run;
  const incident = demo.incident;
  const all = [...(incident?.events || []), ...(run?.events || [])];
  const endMs = Date.parse(run?.finished || run?.created || '') || Date.now();
  return all.filter(ev => {
    if (sourceMode !== 'all' && ev.kind !== sourceMode) return false;
    if (stageFilter !== 'all' && ev.stage !== stageFilter) return false;
    if (interval !== 'all') {
      const t = Date.parse(ev.at || '');
      if (Number.isFinite(t) && t < endMs - Number(interval) * 1000) return false;
    }
    return true;
  });
}

function renderSidebar(state) {
  const navOpen = Boolean(state.mobileNavOpen);
  const destMap = new Map(destinations);
  return `<nav class="destination-nav${navOpen ? ' open' : ''}" id="operator-sidebar" data-open="${navOpen}" aria-label="Operator destinations">
    <div class="nav-group live-demo-nav-group" role="group" aria-label="Interactive VM">
      <span class="nav-section-label">Interactive VM</span>
      <a class="live-demo-nav-link" href="#/live-demo" aria-current="page">Live demo</a>
    </div>
    ${destinationGroups.map(group => `<div class="nav-group" role="group" aria-label="${html(group.label)}">
      <span class="nav-section-label">${html(group.label)}</span>
      ${group.items.map(key => `<button type="button" data-action="DESTINATION" data-value="${key}">${html(destMap.get(key) ?? key)}</button>`).join('')}
    </div>`).join('')}
    <div class="nav-group">
      <span class="nav-section-label">Investigate</span>
      <nav class="backlog-nav" aria-label="Investigations">
        ${backlogDestinations.map(([key, label]) => `<a href="#/${key}">${html(label)}</a>`).join('')}
      </nav>
    </div>
    <label class="destination-switch">Workspace <select data-action="DESTINATION_PICK">
      <option value="live-demo" selected>Live demo</option>
      ${destinationGroups.map(group => `<optgroup label="${html(group.label)}">${group.items.map(key =>
        `<option value="${key}">${html(destMap.get(key) ?? key)}</option>`).join('')}</optgroup>`).join('')}
      <optgroup label="Investigate">${backlogDestinations.map(([key, label]) =>
        `<option value="${key}">${html(label)}</option>`).join('')}</optgroup>
    </select></label>
  </nav>
  <div class="nav-drawer-backdrop" data-action="CLOSE_NAV_DRAWER" ${navOpen ? '' : 'hidden'}></div>`;
}

function renderTelemetryHeader(state, snap, demo) {
  const env = snap.environment || {};
  const readiness = env.readiness || {};
  const readyCount = READINESS_LABELS.filter(([k]) => Boolean(readiness[k])).length;
  const bpf = env.bpf_link || {};
  const probes = env.live_probes || {};
  const runs = snap.runs || [];

  const freezeBadge = probes.cgroup_frozen === true
    ? badge('1 Frozen', 'WARNING')
    : probes.cgroup_frozen === false
      ? badge('0 Running', 'GOOD')
      : badge('Unknown', 'UNKNOWN');

  const apiHealth = probes.api_bystander_ok === true
    ? `Healthy · HTTP ${probes.api_status_code ?? 200}${probes.api_latency_ms != null ? ` (${Number(probes.api_latency_ms).toFixed(1)} ms)` : ''}`
    : probes.api_bystander_ok === false
      ? 'Unreachable'
      : 'Unavailable';

  const hasBaseline = runs.some(r => r.scenario === 'benign' && !r.stale);
  const hasIncident = runs.some(r => r.scenario === 'incident' && !r.stale);
  const hasProcess = Boolean(getSelectedProcess(state));
  const hasModel = Boolean(demo.run?.decisions?.length);
  const hasProof = Boolean(demo.run?.effect?.passed) || runs.some(r => r.scenario === 'proof' && r.status === 'PASSED');
  const hasChallengeOrPacket = Boolean(demo.run?.packet?.record_sha256) || runs.some(r => r.kind === 'COMPONENT' && r.status === 'PASSED');

  const presenterSteps = [
    ['1. Baseline', '#/live-demo/presentation', hasBaseline, 'Run benign baseline'],
    ['2. Incident', '#/live-demo/presentation', hasIncident, 'Trigger live incident'],
    ['3. Investigation', '#/live-demo/investigation', hasProcess, 'Inspect 5-tuple ProcessAnchor'],
    ['4. Consequences', '#/live-demo/consequences', hasModel, 'Run C++ counterfactuals'],
    ['5. Authority & Proof', '#/live-demo/authority', hasProof, 'Verify refusal vs scoped thaw'],
    ['6. Challenge & Export', '#/live-demo/runs', hasChallengeOrPacket, 'Run lab & export P13 packet'],
  ];

  return `<section class="ld-telemetry-strip" aria-label="Live guest telemetry and readiness">
    <div class="ld-telemetry-top">
      <div class="ld-kpi-row">
        <div class="ld-kpi-card">
          <span class="meta-kicker">Guest readiness</span>
          <strong>${readyCount} / 7 <small>observed</small></strong>
        </div>
        <div class="ld-kpi-card">
          <span class="meta-kicker">Kernel BPF LSM</span>
          <strong>${bpf.prog_id ? `prog_id ${html(bpf.prog_id)} · link_id ${html(bpf.link_id ?? '—')}` : 'Link unavailable'}</strong>
        </div>
        <div class="ld-kpi-card">
          <span class="meta-kicker">Worker heartbeat &amp; cgroup.freeze</span>
          <strong>${probes.worker_heartbeat != null ? `#${html(probes.worker_heartbeat)}` : 'Unavailable'} ${freezeBadge}</strong>
        </div>
        <div class="ld-kpi-card">
          <span class="meta-kicker">API bystander</span>
          <strong>${html(apiHealth)}</strong>
        </div>
      </div>
      <div class="ld-readiness-pills" role="list" aria-label="Readiness checks">
        ${READINESS_LABELS.map(([key, label]) => {
          const ok = Boolean(readiness[key]);
          return `<span role="listitem" class="ld-pill ${ok ? 'is-ready' : 'is-unready'}"><span class="ld-pill-dot" aria-hidden="true"></span>${html(label)}</span>`;
        }).join('')}
      </div>
    </div>
    <details class="ld-presenter-bar" data-disclosure="ld-presenter-bar">
      <summary>
        <span>Guided presenter path (6 steps)</span>
        <span class="ld-presenter-progress">${presenterSteps.filter(([, , done]) => done).length}/6 observed</span>
      </summary>
      <ol class="ld-presenter-steps">
        ${presenterSteps.map(([label, href, done, hint]) => `<li class="${done ? 'is-done' : ''}">
          <a href="${html(href)}">
            <strong>${html(label)}</strong>
            <small>${html(hint)}</small>
            ${badge(done ? 'Observed' : 'Pending', done ? 'GOOD' : 'UNKNOWN')}
          </a>
        </li>`).join('')}
      </ol>
    </details>
  </section>`;
}

function renderSubnav(activeTab, state) {
  const q = new URLSearchParams();
  if (state.liveDemoRun) q.set('run', String(state.liveDemoRun));
  if (state.liveDemoPid) q.set('pid', String(state.liveDemoPid));
  const suffix = q.size ? '?' + q.toString() : '';
  return `<nav class="ld-subnav" aria-label="Live demo views">
    ${liveDemoTabs.map(tab => {
      const meta = TAB_META[tab];
      const href = tab === 'presentation' && !suffix ? '#/live-demo' : `#/live-demo/${tab}${suffix}`;
      return `<a href="${html(href)}" ${tab === activeTab ? 'aria-current="page"' : ''}>${html(meta.label)}</a>`;
    }).join('')}
  </nav>`;
}

function renderContextBar(state, snap, demo) {
  const runs = snap.runs || [];
  const run = demo.run;
  const offline = !canUseLiveDemoApi() || demo.offline;
  const envStatus = snap.environment?.status || 'NOT_CHECKED';
  const busy = isBusy(snap);

  const offlineBanner = !canUseLiveDemoApi()
    ? `<div class="ld-notice ld-notice-warn" role="status">
        <strong>Offline preview (ONE_CLICK_PREVIEW.html)</strong>
        <p>Live VM execution, SSE streaming, and guest commands require the local server (<code>node Display_unit/app/scripts/serve.mjs</code>). Explore <a href="#/recorded">Recorded evidence</a>, <a href="#/demo/overview">Demo data</a>, or <a href="#/replay">Synthetic replay</a> offline.</p>
      </div>`
    : demo.offline
      ? `<div class="ld-notice ld-notice-warn" role="status">
          <strong>Demo controller unavailable</strong>
          <p>${html(demo.error || 'Cannot reach /api/v1/demo/state. Displayed records are retained from the previous sample.')}</p>
        </div>`
      : ['STOPPED', 'NOT_STARTED', 'BLOCKED', 'DEGRADED'].includes(envStatus)
        ? `<div class="ld-notice ${envStatus === 'BLOCKED' ? 'ld-notice-danger' : 'ld-notice-warn'}" role="status">
            <strong>Guest status: ${html(envStatus)}</strong>
            <p>${html(snap.environment?.reason || 'Start the isolated Linux guest in Environment or via Start VM to run live workloads.')}</p>
            <div class="ld-inline-actions">
              ${['STOPPED', 'NOT_STARTED', 'BLOCKED'].includes(envStatus) ? `<button type="button" class="primary-button" data-action="LIVE_DEMO_CMD" data-command="boot_vm" ${busy ? 'disabled' : ''}>Start VM</button>` : ''}
              <a class="outline-button" href="#/live-demo/environment">Open Environment</a>
            </div>
          </div>`
        : '';

  const jobBanner = snap.active_job
    ? `<div class="ld-notice ld-notice-info" role="status" aria-live="polite">
        <strong>Operation running: ${html((snap.jobs || []).find(j => j.id === snap.active_job)?.command || 'command')}</strong>
        <p>Live events stream into the active run as each stage completes.</p>
      </div>`
    : '';

  const staleBanner = run?.stale
    ? `<div class="ld-notice ld-notice-warn" role="alert">
        <strong>Stale run inputs</strong>
        <p>Run <code>${html(run.id.slice(0, 8))}</code> was captured against an earlier source fingerprint and cannot count as a current pass.</p>
      </div>`
    : '';

  return `${offlineBanner}${jobBanner}${staleBanner}
  <div class="ld-context-bar" role="region" aria-label="Run and stream filters">
    <label class="ld-field-inline">Run
      <select id="ld-run-select" data-action="LIVE_DEMO_RUN_PICK">
        <option value="">Latest session run</option>
        ${runs.map(r => `<option value="${html(r.id)}" ${r.id === (state.liveDemoRun || run?.id || '') ? 'selected' : ''}>${html(r.scenario)} · ${html(fmtTime(r.created))}${r.stale ? ' · stale' : ''}</option>`).join('')}
      </select>
    </label>
    <label class="ld-field-inline">Window
      <select id="ld-interval-select" data-action="LIVE_DEMO_INTERVAL">
        <option value="all" ${(demo.interval || 'all') === 'all' ? 'selected' : ''}>All captured time</option>
        <option value="30" ${demo.interval === '30' ? 'selected' : ''}>Last 30 s</option>
        <option value="300" ${demo.interval === '300' ? 'selected' : ''}>Last 5 min</option>
      </select>
    </label>
    <label class="ld-field-inline">Provenance
      <select id="ld-source-select" data-action="LIVE_DEMO_SOURCE">
        ${['all', 'LIVE', 'BRIDGED', 'COMPONENT'].map(v => `<option value="${v}" ${(demo.sourceMode || 'all') === v ? 'selected' : ''}>${v === 'all' ? 'All capture classes' : v}</option>`).join('')}
      </select>
    </label>
    <div class="ld-context-badges">
      ${run ? badge(run.kind || 'LIVE', run.kind) : badge('No run selected', 'UNKNOWN')}
      ${run ? badge(run.stale ? 'Stale' : (run.status || 'RECORDED'), run.stale ? 'STALE' : run.status) : ''}
      ${offline ? badge('Offline', 'UNKNOWN') : ''}
      <span class="mono ld-commit-ref">${snap.commit ? `Commit ${html(snap.commit.slice(0, 8))}` : ''}</span>
    </div>
  </div>`;
}

function renderPipelineStrip(rows, activeStage) {
  return `<div class="ld-stage-strip" role="group" aria-label="8-stage security pipeline">
    ${STAGES.map(([id, label]) => {
      const items = rows.filter(e => e.stage === id);
      const unknownCount = items.filter(e => e.outcome === 'UNKNOWN').length;
      const confirmed = items.length - unknownCount;
      const statusText = confirmed > 0 ? `${confirmed} record${confirmed === 1 ? '' : 's'}` : unknownCount > 0 ? 'Unknown' : 'Not observed';
      const tone = confirmed > 0 ? 'is-observed' : unknownCount > 0 ? 'is-unknown' : 'is-empty';
      const pressed = activeStage === id;
      return `<button type="button" class="ld-stage-card ${tone}" data-action="LIVE_DEMO_STAGE" data-value="${id}" aria-pressed="${pressed}">
        <span class="ld-stage-name">${html(label)}</span>
        <small>${html(statusText)}</small>
      </button>`;
    }).join('')}
  </div>`;
}

function renderCausalGraph(state) {
  const demo = getDemoState(state);
  const ps = getProcessList(state).slice(0, 12);
  const selected = getSelectedProcess(state);
  const edges = demo.run?.edges || [];
  if (!ps.length) {
    return `<div class="ld-empty">
      <h3>Awaiting guest process anchors</h3>
      <p>Start the Linux guest and run <strong>Benign baseline</strong> or <strong>Run live incident</strong> to populate real 5-tuple process identities.</p>
    </div>`;
  }
  const cols = ps.length <= 3 ? ps.length : 4;
  const positions = new Map(ps.map((p, i) => {
    const col = i % cols;
    const row = Math.floor(i / cols);
    const x = cols === 1 ? 340 : cols === 2 ? 190 + col * 300 : cols === 3 ? 120 + col * 220 : 95 + col * 165;
    const y = ps.length <= 3 ? (i === 1 ? 95 : 210) : 70 + row * 105;
    return [p.id, { x, y }];
  }));
  const height = ps.length > 8 ? 380 : ps.length > 4 ? 280 : 280;

  return `<div class="ld-graph-wrap">
    <svg class="ld-causal-svg" viewBox="0 0 680 ${height}" role="img" aria-label="Causal process and declared dependency graph">
      <defs>
        <marker id="ld-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="currentColor"/>
        </marker>
      </defs>
      ${edges.map(edge => {
        const a = positions.get(edge.from);
        const b = positions.get(edge.to);
        if (!a || !b) return '';
        const cls = edge.kind === 'BRIDGED' ? 'is-declared' : edge.relationship === 'INFERRED' ? 'is-inferred' : 'is-observed';
        const title = edge.type || edge.relationship || 'edge';
        return `<path class="ld-edge ${cls}" d="M${a.x},${a.y} L${b.x},${b.y}" marker-end="url(#ld-arrow)"><title>${html(title)}</title></path>`;
      }).join('')}
      ${ps.map(p => {
        const pos = positions.get(p.id);
        const isSel = selected && String(selected.pid) === String(p.pid);
        return `<g class="ld-node ${isSel ? 'is-selected' : ''}" tabindex="0" role="button" aria-label="Inspect ${html(p.label)} PID ${html(p.pid)}" data-action="LIVE_DEMO_SELECT_PID" data-pid="${html(p.pid)}">
          <rect x="${pos.x - 66}" y="${pos.y - 28}" width="132" height="56" rx="7"/>
          <text class="ld-node-title" x="${pos.x}" y="${pos.y - 4}" text-anchor="middle">${html(String(p.label || 'unknown').slice(0, 16))}</text>
          <text class="ld-node-sub" x="${pos.x}" y="${pos.y + 15}" text-anchor="middle">PID ${html(p.pid)}</text>
        </g>`;
      }).join('')}
    </svg>
    <div class="ld-graph-legend" aria-label="Graph edge legend">
      <span class="ld-legend-item"><i class="ld-line-observed" aria-hidden="true"></i>Observed Anchor (5-tuple match)</span>
      <span class="ld-legend-item"><i class="ld-line-inferred" aria-hidden="true"></i>Inferred PID (identity incomplete)</span>
      <span class="ld-legend-item"><i class="ld-line-declared" aria-hidden="true"></i>Declared dependency (api -&gt; worker)</span>
    </div>
  </div>`;
}

function extractAnchor(ev) {
  const details = ev.details;
  if (!details || typeof details !== 'object') return null;
  if (details.anchor && typeof details.anchor === 'object') return details.anchor;
  const payloads = details.payload;
  if (payloads && typeof payloads === 'object') {
    for (const val of Object.values(payloads)) {
      if (val && typeof val === 'object' && val.anchor) return val.anchor;
    }
  }
  return null;
}

function classifyAttemptBadge(ev) {
  const out = String(ev.outcome || ev.details?.outcome || '').toUpperCase();
  if (!out) return '';
  if (['EACCES', 'EPERM', 'DENIED', 'BLOCKED', 'REJECTED', 'FAILED', 'VETOED'].some(k => out.includes(k))) {
    return badge(`Blocked · ${out}`, 'FAILED');
  }
  if (['OK', 'PERMITTED', 'PASSED', 'COMPLETED', 'ADMITTED'].some(k => out.includes(k))) {
    return badge(`Permitted · ${out}`, 'GOOD');
  }
  if (out === 'UNKNOWN') return badge('Unknown', 'UNKNOWN');
  return badge(`Attempted · ${out}`, 'INFO');
}

function formatAnchorSummary(anchor) {
  if (!anchor) return '';
  const boot = anchor.host_boot_uuid ? String(anchor.host_boot_uuid).slice(0, 8) + '…' : 'absent';
  const cg = anchor.cgroup_uuid ?? 'absent';
  const birth = anchor.pidfd_birth_nsec ?? 'absent';
  const pid = anchor.host_pid ?? 'absent';
  const mnt = anchor.mnt_ns_id ?? 'absent';
  return `<div class="ld-anchor-tuple mono" aria-label="5-tuple ProcessAnchor">
    <span>boot=${html(boot)}</span>
    <span>cgroup=${html(cg)}</span>
    <span>birth=${html(birth)}</span>
    <span>pid=${html(pid)}</span>
    <span>mnt_ns=${html(mnt)}</span>
  </div>`;
}

function renderStructuredTimeline(rows, { limit = 25, query = '' } = {}) {
  const needle = query.trim().toLowerCase();
  const matching = needle
    ? rows.filter(ev => JSON.stringify(ev).toLowerCase().includes(needle))
    : rows;

  if (!matching.length) {
    return `<div class="ld-empty">
      <h3>No source records in this filter</h3>
      <p>Run a workload scenario or clear filters. Missing telemetry is never rendered as healthy zero.</p>
    </div>`;
  }

  const slice = matching.slice(-limit).reverse();
  return `<div class="ld-timeline-list">
    ${slice.map(ev => {
      const anchor = extractAnchor(ev);
      const verifiedIngest = ev.verified_ingest || (typeof ev.output === 'string' && ev.output.includes('[VERIFIED_INGEST]'));
      const corr = ev.correlation || {};
      const evId = corr.event_id || ev.details?.event_id || null;
      const propId = corr.proposal_id || null;
      const payloadType = ev.details?.payload ? Object.keys(ev.details.payload)[0] : null;
      const key = `ld-ev-${ev.id || `${ev.stage}-${ev.at}`}`;
      return `<article class="ld-event-card">
        <header class="ld-event-head">
          <div class="ld-event-badges">
            ${badge(ev.stage || 'event', 'INFO')}
            ${badge(ev.kind || 'LIVE', ev.kind)}
            ${classifyAttemptBadge(ev)}
            ${verifiedIngest ? badge('[VERIFIED_INGEST]', 'GOOD') : ''}
            ${payloadType ? `<span class="small-tag mono">${html(payloadType)}</span>` : ''}
          </div>
          <time class="mono ld-event-time" datetime="${html(ev.at || '')}">${html(fmtTime(ev.at))}</time>
        </header>
        <p class="ld-event-msg"><strong>${html(ev.message || ev.stage)}</strong> <span class="muted">· ${html(ev.source || 'source')}</span></p>
        ${anchor ? formatAnchorSummary(anchor) : ''}
        ${evId || propId ? `<div class="ld-corr-chips mono">
          ${evId ? `<span>event_id: ${html(evId)}</span>` : ''}
          ${propId ? `<span>proposal_id: ${html(propId)}</span>` : ''}
        </div>` : ''}
        ${ev.output ? `<p class="ld-log-line mono">${html(ev.output.slice(0, 240))}</p>` : ''}
        <details class="ld-raw-details" data-disclosure="${html(key)}">
          <summary>Raw source record</summary>
          <pre class="mono">${html(JSON.stringify(ev, null, 2))}</pre>
        </details>
      </article>`;
    }).join('')}
  </div>
  <p class="fine-print">Showing ${slice.length} of ${matching.length} matching records.</p>`;
}

function renderPresentationTab(state, snap, demo) {
  const rows = getMergedRows(state);
  const busy = isBusy(snap);
  const ready = isNativeReady(snap);
  const canStart = canUseLiveDemoApi() && !demo.offline && !busy && ['STOPPED', 'NOT_STARTED', 'BLOCKED'].includes(snap.environment?.status);
  const canCmd = canUseLiveDemoApi() && !demo.offline && !busy;

  return `<div class="ld-action-bar">
    <div class="ld-btn-group">
      ${canStart ? `<button type="button" class="outline-button" data-action="LIVE_DEMO_CMD" data-command="boot_vm">Start VM</button>` : ''}
      <button type="button" class="outline-button" data-action="LIVE_DEMO_CMD" data-command="reset" ${!canCmd ? 'disabled' : ''}>Reset VM services</button>
      <button type="button" class="outline-button" data-action="LIVE_DEMO_CMD" data-command="scenario" data-value="benign" ${!canCmd || !ready ? 'disabled' : ''}>Benign baseline</button>
      <button type="button" class="primary-button" data-action="LIVE_DEMO_CMD" data-command="scenario" data-value="incident" ${!canCmd || !ready ? 'disabled' : ''}>Run live incident</button>
    </div>
    <span class="fine-print">Controlled incident captures up to 5 attempts; every attempt is recorded.</span>
  </div>
  ${renderPipelineStrip(rows, demo.stageFilter || 'all')}
  <div class="ld-two-col">
    <section class="frame-panel" aria-labelledby="ld-graph-heading">
      <div class="panel-top">
        <h2 id="ld-graph-heading">Causal process &amp; dependency graph</h2>
        <a class="dest-link" href="#/live-demo/investigation">Full process table</a>
      </div>
      ${renderCausalGraph(state)}
    </section>
    <section class="frame-panel" aria-labelledby="ld-summary-heading">
      <div class="panel-top">
        <h2 id="ld-summary-heading">Live incident posture</h2>
        <a class="dest-link" href="#/live-demo/authority">Authority &amp; proof</a>
      </div>
      <dl class="perspective-facts">
        <div><dt>Observed records</dt><dd>${rows.length}</dd></div>
        <div><dt>Authority daemon</dt><dd>${rows.some(e => e.stage === 'authority' && e.source === 'kargus-auth') ? 'Response captured' : rows.some(e => e.stage === 'authority' && e.outcome === 'UNKNOWN') ? 'Unresolved' : 'Not observed'}</dd></div>
        <div><dt>Scoped effect proof</dt><dd>${demo.run?.effect?.passed ? 'Passed (5/5 oracles)' : 'Not run'}</dd></div>
        <div><dt>C++ counterfactuals</dt><dd>${demo.run?.decisions?.length ? `${demo.run.decisions.length} actions evaluated` : 'Not evaluated'}</dd></div>
      </dl>
      <div class="truth-note">
        <strong>Doctrine boundary:</strong> Authentication != Trust · Evidence != Authority · Assessment != Execution. A refused live authority path stays visible; scoped proof uses an isolated scenario basis.
      </div>
    </section>
  </div>
  <section class="frame-panel ld-section-gap" aria-labelledby="ld-timeline-heading">
    <div class="panel-top">
      <h2 id="ld-timeline-heading">Syscall &amp; DSSE event timeline</h2>
      <a class="dest-link" href="#/live-demo/runs">All run records</a>
    </div>
    ${renderStructuredTimeline(rows, { limit: 15 })}
  </section>`;
}

function renderWorkloadsTab(state, snap, demo) {
  const scenarios = snap.scenarios?.length ? snap.scenarios : FALLBACK_SCENARIOS;
  const chosen = demo.scenarioChoice || 'incident';
  const busy = isBusy(snap);
  const ready = isNativeReady(snap);
  const canCmd = canUseLiveDemoApi() && !demo.offline && !busy && ready;
  const rows = getMergedRows(state).filter(e => e.stage === 'workload');

  return `<div class="ld-two-col equal">
    <section class="frame-panel" aria-labelledby="ld-recipes-heading">
      <h2 id="ld-recipes-heading">Built-in guest recipes (6)</h2>
      <p class="fine-print">Executed inside netns <code>kargus-demo</code> with no external route. Recipe names never dictate detector verdicts.</p>
      <div class="ld-recipe-list" role="radiogroup" aria-label="Built-in workload recipes">
        ${scenarios.map(s => `<label class="ld-recipe-option ${s.id === chosen ? 'is-selected' : ''}">
          <input type="radio" name="ld-scenario" value="${html(s.id)}" data-action="LIVE_DEMO_SCENARIO_PICK" ${s.id === chosen ? 'checked' : ''}>
          <span><strong>${html(s.name)}</strong><small>${html(s.description)}</small></span>
        </label>`).join('')}
      </div>
      <div class="ld-btn-group ld-section-gap">
        <button type="button" class="primary-button" data-action="LIVE_DEMO_RUN_SCENARIO" ${!canCmd ? 'disabled' : ''}>Run selected scenario</button>
      </div>
    </section>
    <div class="ld-stack">
      <section class="frame-panel" aria-labelledby="ld-upload-heading">
        <h2 id="ld-upload-heading">Confined custom workload upload</h2>
        <p class="fine-print">Single <code>.sh</code>, <code>.py</code>, or matching Linux ELF64 executable (&lt;= 10 MiB, 30 s timeout, 128 MiB MemoryMax, 64 TasksMax, no external network).</p>
        <div class="ld-upload-box">
          <label class="ld-field">Select workload file
            <input type="file" id="ld-workload-file" accept=".sh,.py,application/x-executable,application/octet-stream">
          </label>
          <button type="button" class="outline-button" data-action="LIVE_DEMO_UPLOAD" ${!canCmd ? 'disabled' : ''}>Upload &amp; execute in guest</button>
        </div>
        ${demo.uploadStatus ? `<p class="fine-print" role="status">${html(demo.uploadStatus)}</p>` : ''}
      </section>
      <section class="frame-panel" aria-labelledby="ld-workload-events-heading">
        <h2 id="ld-workload-events-heading">Recent workload execution records</h2>
        ${renderStructuredTimeline(rows, { limit: 8 })}
      </section>
    </div>
  </div>`;
}

function renderStructuredObservationsTable(obsList, filter = '') {
  if (!Array.isArray(obsList) || !obsList.length) return '';
  const needle = filter.trim().toLowerCase();
  const filtered = needle
    ? obsList.filter(o => JSON.stringify(o).toLowerCase().includes(needle))
    : obsList;
  if (!filtered.length) return '';
  return `<section class="frame-panel ld-section-gap" aria-labelledby="ld-struct-obs-heading">
    <div class="panel-top">
      <h2 id="ld-struct-obs-heading">Structured kernel observations &amp; [VERIFIED_INGEST] correlation</h2>
      <span class="fine-print">${filtered.length} of ${obsList.length} bounded observations</span>
    </div>
    <div class="dest-table-scroll ld-table-wrap">
      <table class="dest-table">
        <thead><tr><th scope="col" class="num">Seq</th><th scope="col">Modality</th><th scope="col" class="num">PID</th><th scope="col">Target / Path</th><th scope="col">Assess ingest</th><th scope="col">event_id</th></tr></thead>
        <tbody>
          ${filtered.slice(-60).reverse().map(o => `<tr>
            <td class="num mono">${html(o.kernel_sequence ?? '—')}</td>
            <td>${badge(o.kind || 'Obs', 'INFO')}</td>
            <td class="num mono">${html(o.pid ?? '—')}${o.parent_pid != null ? ` <small>(ppid ${html(o.parent_pid)})</small>` : ''}</td>
            <td class="mono">${html(o.binary_path || o.target_path || o.remote_addr || '—')}</td>
            <td>${o.verified_ingest === true ? badge('[VERIFIED_INGEST]', 'GOOD') : o.verified_ingest === false ? badge('Unmatched', 'WARN') : badge('Unknown', 'UNKNOWN')}</td>
            <td class="mono">${html(o.event_id ?? 'Not emitted')}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>
  </section>`;
}

function renderInvestigationTab(state, _snap, demo) {
  const ps = getProcessList(state);
  const selected = getSelectedProcess(state);
  const rows = getMergedRows(state);
  const filter = demo.filter || '';
  const structObs = demo.run?.structured_observations || demo.incident?.structured_observations || [];

  return `<div class="ld-two-col">
    <div class="ld-stack">
      <section class="frame-panel" aria-labelledby="ld-inv-graph-heading">
        <h2 id="ld-inv-graph-heading">Process neighborhood</h2>
        ${renderCausalGraph(state)}
      </section>
      <section class="frame-panel" aria-labelledby="ld-proc-table-heading">
        <h2 id="ld-proc-table-heading">Captured process identities</h2>
        ${ps.length ? `<div class="dest-table-scroll ld-table-wrap"><table class="dest-table">
          <thead><tr><th scope="col">Process</th><th scope="col" class="num">PID</th><th scope="col" class="num">Parent</th><th scope="col">Source</th></tr></thead>
          <tbody>${ps.map(p => {
            const isSel = selected && String(selected.pid) === String(p.pid);
            return `<tr class="${isSel ? 'ld-row-selected' : ''}">
              <th scope="row"><div class="ld-proc-cell"><button type="button" class="dest-link" data-action="LIVE_DEMO_SELECT_PID" data-pid="${html(p.pid)}" aria-pressed="${isSel}">${html(p.label)}</button><small class="mono">${html(p.cgroup || p.cgroup_id || 'No cgroup sample')}</small></div></th>
              <td class="num">${html(p.pid)}</td>
              <td class="num">${html(p.parent_pid ?? '—')}</td>
              <td>${badge(p.kind || 'LIVE', p.kind || 'LIVE')}</td>
            </tr>`;
          }).join('')}</tbody>
        </table></div>` : `<div class="ld-empty"><h3>No process sample</h3><p>Run a guest scenario to capture process anchors.</p></div>`}
      </section>
    </div>
    <section class="frame-panel" aria-labelledby="ld-anchor-heading">
      <h2 id="ld-anchor-heading">5-tuple ProcessAnchor inspector</h2>
      ${selected ? `<dl class="perspective-facts">
        <div><dt>Process</dt><dd>${html(selected.label)}</dd></div>
        <div><dt>host_pid</dt><dd class="mono">${html(selected.pid)}</dd></div>
        <div><dt>parent_pid</dt><dd class="mono">${html(selected.parent_pid ?? 'Unavailable')}</dd></div>
        <div><dt>host_boot_uuid</dt><dd class="mono">${html(selected.boot_id || 'Unavailable')}</dd></div>
        <div><dt>cgroup_uuid</dt><dd class="mono">${html(selected.cgroup_id ?? 'Unavailable')}</dd></div>
        <div><dt>pidfd_birth_nsec</dt><dd class="mono">${html(selected.birth_ns ?? 'Unavailable')}</dd></div>
        <div><dt>mnt_ns_id</dt><dd class="mono">${html(selected.mount_namespace ?? 'Unavailable')}</dd></div>
        <div><dt>event_id</dt><dd class="mono">${html(selected.event_id ?? 'Not emitted')}</dd></div>
      </dl>
      <div class="ld-inline-actions">
        <a class="primary-button" href="#/live-demo/consequences?pid=${html(selected.pid)}${state.liveDemoRun ? `&run=${html(state.liveDemoRun)}` : ''}">Evaluate consequences</a>
      </div>
      <details class="ld-raw-details" data-disclosure="ld-proc-raw">
        <summary>Raw process anchor JSON</summary>
        <pre class="mono">${html(JSON.stringify(selected, null, 2))}</pre>
      </details>` : `<p class="muted">Select any process from the graph or table to inspect its 5-tuple ProcessAnchor.</p>`}
    </section>
  </div>
  <section class="frame-panel ld-section-gap" aria-labelledby="ld-corr-heading">
    <div class="panel-top">
      <h2 id="ld-corr-heading">Observation &amp; assessor correlation</h2>
      <div class="ld-search-row">
        <label class="ld-field-inline">Search records
          <input type="search" id="ld-record-filter" data-action="LIVE_DEMO_FILTER" value="${html(filter)}" maxlength="120" placeholder="PID, event_id, proposal_id, VERIFIED_INGEST…">
        </label>
        ${demo.stageFilter && demo.stageFilter !== 'all' ? `<button type="button" class="outline-button" data-action="LIVE_DEMO_STAGE" data-value="all">Clear stage (${html(demo.stageFilter)})</button>` : ''}
      </div>
    </div>
    ${renderStructuredTimeline(rows, { limit: 100, query: filter })}
  </section>
  ${renderStructuredObservationsTable(structObs, filter)}`;
}

function renderConsequencesTab(state, snap, demo) {
  const ps = getProcessList(state);
  const selected = getSelectedProcess(state);
  const workerProc = ps.find(p => p.label === 'worker') || null;
  const actions = demo.run?.decisions || [];
  const assessmentNotice = (demo.run?.events || []).find(e => e.stage === 'assessment' && e.message)?.message || '';
  const model = demo.run?.model || null;
  const critical = Boolean(demo.criticalCompare);
  const busy = isBusy(snap);
  const canCmd = canUseLiveDemoApi() && !demo.offline && !busy && Boolean(selected);

  return `<div class="ld-action-bar">
    <div class="ld-btn-group">
      <button type="button" class="primary-button" data-action="LIVE_DEMO_COMPARE" data-critical="false" ${!canCmd ? 'disabled' : ''}>Evaluate selected process</button>
      <button type="button" class="outline-button" data-action="LIVE_DEMO_COMPARE" data-critical="${critical ? 'false' : 'true'}" aria-pressed="${critical}" ${!canCmd ? 'disabled' : ''}>Compare essential-service veto</button>
      ${workerProc && selected && String(selected.pid) !== String(workerProc.pid) ? `<button type="button" class="outline-button" data-action="LIVE_DEMO_SELECT_PID" data-pid="${html(workerProc.pid)}">Select worker (PID ${html(workerProc.pid)})</button>` : ''}
    </div>
    <div class="ld-inline-badges">
      ${badge('Assessment != Execution', 'INFO')}
      ${selected ? `<span class="small-tag">Target: ${html(selected.label)} (PID ${html(selected.pid)})</span>` : `<span class="small-tag">No process selected</span>`}
    </div>
  </div>
  <div class="ld-notice ld-notice-info">
    <strong>Declared model boundary</strong>
    <p>C++ <code>kargus_demo_explain</code> (<code>CounterfactualEvaluator</code>) evaluates a declared <code>worker -&gt; api</code> dependency model at threat-confidence 0.95. Unrelated processes return unknown; heuristic scores are model predictions, not calibrated probabilities.</p>
  </div>
  <div class="ld-two-col">
    <section class="frame-panel" aria-labelledby="ld-actions-heading">
      <h2 id="ld-actions-heading">Candidate actions &amp; Safety Gates 1–2</h2>
      ${actions.length ? `<div class="ld-consequence-list">
        ${actions.map(a => {
          const gatesOk = Boolean(a.gate1 && a.gate2);
          return `<article class="ld-consequence-card ${gatesOk ? '' : 'is-vetoed'}">
            <header class="ld-consequence-head">
              <strong>${html(a.action)}</strong>
              <div class="ld-inline-badges">
                ${badge(`Gate 1: ${a.gate1 ? 'Passed' : 'Vetoed'}`, a.gate1 ? 'GOOD' : 'FAILED')}
                ${badge(`Gate 2: ${a.gate2 ? 'Passed' : 'Vetoed'}`, a.gate2 ? 'GOOD' : 'FAILED')}
                ${a.pareto ? badge('Pareto', 'INFO') : ''}
                ${a.proved ? badge('Proved', 'GOOD') : ''}
              </div>
            </header>
            <div class="ld-bars-grid">
              <div class="ld-metric-bar">
                <div class="ld-metric-labels"><span>Security Benefit</span><strong class="mono">${Number(a.security_benefit).toFixed(3)}</strong></div>
                ${svgMeterBar(a.security_benefit, 1, { label: `${a.action} security benefit ${Number(a.security_benefit).toFixed(3)}` })}
              </div>
              <div class="ld-metric-bar">
                <div class="ld-metric-labels"><span>Availability Impact</span><strong class="mono">${Number(a.availability_impact).toFixed(3)}</strong></div>
                ${svgMeterBar(a.availability_impact, 1, { label: `${a.action} availability impact ${Number(a.availability_impact).toFixed(3)}` })}
              </div>
              <div class="ld-metric-bar">
                <div class="ld-metric-labels"><span>Reversibility</span><strong class="mono">${Number(a.reversibility).toFixed(2)}</strong></div>
                ${svgMeterBar(a.reversibility, 1, { label: `${a.action} reversibility ${Number(a.reversibility).toFixed(2)}` })}
              </div>
            </div>
            <p class="fine-print">${html(a.gate1_reason || a.gate2_reason || 'Safety Gates 1 and 2 passed under declared model.')}</p>
          </article>`;
        }).join('')}
      </div>` : `<div class="ld-empty"><h3>${assessmentNotice ? 'No candidate actions for selected process' : 'Select worker process and evaluate'}</h3><p>${assessmentNotice ? html(assessmentNotice) : 'Click <strong>Evaluate selected process</strong> or <strong>Compare essential-service veto</strong> to invoke C++ <code>kargus_demo_explain</code>.'}</p></div>`}
    </section>
    <div class="ld-stack">
      <section class="frame-panel" aria-labelledby="ld-model-heading">
        <h2 id="ld-model-heading">Model rationale &amp; dependency bindings</h2>
        ${model ? `<dl class="perspective-facts">
          <div><dt>Model ID</dt><dd class="mono">${html(model.model || 'demo-service-dependencies-v1')}</dd></div>
          <div><dt>Declared dependency</dt><dd>${html(model.declared_dependency || 'worker -> api')}</dd></div>
          <div><dt>Human override required</dt><dd>${model.human_required ? 'Yes' : 'No'}</dd></div>
        </dl>
        <p>${html(model.rationale || model.assurance || '')}</p>
        <details class="ld-raw-details" data-disclosure="ld-model-bindings">
          <summary>Declared bindings &amp; model JSON</summary>
          <pre class="mono">${html(JSON.stringify(model, null, 2))}</pre>
        </details>` : `<p class="muted">No counterfactual model evaluated for this run yet.</p>`}
      </section>
      <section class="frame-panel" aria-labelledby="ld-why-freeze-heading">
        <h2 id="ld-why-freeze-heading">Why Freeze instead of Terminate?</h2>
        <p>Termination destroys volatile forensic state and is irreversible (reversibility 0.00). <code>cgroup.freeze</code> pauses all threads while preserving the exact process incarnation, enabling supervised lease-bounded thaw and recovery.</p>
      </section>
    </div>
  </div>`;
}

function renderAuthorityTab(state, snap, demo) {
  const rows = getMergedRows(state).filter(e => ['authority', 'admission', 'effect', 'recovery', 'basis'].includes(e.stage));
  const effect = demo.run?.effect || null;
  const busy = isBusy(snap);
  const ready = isProofReady(snap);
  const canProof = canUseLiveDemoApi() && !demo.offline && !busy && ready;

  const latencyNs = effect?.minting?.latency_ns;
  const latencyMs = typeof latencyNs === 'number' && Number.isFinite(latencyNs) ? latencyNs / 1_000_000 : null;

  const oracles = effect ? [
    ['Kernel frozen state', effect.frozen_observed],
    ['Heartbeat stopped', effect.heartbeat_stopped],
    ['Kernel thawed state', effect.thawed_observed],
    ['Heartbeat resumed', effect.heartbeat_resumed],
    ['Same incarnation', effect.same_incarnation],
  ] : [];

  return `<div class="ld-two-col equal">
    <section class="frame-panel" aria-labelledby="ld-refusal-heading">
      <div class="panel-top">
        <h2 id="ld-refusal-heading">kargus-auth refusal (Live Path)</h2>
        ${badge('Evidence != Authority', 'WARN')}
      </div>
      <p class="fine-print">The production-shape authority daemon enforces strict evidence, target, and certificate store validation. Refusals remain authoritative and are never bypassed.</p>
      ${rows.length ? renderStructuredTimeline(rows, { limit: 30 }) : `<div class="ld-empty"><h3>No authority response captured</h3><p>Run <strong>Live incident</strong> on Presentation to capture the live <code>kargus-auth</code> response.</p></div>`}
    </section>
    <div class="ld-stack">
      <section class="frame-panel" aria-labelledby="ld-proof-heading">
        <div class="panel-top">
          <h2 id="ld-proof-heading">Scoped containment &amp; recovery proof</h2>
          ${badge('Isolated scenario basis', 'INFO')}
        </div>
        <p class="fine-print">Exercises real Ed25519 capability minting, DPoP possession proof, and target-side <code>Phi_admit</code> against the delegated <code>kargus-demo-worker</code> cgroup.</p>
        <div class="ld-btn-group">
          <button type="button" class="primary-button" data-action="LIVE_DEMO_PROOF" data-mode="normal" ${!canProof ? 'disabled' : ''}>Scoped Freeze &amp; Thaw</button>
          <button type="button" class="outline-button" data-action="LIVE_DEMO_PROOF" data-mode="expiry" ${!canProof ? 'disabled' : ''}>Verify Lease Expiry</button>
          <button type="button" class="outline-button" data-action="LIVE_DEMO_PROOF" data-mode="crash" ${!canProof ? 'disabled' : ''}>Verify PEP Crash Recovery</button>
        </div>
      </section>
      <section class="frame-panel" aria-labelledby="ld-oracles-heading">
        <div class="panel-top">
          <h2 id="ld-oracles-heading">5 Physical oracle checks &amp; actuation latency</h2>
          ${effect ? badge(effect.passed ? '5/5 Passed' : 'Failed', effect.passed ? 'GOOD' : 'FAILED') : badge('Not run', 'UNKNOWN')}
        </div>
        ${effect ? `<div class="ld-oracle-grid">
          ${oracles.map(([name, ok]) => `<div class="ld-oracle-cell ${ok ? 'is-ok' : 'is-fail'}">
            <span>${html(name)}</span>
            ${badge(ok ? 'Observed' : 'Not established', ok ? 'GOOD' : 'FAILED')}
          </div>`).join('')}
        </div>
        <div class="ld-latency-box">
          <div class="ld-metric-labels">
            <span>Target PEP actuation latency (L_act)</span>
            <strong class="mono">${latencyMs !== null ? `${latencyMs.toFixed(3)} ms` : 'Unavailable'}</strong>
          </div>
          ${svgMeterBar(latencyMs ?? 0, 12, { threshold: 2, threshold2: 10, label: 'Actuation latency vs 2.0 ms PEP budget and 10.0 ms E2E budget' })}
          <div class="ld-latency-scale mono">
            <span>0 ms</span>
            <span>2.0 ms PEP budget (ENG-10)</span>
            <span>10.0 ms E2E budget (O0-O6)</span>
          </div>
        </div>
        <dl class="perspective-facts ld-section-gap">
          <div><dt>Target PID</dt><dd class="mono">${html(effect.pid)}</dd></div>
          <div><dt>Proof mode</dt><dd class="mono">${html(effect.mode)}</dd></div>
          <div><dt>Recovery method</dt><dd>${html(effect.recovery_method || 'Native lease expiry')}</dd></div>
          <div><dt>Minting outcome</dt><dd class="mono">${html(effect.minting?.outcome || 'Unknown')}</dd></div>
        </dl>` : `<div class="ld-empty"><h3>Run a scoped proof</h3><p>Trigger <strong>Scoped Freeze &amp; Thaw</strong>, <strong>Verify Lease Expiry</strong>, or <strong>Verify PEP Crash Recovery</strong> to measure physical cgroup and heartbeat oracles.</p></div>`}
      </section>
    </div>
  </div>`;
}

function renderLabTab(state, snap, demo) {
  const pillars = snap.pillars?.length ? snap.pillars : DEFAULT_PILLARS;
  const runs = snap.runs || [];
  const busy = isBusy(snap);
  const canCmd = canUseLiveDemoApi() && !demo.offline && !busy;
  const faultComp = demo.faultComponent || 'obs';
  const rows = getMergedRows(state).filter(e => e.stage === 'component' || e.stage === 'recovery');

  return `<div class="ld-two-col">
    <div class="ld-stack ld-lab-pillars">
      ${pillars.map(pillar => `<section class="frame-panel" aria-labelledby="ld-pillar-${html(pillar.id)}">
        <div class="panel-top">
          <div>
            <h2 id="ld-pillar-${html(pillar.id)}">${html(pillar.name)}</h2>
            <p class="fine-print"><strong>Attack:</strong> ${html(pillar.attack)} · <strong>Invariant:</strong> ${html(pillar.invariant)}</p>
          </div>
          <button type="button" class="outline-button" data-action="LIVE_DEMO_CMD" data-command="challenge_pillar" data-value="${html(pillar.id)}" ${!canCmd ? 'disabled' : ''}>Run Pillar</button>
        </div>
        <div class="dest-table-scroll ld-table-wrap">
          <table class="dest-table">
            <thead><tr><th scope="col">Challenge test</th><th scope="col">Scope</th><th scope="col">Latest</th><th scope="col" class="num">Action</th></tr></thead>
            <tbody>
              ${(pillar.challenges || pillar.tests || []).map(id => {
                const match = runs.find(r => r.scenario === id);
                const name = snap.challenges?.find(c => c.id === id)?.name || CHALLENGE_NAMES[id] || id;
                return `<tr>
                  <th scope="row">${html(name)} <small class="mono">${html(id)}</small></th>
                  <td>${badge('COMPONENT', 'INFO')}</td>
                  <td>${match ? badge(match.stale ? 'Stale' : match.status, match.stale ? 'STALE' : match.status) : badge('Not run', 'UNKNOWN')}</td>
                  <td class="num"><button type="button" class="outline-button" data-action="LIVE_DEMO_CMD" data-command="challenge" data-value="${html(id)}" ${!canCmd ? 'disabled' : ''}>Run</button></td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>
      </section>`).join('')}
    </div>
    <div class="ld-stack">
      <section class="frame-panel" aria-labelledby="ld-fault-heading">
        <h2 id="ld-fault-heading">Bounded guest service faults</h2>
        <p class="fine-print">Stop or restart a named guest daemon to test fail-closed visibility and recovery. Never grants execution authority.</p>
        <label class="ld-field">Target guest service
          <select id="ld-fault-component" data-action="LIVE_DEMO_FAULT_PICK">
            ${['obs', 'assess', 'auth', 'pep', 'proof-pep'].map(c => `<option value="${c}" ${c === faultComp ? 'selected' : ''}>kargus-demo-${c}.service</option>`).join('')}
          </select>
        </label>
        <div class="ld-btn-group ld-section-gap">
          <button type="button" class="outline-button" data-action="LIVE_DEMO_FAULT" data-op="stop" ${!canCmd ? 'disabled' : ''}>Stop service</button>
          <button type="button" class="outline-button" data-action="LIVE_DEMO_FAULT" data-op="restart" ${!canCmd ? 'disabled' : ''}>Restart service</button>
        </div>
      </section>
      <section class="frame-panel" aria-labelledby="ld-challenge-output-heading">
        <h2 id="ld-challenge-output-heading">Challenge &amp; fault output</h2>
        ${renderStructuredTimeline(rows, { limit: 20 })}
      </section>
    </div>
  </div>`;
}

function renderRunsTab(state, snap, demo) {
  const runs = snap.runs || [];
  const run = demo.run;
  const caps = snap.capabilities || [];
  const rows = getMergedRows(state);

  return `<div class="ld-action-bar">
    <div class="ld-btn-group">
      ${run && canUseLiveDemoApi() ? `<a class="primary-button" href="${html(demoRunExportHref(run.id))}" download>Export Sealed P13 Packet (.zip)</a>` : ''}
    </div>
    ${run?.packet ? `<div class="ld-inline-badges">${badge(`P13 ${run.packet.validity || 'PENDING'}`, 'INFO')} ${copyHashMarkup(run.packet.record_sha256, { label: 'P13 record SHA-256' })}</div>` : ''}
  </div>
  <div class="ld-two-col">
    <div class="ld-stack">
      <section class="frame-panel" aria-labelledby="ld-runs-heading">
        <h2 id="ld-runs-heading">Run history (${runs.length})</h2>
        ${runs.length ? `<div class="dest-table-scroll ld-table-wrap"><table class="dest-table">
          <thead><tr><th scope="col">Scenario / op</th><th scope="col">Kind</th><th scope="col">Outcome</th><th scope="col" class="num">Captured</th></tr></thead>
          <tbody>
            ${runs.slice(0, 60).map(r => {
              const sel = r.id === (state.liveDemoRun || run?.id);
              return `<tr class="${sel ? 'ld-row-selected' : ''}">
                <th scope="row"><button type="button" class="dest-link" data-action="LIVE_DEMO_SELECT_RUN" data-value="${html(r.id)}">${html(r.scenario)}</button><small class="mono">${html(r.id.slice(0, 8))}</small></th>
                <td>${badge(r.kind || 'LIVE', r.kind)}</td>
                <td>${badge(r.stale ? 'Stale' : r.status, r.stale ? 'STALE' : r.status)}</td>
                <td class="num mono">${html(fmtTime(r.created))}</td>
              </tr>`;
            }).join('')}
          </tbody>
        </table></div>` : `<div class="ld-empty"><h3>No runs captured yet</h3><p>Run a scenario, comparison, proof, or challenge to record sealed evidence.</p></div>`}
      </section>
      <section class="frame-panel" aria-labelledby="ld-run-records-heading">
        <h2 id="ld-run-records-heading">Selected run events</h2>
        ${renderStructuredTimeline(rows, { limit: 150 })}
      </section>
    </div>
    <section class="frame-panel" aria-labelledby="ld-caps-heading">
      <h2 id="ld-caps-heading">Capability register (${caps.length})</h2>
      ${caps.length ? `<ul class="ld-cap-list">
        ${caps.map(c => `<li>
          <div class="ld-cap-head">
            <strong>${html(c.name)}</strong>
            <div class="ld-inline-badges">
              ${c.fresh_component_evidence ? badge(`Comp: ${c.fresh_component_evidence.status}`, c.fresh_component_evidence.status) : ''}
              ${c.fresh_native_evidence ? badge(`Native: ${c.fresh_native_evidence.status}`, c.fresh_native_evidence.status) : ''}
            </div>
          </div>
          <p class="fine-print">${html(c.implementation || (Array.isArray(c.source) ? c.source.join(', ') : ''))}</p>
          <p class="fine-print muted">${html(c.boundary || c.integration_gap || '')}</p>
        </li>`).join('')}
      </ul>` : `<p class="muted">Capability register loads when the local controller connects.</p>`}
    </section>
  </div>`;
}

function renderEnvironmentTab(_state, snap, demo) {
  const env = snap.environment || {};
  const services = Object.entries(env.services || {});
  const res = snap.display_resources;
  const busy = isBusy(snap);
  const canCmd = canUseLiveDemoApi() && !demo.offline && !busy;
  const canBoot = canCmd && ['STOPPED', 'NOT_STARTED', 'BLOCKED'].includes(env.status);

  return `<div class="ld-action-bar">
    <div class="ld-btn-group">
      ${canBoot ? `<button type="button" class="primary-button" data-action="LIVE_DEMO_CMD" data-command="boot_vm">Start VM</button>` : ''}
      <button type="button" class="outline-button" data-action="LIVE_DEMO_CMD" data-command="refresh" ${!canCmd ? 'disabled' : ''}>Refresh guest state</button>
      <button type="button" class="outline-button" data-action="LIVE_DEMO_CMD" data-command="reset" ${!canCmd ? 'disabled' : ''}>Reset disposable services</button>
      <button type="button" class="outline-button" data-action="LIVE_DEMO_CMD" data-command="stop_vm" ${!canCmd || env.status === 'STOPPED' ? 'disabled' : ''}>Stop VM</button>
    </div>
  </div>
  <div class="ld-two-col equal">
    <div class="ld-stack">
      <section class="frame-panel" aria-labelledby="ld-guest-id-heading">
        <h2 id="ld-guest-id-heading">Linux guest identity &amp; isolation</h2>
        <dl class="perspective-facts">
          <div><dt>VM name</dt><dd class="mono">kargus-demo</dd></div>
          <div><dt>Status</dt><dd>${badge(env.status || 'UNKNOWN', env.status)}</dd></div>
          <div><dt>Architecture</dt><dd class="mono">${html(env.architecture || 'Unknown')}</dd></div>
          <div><dt>Kernel</dt><dd class="mono">${html(env.kernel || 'Not sampled')}</dd></div>
          <div><dt>Host mounts</dt><dd>${Array.isArray(env.host_mounts) && !env.host_mounts.length ? 'None verified' : 'Not verified'}</dd></div>
          <div><dt>Network</dt><dd>${html(env.network || 'Loopback-only netns; no external route')}</dd></div>
          <div><dt>Last sample</dt><dd class="mono">${env.sampled_at ? html(fmtTime(env.sampled_at * 1000)) : 'Unavailable'}</dd></div>
        </dl>
      </section>
      <section class="frame-panel" aria-labelledby="ld-ctrl-res-heading">
        <h2 id="ld-ctrl-res-heading">Controller overhead</h2>
        ${res ? `<dl class="perspective-facts">
          <div><dt>Controller peak RSS</dt><dd class="mono">${(res.process_rss_bytes / 1048576).toFixed(1)} MiB</dd></div>
          <div><dt>Controller CPU since start</dt><dd class="mono">${Number(res.process_cpu_percent_since_start).toFixed(2)}%</dd></div>
        </dl>
        <p class="fine-print">${html(res.scope || 'Controller process only; excludes VM, browser, and component tests.')}</p>` : `<p class="muted">Controller metrics unavailable.</p>`}
      </section>
    </div>
    <section class="frame-panel" aria-labelledby="ld-systemd-heading">
      <h2 id="ld-systemd-heading">Guest systemd units</h2>
      ${services.length ? `<div class="dest-table-scroll ld-table-wrap"><table class="dest-table">
        <thead><tr><th scope="col">Service</th><th scope="col">State</th><th scope="col" class="num">PID</th><th scope="col" class="num">MemoryCurrent</th></tr></thead>
        <tbody>
          ${services.map(([name, props]) => `<tr>
            <th scope="row" class="mono">kargus-demo-${html(name)}</th>
            <td>${badge(props.ActiveState || 'unknown', props.ActiveState === 'active' ? 'ACTIVE' : 'FAILED')}</td>
            <td class="num mono">${html(props.MainPID ?? '—')}</td>
            <td class="num mono">${html(fmtBytesMiB(props.MemoryCurrent))}</td>
          </tr>`).join('')}
        </tbody>
      </table></div>
      <p class="fine-print ld-section-gap"><code>MemoryCurrent</code> includes cgroup kernel/page-cache charges and is distinct from nominal P12 workload RSS.</p>` : `<div class="ld-empty"><h3>No service sample</h3><p>Boot the guest VM and click <strong>Refresh guest state</strong> to read systemd units.</p></div>`}
    </section>
  </div>`;
}

export function liveDemoView(state) {
  const activeTab = liveDemoTabs.includes(state.liveDemoTab) ? state.liveDemoTab : 'presentation';
  const meta = TAB_META[activeTab];
  const snap = getSnapshot(state);
  const demo = getDemoState(state);

  const tabContent = {
    presentation: renderPresentationTab,
    workloads: renderWorkloadsTab,
    investigation: renderInvestigationTab,
    consequences: renderConsequencesTab,
    authority: renderAuthorityTab,
    lab: renderLabTab,
    runs: renderRunsTab,
    environment: renderEnvironmentTab,
  }[activeTab](state, snap, demo);

  return `<section class="live-page operator-page live-demo-page" data-live-demo-tab="${html(activeTab)}">
    ${renderSidebar(state)}
    <div class="inspection-sheet">
      <nav class="display-breadcrumb" aria-label="Breadcrumbs">
        <ol>
          <li><a href="#/overview">Console</a></li>
          <li><a href="#/live-demo">Live demo</a></li>
          <li><a href="#/live-demo/${html(activeTab)}" aria-current="page">${html(meta.label)}</a></li>
        </ol>
      </nav>
      <div class="dashboard-title live-title">
        <div>
          <h1 class="route-focus-target" tabindex="-1">${html(meta.title)}</h1>
          <p>${html(meta.subtitle)}</p>
        </div>
        <div class="ana-title-actions">
          <a class="dest-link" href="#/overview">Console overview</a>
          ${canUseLiveDemoApi() ? `<button type="button" class="outline-button" data-action="LIVE_DEMO_REFRESH" ${demo.loading ? 'aria-busy="true"' : ''}>Refresh</button>` : ''}
        </div>
      </div>
      <p class="live-announcement" id="ld-status-announcement" role="status" aria-live="polite">${html(demo.notice || '')}</p>
      ${renderTelemetryHeader(state, snap, demo)}
      ${renderSubnav(activeTab, state)}
      ${renderContextBar(state, snap, demo)}
      <div class="ld-tab-body">
        ${tabContent}
      </div>
    </div>
  </section>`;
}
