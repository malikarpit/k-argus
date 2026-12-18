import { FIXTURE, NODES, TRACE, nodeDetail } from './fixtures.js';
import { clock, html } from './helpers.js';
import { lifecycleAt, receiptTitle } from './lifecycle.js';
import { meshView, nodeView } from './graph.js';
import { traceView } from './trace.js';
import { fleetView, regionView, operationsView } from './operations.js';
import { cellHealth, operationsConsole } from './console.js';
import { inspector } from './inspector.js';
import { timeline } from './timeline.js';
import { replayRecord } from './replay-flow.js';
import { recordedView } from './recorded.js';
import { liveView, viewedSample } from './live.js';
import { ACTUATION_CAPTURE, EVIDENCE_PATH_CAPTURE, FLEET_CAPTURE, RECORDED_EVIDENCE } from './recorded-evidence.js';
import { isCoverageExample } from './coverage-destination.js';
import { finderDialog } from './workspace-finder.js';
import { replayInspectionRoute } from './routes.js';
import { liveDemoView } from './live-demo.js';

export const FORENSIC_MILESTONES = TRACE.map((event, index) => ({
  step: index + 1,
  timestamp_utc: clock(event.time),
  event,
}));

export function isLiveMode(state) {
  if (state.demo) return false;
  if (state.temporalPlane === 'forensic' || state.mode === 'forensic') return false;
  if (state.temporalPlane === 'live' || state.mode === 'live') return true;
  return state.screen === 'live' && !state.archive
    && !['workloads','assessments','policy','decisions','compare','lineage','mesh-cost','handoff'].includes(state.destination)
    && (state.destination !== 'coverage' || !isCoverageExample(state.workspace))
    && (state.destination !== 'overview' || state.overviewMode !== 'example')
    && (state.destination !== 'evidence' || state.evidenceMode !== 'example')
    && (state.destination !== 'analytics' || (state.analyticsLens ?? 'live') === 'live');
}

export function getMilestone(state) {
  const idx = typeof state.traceStep === 'number' ? Math.max(0, Math.min(FORENSIC_MILESTONES.length - 1, state.traceStep)) : 0;
  return FORENSIC_MILESTONES[idx];
}

export function resolveTheme(theme) {
  if (theme === 'dark' || theme === 'light') return theme;
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

function themeModeValue(state) {
  if (state.theme === 'system') return 'system';
  return state.palette === 'slate' ? `${state.theme}-slate` : state.theme;
}

function themeToggleIcon(resolved) {
  return resolved === 'dark'
    ? '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="3"/><path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1"/></svg>'
    : '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13.5 9.8A5.5 5.5 0 0 1 6.2 2.5a5.5 5.5 0 1 0 7.3 7.3z"/></svg>';
}

function menuDrawerIcon() {
  return '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M2.5 4h11M2.5 8h11M2.5 12h11"/></svg>';
}

function scrubberIcon(kind) {
  const paths = {
    play: '<polygon points="4.5,3 12,7 4.5,11" fill="currentColor" stroke="none"/>',
    pause: '<rect x="3.5" y="3" width="2.5" height="8" rx="0.5" fill="currentColor" stroke="none"/><rect x="8" y="3" width="2.5" height="8" rx="0.5" fill="currentColor" stroke="none"/>',
    prev: '<path d="M9 3.5 5 7l4 3.5"/>',
    next: '<path d="m5 3.5 4 3.5-4 3.5"/>',
  };
  return `<svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[kind] ?? ''}</svg>`;
}

function header(state) {
  const destinations = [
    ['live','Console','kg-mode-live','Live collector and retained operator workbench'],
    ['recorded','Recorded evidence','','Verified Linux captures and custody records'],
    ['cell','Synthetic replay','kg-mode-forensic','Modeled INC-2048 replay fixture'],
  ];
  const active = ['live', 'live-demo'].includes(state.screen) ? 'live' : state.screen === 'recorded' ? 'recorded' : 'cell';
  const resolved = resolveTheme(state.theme);
  const appearanceValue = themeModeValue(state);
  const appearanceOptions = [
    ['light', 'Light · Mono'],
    ['dark', 'Dark · Mono'],
    ['light-slate', 'Light · Slate'],
    ['dark-slate', 'Dark · Slate'],
    ['system', 'System'],
  ];
  const themeLabel = resolved==='dark'?'Light mode':'Dark mode';
  return `<header class="app-header">
    <div class="header-left">
      <button type="button" class="outline-button nav-drawer-toggle" data-action="TOGGLE_NAV_DRAWER" aria-expanded="${Boolean(state.mobileNavOpen)}" aria-controls="operator-sidebar" aria-label="Navigation menu" title="Navigation menu"${state.screen !== 'live' && state.screen !== 'live-demo' ? ' hidden' : ''}>${menuDrawerIcon()}</button>
      <button class="brand" data-action="SCREEN" data-value="live"><span class="brand-mark" aria-hidden="true">K</span><strong>K—ARGUS</strong></button>
      <nav class="workbench-nav" aria-label="Main navigation">
        ${destinations.map(([id,label,controlId,hint])=>`<button${controlId ? ` id="${controlId}"` : ''} data-action="SCREEN" data-value="${id}" data-mode-kind="${id}" title="${hint}" ${active===id?'aria-current="page"':''}>${label}</button>`).join('')}
      </nav>
    </div>
    <div class="header-right">
      <div class="header-actions">
        <button class="outline-button finder-trigger" data-action="OPEN_FINDER" aria-haspopup="dialog" aria-controls="workspace-finder" aria-keyshortcuts="Control+K Meta+K"><span class="finder-icon" aria-hidden="true"></span>Find <kbd aria-hidden="true">Ctrl / ⌘ K</kbd></button>
        <button type="button" class="outline-button theme-toggle-icon" data-action="THEME" aria-label="${themeLabel}" title="${themeLabel}">${themeToggleIcon(resolved)}<span class="sr-only">${themeLabel}</span></button>
        <select class="outline-button theme-select" data-action="THEME_MODE" aria-label="Appearance mode">${appearanceOptions.map(([val,label])=>`<option value="${val}" ${appearanceValue===val?'selected':''}>${label}</option>`).join('')}</select>
        <button class="outline-button" data-action="RESET">Reset</button>
      </div>
    </div>
  </header>`;
}

export function dualTemporalBanner(state) {
  if (state.screen === 'live' && state.demo) {
    const exitTarget = state.destination === 'analytics' ? 'analytics/live' : (state.destination ?? 'overview');
    return `<div class="kg-banner demo" id="kg-mode-banner" role="region" aria-label="Demo mode">
      <div class="kg-banner-left">
        <span class="kg-badge kg-badge-warn">Demo mode</span>
        <strong>Simulated scenario · DEMO-001</strong>
        <span class="collector-readonly">Read-only · embedded example</span>
      </div>
      <div class="kg-banner-right">
        <a class="kg-btn-xs primary" href="#/${html(exitTarget)}">Exit demo</a>
      </div>
    </div>`;
  }
  if (state.screen === 'live-demo') {
    const demo = state.liveDemo ?? {};
    const env = demo.snapshot?.environment ?? {};
    const envStatus = demo.offline ? 'Controller offline' : (env.status || 'Checking controller');
    const isOffline = Boolean(demo.offline);
    return `<div class="kg-banner live-demo${isOffline ? ' is-unavailable' : ''}" id="kg-mode-banner" role="region" aria-label="Live demonstration mode">
      <div class="kg-banner-left">
        ${env.status === 'READY' && !isOffline ? '<span class="kg-live-dot" aria-hidden="true"></span>' : ''}
        <span class="kg-badge status-info">Live demonstration</span>
        <strong>kargus-demo · ${html(envStatus)}</strong>
        <span class="collector-readonly">Scoped guest controller · separate from production</span>
      </div>
      <div class="kg-banner-right">
        <a class="kg-btn-xs" href="#/overview">Console overview</a>
      </div>
    </div>`;
  }
  if (state.screen === 'recorded' || (state.screen === 'live' && !isLiveMode(state))) return '';
  if (state.screen === 'live') {
    const status = state.survey?.status;
    const text = status === 'sampled' ? 'Local collector connected'
      : status === 'checking' ? 'Checking local collector'
      : status === 'stale' ? 'Local collector sample expired'
      : state.survey?.reason === 'standalone' ? 'Offline preview'
      : 'Live sample unavailable';
    return `<div class="kg-banner live${status==='stale' || status==='unavailable' ? ' is-unavailable' : ''}" id="kg-mode-banner" role="region" aria-label="Local collector status">
      <div class="kg-banner-left">
        ${status === 'sampled' ? '<span class="kg-live-dot" aria-hidden="true"></span>' : ''}
        <strong>${text}</strong><span class="collector-readonly">${state.survey?.reason==='standalone'?'Read-only · offline file':'Read-only · local collector'}</span>
      </div>
      <div class="kg-banner-right">
        ${state.survey?.checkedAt ? `<time datetime="${html(state.survey.checkedAt)}" class="kg-nums">${html(state.survey.checkedAt.replace('T',' ').replace(/(?:\.\d+)?Z$/,' UTC'))}</time>` : ''}
      </div>
    </div>`;
  }
  const milestone = getMilestone(state);
  const milestones = FORENSIC_MILESTONES.slice(0, state.path === 'veto' ? 7 : undefined);
  const total = milestones.length;
  const record = replayRecord(milestone.step - 1, state.path);
  const outcome = lifecycleAt(state.path, state.time);
  const direction = record.event.transport ? record.event.transport.join(' → ') : record.event.node;
  return `<div class="kg-banner forensic" id="kg-mode-banner" role="region" aria-label="Forensic replay">
    <div class="kg-banner-left" id="kg-banner-left">
      <div class="replay-identity"><span class="kg-badge kg-badge-warn">Synthetic replay</span><strong class="mono">${FIXTURE.id}</strong></div>
      <div class="replay-current flow-${record.lane}" aria-live="polite"><span class="replay-current-type">${record.event.receipt} · ${html(record.relation)}</span>
        <strong class="kg-checkpoint-label">${html(receiptTitle(milestone.event, state.path))}</strong>
        <span class="replay-current-scope mono">${html(direction)} · ${record.count} modeled ${record.event.transport?'delivery':'record'}</span>
      </div>
    </div>
    <div class="kg-banner-right" id="kg-banner-right">
      <div class="replay-outcome"><strong class="kg-badge ${state.path==='veto'&&milestone.step===total?'status-warn':''}">${html(outcome.label)}</strong>
        <time class="kg-nums" datetime="${milestone.event.time}">${milestone.timestamp_utc} UTC</time></div>
      <a class="kg-btn-xs" href="${html(replayInspectionRoute(state))}">Inspection link</a>
      <button class="kg-btn-xs primary" id="kg-exit-live" data-action="SCREEN" data-value="live">Exit to Live</button>
    </div>
  </div>
  <div class="kg-scrubber-bar forensic" id="kg-scrubber-bar">
    <div class="kg-scrubber-timeline">
      <div class="kg-scrubber-slider-row">
        <span class="kg-scrubber-label">Step ${milestone.step}/${total}</span>
        ${state.screen !== 'trace' ? `<button type="button" class="replay-step-control" data-action="TRACE_PLAY" aria-pressed="${Boolean(state.playing)}" aria-label="${state.playing?'Pause replay':'Play replay'}">${scrubberIcon(state.playing ? 'pause' : 'play')}</button>` : ''}
        <button type="button" class="replay-step-control" data-action="TRACE_PREV" ${milestone.step===1?`disabled title="At first checkpoint (1/${total})"`:'title="Previous checkpoint"'} aria-label="Previous checkpoint">${scrubberIcon('prev')}</button>
        <div class="kg-scrubber-track" data-steps="${total}" data-current="${milestone.step}" role="group" aria-label="Incident checkpoints O0 to O6">
          <input type="range" class="kg-scrubber-slider kg-scrubber-input" id="kg-scrubber-slider" min="1" max="${total}" value="${milestone.step}" step="1" aria-label="Forensic replay step" aria-valuetext="${milestone.step} of ${total}: ${html(record.kind)}" data-action="FORENSIC_PICK">
          <div class="kg-scrubber-notches">
            ${milestones.map((m, idx) => {
              const stateCls = m.step === milestone.step ? 'is-current' : m.step < milestone.step ? 'is-filled' : 'is-empty';
              const showTag = idx === 0 || m.event.receipt !== milestones[idx - 1].event.receipt;
              return `<button type="button" class="kg-scrubber-notch ${stateCls}" data-action="SCRUBBER_NOTCH" data-index="${m.step - 1}" data-step="${m.step}" data-receipt="${html(m.event.receipt)}" tabindex="-1" title="Step ${m.step}/${total} (${html(m.event.receipt)}): ${html(receiptTitle(m.event, state.path))}" aria-label="Step ${m.step} of ${total} (${html(m.event.receipt)}): ${html(receiptTitle(m.event, state.path))}"${m.step === milestone.step ? ' aria-current="step"' : ''}><span class="kg-scrubber-notch-bar" aria-hidden="true"></span>${showTag ? `<span class="kg-scrubber-notch-tag" aria-hidden="true">${html(m.event.receipt)}</span>` : ''}</button>`;
            }).join('')}
          </div>
        </div>
        <button type="button" class="replay-step-control" data-action="TRACE_NEXT" ${milestone.step===total?`disabled title="At last checkpoint (${total}/${total})"`:'title="Next checkpoint"'} aria-label="Next checkpoint">${scrubberIcon('next')}</button>
        <button type="button" class="replay-branch" data-action="TRACE_PATH" aria-label="Replay branch ${state.path}. Switch to ${state.path==='admitted'?'veto':'admitted'}">
          ${state.path==='veto'?'Veto path':'Admitted path'} <span aria-hidden="true">⇄</span></button>
      </div>
      <details class="kg-milestone-picker" data-disclosure="forensic-checkpoints">
        <summary>Browse checkpoints</summary>
        <div class="kg-milestone-buttons" role="group" aria-label="Incident milestone checkpoints">
        ${milestones.map(m => `
          <button class="kg-milestone-btn ${m.step === milestone.step ? 'selected' : ''}" data-step="${m.step}" data-action="TRACE_JUMP" data-index="${m.step - 1}" ${m.step === milestone.step ? 'aria-current="step"' : ''}>
            <span class="kg-milestone-time">${html(m.timestamp_utc)} UTC</span>
            <span class="kg-milestone-title">${m.step}. ${html(receiptTitle(m.event, state.path))}</span>
            <span class="kg-badge">${html(m.event.receipt)}</span>
          </button>
        `).join('')}
        </div>
      </details>
    </div>
  </div>`;
}

export function inspectionCoverage(survey) {
  return survey.status==='sampled' ? `${Array.isArray(survey.services) ? survey.services.length+' service readings' : 'Service readings unavailable'} · event coverage unknown`
    : survey.status==='stale' ? 'Sample expired · current coverage unknown'
    : survey.status==='checking' ? 'Collector check pending'
    : survey.status==='offline' ? 'Guest offline · coverage unknown'
    : survey.reason==='invalid-snapshot' ? 'Collector snapshot rejected'
    : survey.reason==='out-of-order-snapshot' ? 'Out-of-order collector snapshot · coverage unknown'
    : survey.reason==='resource-limited' ? 'Snapshot bound reached · coverage unknown'
    : survey.reason==='standalone' ? 'Collector unavailable in offline file' : 'Collector sample unavailable';
}

export function formatUtcWindow(windowUtc, receiptUtc) {
  if (windowUtc?.start && windowUtc?.end) {
    return `${clock(windowUtc.start)}–${clock(windowUtc.end)} UTC · ${windowUtc.start.slice(0, 10)}`;
  }
  if (receiptUtc) {
    return `Capture window unavailable · receipt ${clock(receiptUtc)} UTC · ${receiptUtc.slice(0, 10)}`;
  }
  return 'Capture UTC unavailable';
}

export function sourceStatusBar(state) {
  const {screen,archive,destination,workspace,analyticsLens,overviewMode,evidenceMode,decisionsMode,workloadsMode,demo} = state;
  const bar = (title, scope, time, quality, connection, style = '') => `<div class="statusbar${style}"><strong>${title}</strong>
    <dl class="source-context" aria-label="Read-only source context">${[['Scope',scope],['Time',time],['Coverage',quality],['Connection',connection]].map(([label,value])=>
      label==='Coverage'
        ? `<div class="statusbar-completeness" role="status" aria-live="polite" aria-atomic="true"><dt>${label}</dt><dd>${html(value)}</dd></div>`
        : `<div><dt>${label}</dt><dd>${html(value)}</dd></div>`).join('')}</dl></div>`;
  const example = (title, style = '') => bar(title,'Embedded example','Illustrative','Modeled only','Embedded model · offline',style);
  const retained = (title, scope, quality, time = 'Capture UTC unavailable') => bar(title,scope,time,quality,'Retained JSON · offline');
  if(screen==='recorded'){
    if(state.recordedIndex)return retained('Recorded native evidence','Evidence library','Varies by capture');
    if(state.evidencePath){
      const path=EVIDENCE_PATH_CAPTURE.paths[state.evidencePath];
      return retained('Recorded native evidence',`Kernel ${path.from} → ${path.to}`,
        path.revisionTimeNs==null?'One record · projection unverified':'One record · remote revision matched',
        formatUtcWindow(path.windowUtc,path.receiptUtc));
    }
    if(state.fleetCapture){
      const run=FLEET_CAPTURE.runs[state.fleetRun];
      const node=run.kernels.flatMap(kernel=>kernel.nodes).find(node=>node.id===state.fleetNode);
      return retained('Recorded native evidence',`${run.runId} · Node ${node.id}`,`${node.admitted}/${node.signed} assessor receipts · ${node.gaps} gaps`,
        formatUtcWindow(FLEET_CAPTURE.windowUtc,FLEET_CAPTURE.receiptUtc));
    }
    const record=RECORDED_EVIDENCE.cases[state.recordedCase];
    return retained('Recorded native evidence',record.runId,record.eventLoss==='UNKNOWN'?'Event loss unknown':`Reported event loss ${record.eventLoss}`,
      formatUtcWindow(RECORDED_EVIDENCE.windowUtc,RECORDED_EVIDENCE.receiptUtc));
  }
  if (screen === 'live-demo') {
    const demo = state.liveDemo ?? {};
    const snap = demo.snapshot;
    const env = snap?.environment;
    const readiness = env?.readiness || {};
    const readyCount = ['vm', 'bpf', 'signed_ingress', 'authority', 'proof_pep', 'normal_pep', 'workloads'].filter(k => Boolean(readiness[k])).length;
    const isStandalone = typeof location !== 'undefined' && location.protocol === 'file:';
    const generated = snap?.generated ? snap.generated.replace('T', ' ').replace(/(?:\.\d+)?Z$/, ' UTC') : 'Awaiting sample';
    const scope = demo.run?.scenario ? `kargus-demo · ${demo.run.scenario}` : 'kargus-demo · isolated guest';
    const coverage = isStandalone ? 'Offline preview · no guest execution'
      : demo.offline ? 'Guest controller unavailable'
      : `${readyCount}/7 guest stages ready`;
    const connection = isStandalone ? 'Standalone preview · offline'
      : demo.offline ? 'Controller disconnected'
      : demo.sseConnected ? 'Live SSE + guest controller'
      : 'Guest controller connected';
    return bar(isStandalone ? 'Offline preview' : 'Live demonstration', scope, generated, coverage, connection);
  }
  if(screen!=='live'){
    const reporting=NODES.filter(node=>node.status==='fresh').length;
    return bar('Synthetic replay',`${FIXTURE.id} · ${state.path} branch · ${state.selectedNode}`,
      `${clock(state.time)} UTC · modeled cursor`,`${reporting}/${NODES.length} reporting in fixture`,'Synthetic fixture · offline');
  }
  if(demo)return example('Demo data',' demo-status');
  if(destination==='policy' || (destination==='coverage' && isCoverageExample(workspace)))return example('Synthetic coverage');
  if(destination==='assessments')return example('Synthetic assessment');
  if(destination==='workloads')return workloadsMode==='example' ? example('Synthetic topology') :
    retained('Recorded fleet inventory','D07/M3','10 logical nodes · 2 Linux kernels',
      formatUtcWindow(FLEET_CAPTURE.windowUtc,FLEET_CAPTURE.receiptUtc));
  if(destination==='overview' && overviewMode==='example')return example('Synthetic overview');
  if(destination==='evidence' && evidenceMode==='example')return example('Synthetic evidence');
  if(destination==='decisions'){
    if(decisionsMode==='example')return example('Synthetic admission');
    if(decisionsMode==='authorization')return retained('Recorded native evidence',`D17/M1 · ${ACTUATION_CAPTURE.run}`,'Target reports and independent effect witnesses',
      formatUtcWindow(ACTUATION_CAPTURE.windowUtc,ACTUATION_CAPTURE.receiptUtc));
    return retained('Recorded decisions','D25/M1 · D26/M1','Two scoped cases',
      formatUtcWindow(RECORDED_EVIDENCE.windowUtc,RECORDED_EVIDENCE.receiptUtc));
  }
  if(destination==='analytics' && (analyticsLens ?? 'live')!=='live')return example('Synthetic analytics');
  if(destination==='compare')return bar('Multi-source comparison','D07 / D12 / ARM64 / D26','Pinned capture UTC windows','Incompatible scopes preserved','Read-only local views');
  if(destination==='lineage')return bar('Lineage exploration',`${state.backlogNode ?? state.selectedNode} · hop-bounded`,'Retained + fixture scopes','Three distinct planes','Read-only offline');
  if(destination==='mesh-cost')return bar('Directional mesh cost','D07/M3 · D12/M2 · ARM64','Pinned capture UTC windows','Directional hop accounting','Retained JSON · offline');
  if(destination==='handoff')return bar('Investigation handoff','Sanitized export & verifier','Pinned capture UTC windows','Allowlisted CSV & SHA-256','Zero-telemetry offline');

  const survey=viewedSample(state);
  const checkedAt=survey.checkedAt?.replace('T',' ').replace(/(?:\.\d+)?Z$/,' UTC');
  const latestGood=archive ? undefined : state.lastGoodInspectionAt ??
    state.readings?.findLast(reading=>reading.status==='sampled')?.checkedAt;
  const lastGoodAt=latestGood?.replace('T',' ').replace(/(?:\.\d+)?Z$/,' UTC');
  const time=survey.status==='sampled' ? checkedAt ?? 'Sample time unavailable'
    : lastGoodAt ? `${lastGoodAt} · last good sample`
    : survey.status==='stale' ? checkedAt ?? 'Sample time unavailable'
    : checkedAt ? `${checkedAt} · collector check` : 'No local sample';
  const quality=inspectionCoverage(survey);
  const connection=archive ? 'Archive snapshot · read-only'
    : survey.reason==='standalone' ? 'Standalone preview · offline'
    : survey.status==='sampled' ? 'Collector connected'
    : survey.status==='stale' ? 'Collector stale'
    : 'Collector disconnected';
  return bar(archive?'Forensic inspection':survey.reason==='standalone'?'Offline preview':'Live inspection',
    archive?'kargus-demo · session history':'kargus-demo · local collector',time,
    survey.boundary?`${survey.boundary} · ${quality}`:quality,connection,archive?' forensic-status':'');
}

function leftRail(state,health) {
  const lifecycle=lifecycleAt(state.path,state.time);
  return `<aside class="left-rail" aria-label="Coverage and case navigation">
    <section class="rail-section coverage-rail">
      <h2>Cell 07 reporting sources</h2>
      <p><strong>${health.fresh}</strong> reporting · <strong>${health.stale.length}</strong> stale</p>
      <div class="coverage-bar" aria-hidden="true">${NODES.map(node=>`<i class="${node.status==='stale'?'empty':''}"></i>`).join('')}</div>
      <p class="muted">${health.unknown.length} unconfirmed peer links</p>
      <button class="feature-button" data-action="SCREEN" data-value="operations">Open assurance</button>
    </section>
    <section class="rail-section">
      <h2>Selected investigation</h2>
      <p class="mono">${html(FIXTURE.id)} · ${html(FIXTURE.originNode)}</p>
      <p class="rail-outcome">${html(lifecycle.label)}</p>
      <p class="muted">${html(lifecycle.description)}</p>
      <button class="outline-button" data-action="SCREEN" data-value="trace">Open investigation</button>
    </section>
    <div class="rail-section rail-actions">
      <button data-action="SCREEN" data-value="fleet">Fleet and regions</button>
      <button data-action="CONSOLE_TAB" data-value="resources">Resource records</button>
    </div>
  </aside>`;
}

function nodeModes(state){
  const selected=state.screen==='node'?'deep':state.expansion;
  const modes=[['aperture','Aperture'],['section','Section cut'],['deep','Deep dive'],['seam','Connection seam']];
  return `<div class="mode-picker" role="group" aria-label="Node expansion modes">${modes.map(([id,label])=>`<button class="mode-btn ${selected===id?'selected':''}" data-action="EXPANSION" data-value="${id}" aria-pressed="${selected===id}">${label}</button>`).join('')}</div>`;
}

function replayNavigation(state){
  const destinations=[['cell','Dashboard'],['console','Operations console'],['trace','Investigation']];
  const current=['console','trace'].includes(state.screen)?state.screen:'cell';
  return `<div class="replay-tools"><nav class="replay-nav" aria-label="Synthetic replay views">
    ${destinations.map(([id,label])=>`<button data-action="SCREEN" data-value="${id}" ${current===id?'aria-current="location"':''}>${label}</button>`).join('')}
  </nav><button class="outline-button focus-toggle" data-action="FOCUS" aria-pressed="${state.focus}">${state.focus?'Restore rails':'Focus'}</button></div>`;
}

function center(state,health) {
  const views={cell:meshView,node:nodeView,trace:traceView,fleet:fleetView,region:regionView,operations:operationsView,console:operationsConsole,recorded:recordedView,live:liveView,'live-demo':liveDemoView};
  const modes=['cell','node'].includes(state.screen)?nodeModes(state):'';
  return `<main class="main-view" id="main-content" tabindex="-1">${health?replayNavigation(state):''}${views[state.screen](state,health,modes)}</main>`;
}

export function render(state) {
  const resolvedTheme = resolveTheme(state.theme);
  const palette = state.palette === 'slate' ? 'slate' : 'mono';
  if(state.replayLinkError){
    return `<div class="workbench theme-${resolvedTheme} palette-${palette}" data-theme-mode="${html(state.theme)}" data-palette="${palette}" data-screen="cell">
      ${header(state)}
      <main class="main-view console-page" id="main-content" tabindex="-1">
        <div role="alert"><h1>Replay inspection link unavailable</h1><p>Check the fixture, branch, checkpoint and selection in the link.</p></div>
        <a class="outline-button" href="#/replay">Open replay workspace</a>
      </main>${finderDialog()}
    </div>`;
  }
  const sourceView=state.screen==='recorded'||state.screen==='live'||state.screen==='live-demo';
  const health=sourceView?null:cellHealth();
  const detail=sourceView?null:nodeDetail(state.selectedNode);
  const stripMode = state.screen === 'live' && state.demo ? ' is-demo-banner' : (state.screen === 'live' && isLiveMode(state)) || state.screen === 'live-demo' ? ' is-unified-live' : '';
  const topStatus = state.screen === 'live' || state.screen === 'live-demo'
    ? `<div class="top-status-strip${stripMode}">${dualTemporalBanner(state)}${sourceStatusBar(state)}</div>`
    : `${dualTemporalBanner(state)}${sourceStatusBar(state)}`;
  return `<div class="workbench theme-${resolvedTheme} palette-${palette} ${state.focus?'focus-mode':''}" data-theme-mode="${html(state.theme)}" data-palette="${palette}" data-screen="${state.screen}" data-selection="${html(detail?.id)}">
    <button class="skip-workspace" data-action="SKIP_TO_WORKSPACE">Skip to workspace</button>
    ${header(state)}${topStatus}
    <div class="body-grid">${sourceView?'':leftRail(state,health)}${center(state,health)}${sourceView?'':inspector(state)}</div>
    ${sourceView?'':timeline(state)}
    ${finderDialog()}
    <div class="kg-backdrop" id="kg-inspector-backdrop" data-action="INSPECTOR_CLOSE" ${!sourceView && state.inspectorOpen ? '' : 'hidden'}></div>
  </div>`;
}
