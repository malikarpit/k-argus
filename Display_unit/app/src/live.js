import { liveTelemetry, sourceNavigation } from './live-telemetry.js';
import { analyticsLenses, analyticsWorkspace } from './analytics.js';
import { html } from './helpers.js';
import { validateEnvelope } from './display-validator.js';
import { RECORDED_EVIDENCE } from './recorded-evidence.js';
import { destinations, destinationGroups, destinationRecords } from './destinations.js';
import { coverageNavigation, isCoverageExample } from './coverage-destination.js';
import { demoWorkspace } from './demo-workspace.js';
import { recordedAccess } from './recorded-access.js';
import { backlogDestinations } from './routes.js';
import { compareView } from './compare-destination.js';
import { driftView } from './drift-destination.js';
import { lineageView } from './lineage-destination.js';
import { meshCostView } from './mesh-cost-destination.js';
import { handoffView } from './handoff-destination.js';

const inspectionNotes = {
  'guest-stopped': ['Linux guest is stopped', 'Lima reports the guest is offline. Reading service state requires a running guest.'],
  'guest-absent': ['Demo guest missing', 'The local Lima inventory does not contain the configured kargus-demo guest.'],
  'guest-state-unavailable': ['Guest state unavailable', 'Lima did not report a readable running or stopped state for the demo guest.'],
  'inventory-unavailable': ['Lima inventory unavailable', 'The console could not read the local VM inventory. Check Lima access from the console host.'],
  'services-unavailable': ['Guest service data unavailable', 'Lima reported a running guest, but the console could not complete a systemd inventory.'],
  'connection-unavailable': ['Collector unavailable', 'The browser could not retrieve a valid response from the local inspection server.'],
  'invalid-snapshot': ['Collector snapshot rejected', 'The response did not match the bounded local inspection contract.'],
  'out-of-order-snapshot': ['Out-of-order collector snapshot', 'The response predates a reading already accepted in this session. Current coverage is unavailable.'],
  'resource-limited': ['Collector snapshot exceeds bound', 'The collector withheld the oversized response. Current coverage is unavailable.'],
  'standalone': ['Offline preview', 'Open the locally served console to read the demo guest. Recorded evidence and synthetic replay are available here.'],
  'stale': ['Inspection sample expired', 'The last collector reading is older than 30 seconds. Current state is unavailable.'],
  'checking': ['Checking local system', 'Waiting for the first read-only Lima inventory.'],
};

const inspectionGaps = [
  ['Sensor coverage & loss', 'Attached hooks by node and modality, last event, kernel drops, broker drops and queue pressure.', 'Local telemetry exposes a lower bound on kernel drops when an observer snapshot is available. Per-hook attachments and final loss require independent evidence.'],
  ['Workloads & process lineage', 'Live process identities, ancestry, exec, exit, credentials, file activity and connection attempts.', 'Requires a redacted observation feed with scoped process anchors and per-source sequence continuity.'],
  ['Evidence integrity & freshness', 'Signature verdicts, signer enrollment, source generation, clock bounds, expiry, replay, custody and gaps.', 'Requires authenticated evidence summaries and source freshness from receivers.'],
  ['Mesh identity & delivery', 'Enrolled nodes and kernels, peer authentication, direction, partitions, retries, backlog, loss and receiver outcomes.', 'Requires peer/session and delivery status. Mesh service state reports only the daemon lifecycle.'],
  ['Assessment & policy', 'Incident severity, affected scope, policy version, dependency and consequence analysis, confidence and adaptation.', 'Requires assessment and policy records with explicit measured and modeled inputs.'],
  ['Authorization & target admission', 'Proposal, issuer decision, lease and scope metadata, target admission or veto, and reason.', 'Requires separate authority and target receipts with sensitive capability fields removed.'],
  ['Physical effect & recovery', 'Enforcement result, independent postcondition, unintended impact, outstanding undo and verified recovery.', 'Requires effect and recovery oracles linked to their own action records.'],
  ['Audit & coverage over time', 'Ordered incident history, audit integrity checkpoints, cursor gaps, retention and source restarts.', 'Requires a bounded redacted audit projection with continuity and custody metadata.'],
  ['Resource and latency budgets', 'Host and node saturation, event-path latency, memory limits, CPU pressure and drops.', 'Local telemetry covers guest CPU, available memory, device counters and observer counters when those sources respond. Live stage timing needs its own measurements.'],
];

// Unit names identify the observed daemon. They do not establish its security effects.
const inspectionWorkspaces = [
  {id:'services', label:'Services', title:'System inspection'},
  {id:'fleet', label:'Fleet & mesh', title:'Fleet and mesh', units:['mesh'], gaps:[3]},
  {id:'incidents', label:'Incidents', title:'Incidents and causal assessment', units:['assess'], gaps:[1,4]},
  {id:'kernel', label:'Kernel sensors', title:'Kernel sensors', units:['loader','obs'], gaps:[0,1]},
  {id:'policy', label:'Policy drift', title:'Declarative policy and drift', units:['assess','auth'], gaps:[4,5]},
  {id:'enforcement', label:'Enforcement', title:'Target admission and enforcement', units:['auth','pep'], gaps:[5,6]},
  {id:'evidence', label:'Evidence ledger', title:'Evidence and provenance', units:['obs'], gaps:[2,7]},
];

export function viewedSample(state) {
  return state.archive?.[state.sampleIndex] ?? state.survey ?? {status:'checking',reason:'checking'};
}

function sensorReadings(survey) {
  const enabled = survey.bpfLsm;
  const sampled = typeof enabled === 'boolean';
  return `<section class="sensor-readings" aria-label="Kernel evidence">
    <h2>Kernel evidence</h2>
    <dl><div><dt>BPF security module</dt><dd data-observed="${sampled}">${sampled ? enabled ? 'Enabled' : 'Absent from active list' : 'Unknown'}</dd>
      <small>${sampled ? 'Guest kernel · /sys/kernel/security/lsm' : 'A readable active-module list is required.'}</small></div>
    <div><dt>Attached K-ARGUS hooks</dt><dd>Unknown</dd><small>Requires attachment receipts for this guest.</small></div>
    <div><dt>Event loss</dt><dd>Unknown</dd><small>Complete loss accounting requires final reconciliation.</small></div>
    ${survey.observer ? `<div><dt>Observer kernel drop lower bound</dt><dd>≥ ${html(survey.observer.counters.kernel_drops_lower_bound)}</dd><small>Current broker invocation · aggregate drop map samples</small></div>` : ''}</dl></section>`;
}

function inspectionDomain(survey, workspace) {
  const rows = (survey.services ?? []).filter(unit => {
    const role = unit.id.replace(/(?:-g[0-9]+)?\.service$/,'').split('-').at(-1);
    return workspace.units.includes(role);
  });
  return `<section class="domain-sheet">
    ${workspace.id==='kernel' ? sensorReadings(survey) : ''}
    <header><h2>Security evidence</h2><span class="source-limit">Feed unavailable</span></header>
    <dl class="domain-fields">${workspace.gaps.map(index => {
      const [label, fields, limits] = inspectionGaps[index];
      return `<div><dt>${html(label)}</dt><dd>${html(fields)} <small>${html(limits)}</small></dd></div>`;
    }).join('')}</dl>
    <header><h2>Related service readings</h2><span class="live-source-name">systemd</span></header>
    ${rows.length ? `<table class="domain-units"><thead><tr><th>Service unit</th><th>State</th><th>Restarts</th></tr></thead><tbody>${rows.map(unit =>
      `<tr><th scope="row">${html(unit.id)}</th><td>${html(serviceStatus(unit)[0])}</td><td>${serviceNumber(unit.restarts)}</td></tr>`).join('')}</tbody></table>`
    : `<p class="domain-empty">${html(inspectionNotes[survey.reason]?.[0] ?? 'Service readings unavailable')} · No service inventory for this reading.</p>
      ${survey.status !== 'checking' ? '<div class="live-empty-links"><a class="outline-button" href="#/recorded">Retained evidence</a><a class="outline-button" href="#/coverage/infrastructure">Reference SLA</a><a class="outline-button" href="#/demo/coverage">Demo coverage</a></div>' : ''}`}
    <footer>Collector timestamp <strong>${inspectionTime(survey.checkedAt)}</strong></footer>
  </section>`;
}

function relatedNativeRecord(workspace) {
  if(workspace.id==='fleet')return `<aside class="domain-archive"><p>Recorded native evidence · D07/M3</p>
    <h2>Fleet delivery</h2><strong>10 nodes · 2 Linux kernels</strong><p>Compare nominal and burst captures, then inspect the signed records and assessor receipts for each node.</p>
    <button class="outline-button" data-action="OPEN_FLEET_CAPTURE">Explore recorded fleet</button></aside>`;
  const packet=RECORDED_EVIDENCE;
  const refusal=packet.cases.find(item=>item.scenario==='missing-proof');
  const recovery=packet.cases.find(item=>item.scenario==='normal');
  const facts={
    incidents:['Target refusal','Presenter mismatch', 'The observation window after the rejected request sampled the target as unfrozen.',refusal],
    kernel:['Loss accounting',refusal.eventLoss==='UNKNOWN'?'Event loss unknown':refusal.eventLoss,'The native packet carries no per-hook attachment or drop counters.',refusal],
    policy:['Configured capability lease',recovery.leaseMs+' ms','This case records a lease setting. A desired-versus-observed kernel policy diff requires separate readings.',recovery],
    enforcement:['Recovery observation','Same process resumed',`Target heartbeat ${recovery.observation.targetHeartbeat.join(' → ')}. Bystander heartbeat ${recovery.observation.bystanderHeartbeat.join(' → ')}.`,recovery],
    evidence:['Packet fingerprint','SHA-256',packet.packetSha256,refusal],
  };
  const [heading,value,note,record]=facts[workspace.id];
  return `<aside class="domain-archive"><p>Recorded native evidence · ${html(packet.scope)}</p>
    <h2>${html(heading)}</h2><strong>${html(value)}</strong><p>${html(note)}</p>
    <button class="outline-button" data-action="OPEN_NATIVE_CASE" data-index="${packet.cases.indexOf(record)}" data-value="${({incidents:'decision',kernel:'audit',policy:'decision',enforcement:'impact',evidence:'audit'})[workspace.id]}">Inspect recorded case</button></aside>`;
}

function sampleControls(state) {
  if (state.archive) return '';
  return `<div class="sample-tools"><button class="outline-button" data-action="OPEN_HISTORY" title="Inspect up to 60 collector readings retained in this browser session" ${state.readings?.length?'':'disabled'}>Reading history</button>
    ${state.survey?.reason==='standalone'?'':'<button class="outline-button live-refresh" data-action="LIVE_REFRESH">Refresh</button>'}</div>`;
}

function collectorHistoryBar(state) {
  if (!state.archive) return '';
  const i = state.sampleIndex;
  return `<div class="collector-history-bar" role="region" aria-label="Reading history">
    <label>Reading ${i + 1} of ${state.archive.length}
      <input type="range" min="0" max="${state.archive.length - 1}" step="1" value="${i}" data-action="SAMPLE_PICK"
        aria-label="Forensic reading" aria-valuetext="${html(state.archive[i].checkedAt)}" ${state.archive.length === 1 ? 'disabled title="Only one reading in session history"' : ''}>
    </label>
    <span class="sample-tools"><time>${html(state.archive[i].checkedAt)}</time></span>
    <button class="outline-button" data-action="EXIT_HISTORY">Return to live</button>
  </div>`;
}

function inspectionTime(checkedAt) {
  return checkedAt
    ? `<time datetime="${html(checkedAt)}">${html(new Date(checkedAt).toISOString().slice(0,19).replace('T',' '))} <small>UTC</small></time>`
    : 'No sample';
}

function serviceStatus(service) {
  if (service.load === 'not-found') return ['Missing', 'missing'];
  if (service.load !== 'loaded') return [service.load, 'failed'];
  if (service.active === 'maintenance') return ['Maintenance', 'failed'];
  if (service.active === 'failed') return ['Failed', 'failed'];
  if (service.active === 'active') return ['Active', 'active'];
  return [service.active || 'Unknown', 'inactive'];
}

const servicePriority = {failed:0,inactive:1,missing:2,active:3};
const numericFormat = new Intl.NumberFormat('en-US');

function serviceNumber(value) {
  return value === null || value === undefined ? 'Unavailable' : html(numericFormat.format(BigInt(value)));
}

function unitDetail(service, checkedAt, region) {
  const facts = [
    ['Load state', html(service.load ?? '—')],
    ['Active state', html(service.active ?? 'Unavailable')],
    ['Substate', html(service.sub ?? 'Unavailable')],
    ['Last result', html(service.result ?? 'Unavailable')],
    ['Main PID', serviceNumber(service.pid)],
    ['Restarts', serviceNumber(service.restarts)],
    ['Current memory (bytes)', serviceNumber(service.memoryBytes)],
    ['Cumulative CPU (ns)', serviceNumber(service.cpuNanoseconds)],
  ];
  return `<tr class="live-unit-detail"><td colspan="3"><section id="${region}" aria-label="Systemd details for ${html(service.id)}">
    <div class="live-detail-source"><strong>Systemd on kargus-demo</strong><span>${inspectionTime(checkedAt)}</span></div>
    <dl>${facts.map(([name,value]) => `<div><dt>${name}</dt><dd>${value}</dd></div>`).join('')}</dl>
  </section></td></tr>`;
}

export function liveServiceResults(services, checkedAt, {liveFilter = 'all', liveQuery = '', liveUnit} = {}) {
  const query = liveQuery.trim().toLowerCase();
  const rows = services.map(service => ({service, status:serviceStatus(service)}));
  const visible = rows.filter(({service,status:[,tone]}) => {
    const matchesFilter = liveFilter === 'all' || (liveFilter === 'issues' && tone === 'failed')
      || (liveFilter === 'active' && tone === 'active') || (liveFilter === 'other' && tone !== 'active');
    return matchesFilter && service.id.toLowerCase().includes(query);
  }).sort((a,b) => servicePriority[a.status[1]]-servicePriority[b.status[1]] || a.service.id.localeCompare(b.service.id));
  const summary = `<p id="live-service-count">${visible.length} of ${rows.length} units shown</p>`;
  if (!visible.length) {
    return summary + '<div class="live-empty live-search-empty"><strong>No matching units</strong><button data-action="LIVE_CLEAR_SEARCH">Clear search and filters</button></div>';
  }
  return summary + `<div class="live-service-scroll">
    <table class="live-service-table" aria-label="Service readings"><thead><tr>
      <th scope="col">Systemd unit</th><th scope="col">State</th><th scope="col">Last result</th>
    </tr></thead><tbody>${visible.map(({service,status:[label,tone]},index) => {
      const expanded = liveUnit === service.id;
      const region = `live-unit-detail-${index}`;
      return `<tr data-unit-row${expanded ? ' class="live-unit-selected"' : ''}>
        <th scope="row"><button class="live-unit-button" data-action="LIVE_UNIT" data-id="${html(service.id)}"
          aria-expanded="${expanded}"${expanded ? ` aria-controls="${region}"` : ''}><span>${html(service.id)}</span></button></th>
        <td><span class="live-unit-state" data-tone="${tone}">${html(label)}</span>${service.sub ? `<small>${html(service.sub)}</small>` : ''}</td>
        <td>${html(service.result ?? 'Unavailable')}</td>
      </tr>${expanded ? unitDetail(service, checkedAt, region) : ''}`;
    }).join('')}</tbody></table></div>`;
}

function liveServices(services, checkedAt, view) {
  const tones = services.map(service => serviceStatus(service)[1]);
  const active = tones.filter(tone => tone === 'active').length;
  const issues = tones.filter(tone => tone === 'failed').length;
  const options = [['all','All units',services.length],['issues','Issues',issues],
    ['active','Active',active],['other','Other states',services.length-active]];
  return `<div class="live-table-toolbar">
    <div class="live-filters" role="group" aria-label="Filter service units">
      ${options.map(([id,label,count]) => `<button data-action="LIVE_FILTER" data-value="${id}" aria-pressed="${(view.liveFilter ?? 'all')===id}">${label} <span>${count}</span></button>`).join('')}
    </div>
    <label class="live-search"><span>Find unit</span><input type="search" data-action="LIVE_QUERY" autocomplete="off" maxlength="128" value="${html(view.liveQuery ?? '')}"></label>
  </div>
  <div id="live-service-results">${liveServiceResults(services, checkedAt, view)}</div>`;
}

export function liveContent(survey, serviceView = {}) {
  const workspace = inspectionWorkspaces.find(item => item.id === serviceView.workspace);
  if (workspace?.gaps) return inspectionDomain(survey, workspace);
  const { status, reason, lifecycle, checkedAt, services = [] } = survey;
  const sampled = status === 'sampled';
  const pending = status === 'checking';
  const installed = services.filter(service => service.load !== 'not-found');
  const failed = installed.filter(service => serviceStatus(service)[1] === 'failed');
  const maintenance = failed.some(service => service.active === 'maintenance');
  const active = installed.filter(service => serviceStatus(service)[1] === 'active');
  const unknown = installed.filter(service => service.load === 'loaded' && service.active === null);
  const inactive = installed.filter(service => service.active === 'inactive');
  const [title, description] = sampled ? [
    maintenance ? 'Service units require attention' : failed.length ? `${failed.length} ${failed.length===1?'service':'services'} failed or could not load`
      : unknown.length ? 'Service state partially unavailable' : active.length && inactive.length ? 'Some installed units are inactive' : active.length ? 'Service readings available' : 'No active K-ARGUS service observed',
    (inactive.length ? `${inactive.length} installed ${inactive.length===1?'unit is':'units are'} inactive. ` : 'Service state comes from systemd. ') + (unknown.length ? `${unknown.length} ${unknown.length === 1 ? 'loaded unit has' : 'loaded units have'} unknown activity. ` : '') + `The inventory includes ${services.length - installed.length} missing unit names.`,
  ] : inspectionNotes[reason] ?? inspectionNotes['connection-unavailable'];
  const guestState = lifecycle === 'running' ? 'Running' : lifecycle === 'stopped' ? 'Stopped' : pending ? 'Checking' : 'Unknown';
  const skeletonRows = pending ? `<div class="skeleton-rows" aria-hidden="true">
    <div class="skeleton-row"><span class="skeleton-line"></span><span class="skeleton-line"></span><span class="skeleton-line"></span></div>
    <div class="skeleton-row"><span class="skeleton-line"></span><span class="skeleton-line"></span><span class="skeleton-line"></span></div>
    <div class="skeleton-row"><span class="skeleton-line"></span><span class="skeleton-line"></span><span class="skeleton-line"></span></div>
  </div>` : '';
  return `<section class="live-overview" aria-labelledby="live-verdict"${pending ? ' aria-busy="true"' : ''}>
    <div class="live-condition" data-condition="${html(status)}" data-alert="${failed.length > 0 || status === 'offline' ? 'true' : 'false'}">
      <div class="live-collector-condition">
        <h2 id="live-verdict">${html(title)}</h2>
        <p>${html(description)}</p>
        ${failed.length ? '<button class="live-review" data-action="LIVE_REVIEW_ISSUES">Inspect affected units <span aria-hidden="true">↓</span></button>' : ''}
      </div>
      <div class="live-posture">
        <h3>Security posture unknown.</h3>
        <p>Live incident, enforcement and recovery feeds are unavailable.</p>
        <button class="live-review" data-action="LIVE_COVERAGE">Inspect visibility gaps</button>
      </div>
    </div>
    <dl class="live-topology">
      <div><dt>Monitored guest</dt><dd>kargus-demo <span class="live-guest-state">${guestState}</span></dd></div>
      <div><dt>${unknown.length ? 'Confirmed active service units' : 'Active service units'}</dt><dd>${sampled ? `<strong>${active.length}</strong> <span>of ${services.length} checked${unknown.length ? ` · ${unknown.length} unknown` : ''}</span>` : pending ? 'Checking' : 'Unavailable'}</dd></div>
      <div><dt>Last collector reading</dt><dd>${inspectionTime(checkedAt)}</dd></div>
    </dl>
  </section>
  <section class="live-services" aria-labelledby="live-services-heading"${pending ? ' aria-busy="true"' : ''}>
    <div class="live-section-head">
      <div>
        <h2 id="live-services-heading">Service inspection</h2>
        <p>${sampled ? 'Select a unit for details' : 'Service state and accounting'}</p>
      </div>
      <span class="live-source-name">systemd</span>
    </div>
    ${sampled ? liveServices(services, checkedAt, serviceView) : `<div class="live-empty${pending ? ' skeleton-screen' : ''}"${pending ? ' role="status" aria-live="polite" aria-label="Loading service inspection"' : ''}>
      ${skeletonRows}
      <strong>${pending ? 'Checking service availability' : 'Service state is unknown'}</strong>
      <p>${pending ? 'Readings will appear when the collector responds.' : 'PID, last result, restarts, memory, and CPU require a fresh guest reading.'}</p>
      ${pending ? '' : `<div class="live-empty-links">
        <a class="outline-button" href="#/demo/coverage">Open demo service readings</a>
        <a class="outline-button" href="#/recorded">Retained Linux captures</a>
        <a class="outline-button" href="#/coverage/infrastructure">Reference SLA &amp; budgets</a>
      </div>`}
    </div>`}
  </section>`;
}

function gapDestination(index) {
  const workspace = inspectionWorkspaces.find(item => item.gaps?.includes(index));
  return workspace ? `<button class="gap-workspace" data-action="WORKSPACE" data-value="${workspace.id}">Inspect ${html(workspace.label.toLowerCase())}</button>`
    : '<button class="gap-workspace" data-action="SHOW_SERVICES">Inspect service accounting</button>';
}

const inspectionGapItemCounts = [5, 7, 8, 8, 6, 5, 5, 5, 5];

function inspectionDetails(state,survey,workspace) {
  return `${coverageNavigation(workspace.id)}
    <h2 class="inspection-category" tabindex="-1">${workspace.title}</h2>
    <div class="live-work-grid">
      <div id="live-observations">${liveContent(survey,state)}</div>
      ${workspace.gaps ? relatedNativeRecord(workspace) : `<aside class="live-coverage" aria-labelledby="live-coverage-heading">
        <div class="live-coverage-head">
          <h2 id="live-coverage-heading">Security visibility gaps</h2>
          <p>Live feeds unavailable for ${inspectionGaps.length} areas</p>
        </div>
        <div class="live-coverage-items">${inspectionGaps.map(([name,required,detail], index) =>
          `<details data-disclosure="gap-${index}"><summary data-gap="${index}"><span class="gap-summary-label">${html(name)}</span><span class="gap-count-hint">${inspectionGapItemCounts[index] ?? 5} unavailable</span></summary><p>${html(required)}</p><p>${html(detail)}</p>${gapDestination(index)}</details>`).join('')}
        </div>
        <div class="live-coverage-foot"><h3>Recorded investigations</h3>
          <button class="live-evidence-link" data-action="OPEN_FLEET_CAPTURE">Explore ten-node delivery →</button>
          <button class="live-evidence-link" data-action="OPEN_NATIVE_CASE" data-index="1" data-value="impact">Inspect containment and recovery →</button></div>
      </aside>`}
    </div>`;
}

export function collectorSummary(survey, historical) {
  const services = survey.services ?? [];
  const active = services.filter(unit => serviceStatus(unit)[1] === 'active').length;
  const source = survey.status === 'sampled' ? 'Service readings available' : inspectionNotes[survey.reason]?.[0] ?? 'Collector unavailable';
  const timeLabel = historical ? 'Historical reading' : survey.status === 'sampled' || survey.status === 'stale' ? 'Collector sample time' : 'Last collector check';
  return `<div><span>kargus-demo collector</span><strong>${html(source)}</strong></div>
    <div><span>Active service units</span><strong>${survey.status === 'sampled' ? `${active} of ${services.length} checked` : 'Unknown'}</strong></div>
    <div><span>${timeLabel}</span><strong>${inspectionTime(survey.checkedAt)}</strong></div>`;
}

export function handleDisplayMessage(raw, applyState, onResourceLimited) {
  const result = validateEnvelope(raw);
  if (!result.ok) {
    const notice = {
      type: 'resource-limited',
      reason: result.errors?.[0] ?? 'Display envelope rejected',
      lastGood: result.lastGood ?? null,
    };
    if (typeof onResourceLimited === 'function') onResourceLimited(notice, result);
    return result;
  }
  if (result.truncated || result.resourceLimited) {
    if (typeof onResourceLimited === 'function') {
      onResourceLimited({
        type: 'resource-limited',
        reason: result.errors?.[0] ?? 'Display snapshot bounded',
        lastGood: result.lastGood ?? null,
      }, result);
    }
  }
  if (typeof applyState === 'function') applyState(result.payload, result);
  return result;
}

export function bindLiveSocket(socket, applyState, onResourceLimited) {
  if (!socket) return socket;
  const prevOnMessage = typeof socket.onmessage === 'function' ? socket.onmessage.bind(socket) : null;
  socket.onmessage = (event) => {
    const raw = event && typeof event === 'object' && 'data' in event ? event.data : event;
    const result = handleDisplayMessage(raw, applyState, onResourceLimited);
    if (result.ok && prevOnMessage) prevOnMessage(event);
  };
  return socket;
}

function displayReadModelNotice(state) {
  if (state.sessionExpired) {
    return `<div id="display-read-model" class="truth-note" role="alert"><span class="status-tag status-danger">Session expired</span> Protected display state cleared (401).</div>`;
  }
  const feed = state.displayFeed;
  const notice = state.displayNotice;
  const showFeed = feed && (
    feed.quality === 'redacted' ||
    feed.complete === false ||
    (typeof feed.record_id === 'string' && feed.record_id !== 'local:overview:001' && feed.record_id !== 'ev-auth-001')
  );
  if (!notice && !state.displayIncomplete && !showFeed) return '';
  const parts = [];
  if (notice) {
    parts.push(`<span class="status-tag status-warn">${html(notice.type)}</span> ${html(notice.reason ?? '')}`);
  } else if (state.displayIncomplete) {
    parts.push('<span class="status-tag status-warn">Incomplete</span> Display stream requires resync.');
  }
  if (showFeed) {
    const label = feed.summary?.title ?? feed.quality ?? 'Display read-model';
    const recordId = feed.record_id ? ` · ${feed.record_id}` : '';
    parts.push(`${html(label)}${html(recordId)}`);
  }
  return `<div id="display-read-model" class="truth-note" role="status" aria-live="polite">${parts.join(' · ')}</div>`;
}

function liveBreadcrumbs(state, id, title) {
  const prefix = state.demo ? 'demo/' : '';
  const crumbs = [[`#/${prefix}overview`, 'Console']];
  const coverageSubLabels = {
    services: 'Services', fleet: 'Fleet & mesh', incidents: 'Incidents',
    infrastructure: 'Infra & SLA', endpoints: 'Endpoints', kernel: 'Kernel sensors',
    'kernel-example': 'Sensor model', policy: 'Policy drift', enforcement: 'Enforcement', evidence: 'Provenance',
  };
  if (state.demo) {
    if (id === 'overview' && !state.demoSelection) return '';
    if (state.demoSelection) {
      crumbs.push([`#/demo/${id}`, title], [`#/demo/${id}/${state.demoSelection}`, state.demoSelection]);
    } else {
      crumbs.push([`#/demo/${id}`, title]);
    }
  } else if (id === 'overview') {
    if (state.overviewMode !== 'example') return '';
    crumbs.push(['#/overview', title], ['#/overview/example', 'Synthetic example']);
  } else if (id === 'coverage' && state.workspace && state.workspace !== 'services') {
    crumbs.push(['#/coverage', title], [`#/coverage/${state.workspace}`, coverageSubLabels[state.workspace] ?? state.workspace]);
  } else if (id === 'analytics' && (state.analyticsLens ?? 'live') !== 'live') {
    const lensLabel = analyticsLenses.find(([key]) => key === state.analyticsLens)?.[1] ?? state.analyticsLens;
    crumbs.push(['#/analytics/live', title], [`#/analytics/${state.analyticsLens}`, lensLabel]);
  } else if (id === 'workloads' && state.workloadsMode === 'example') {
    crumbs.push(['#/workloads', title], ['#/workloads/example', 'Synthetic topology']);
  } else if (id === 'evidence' && ['example', 'receipts'].includes(state.evidenceMode)) {
    crumbs.push(['#/evidence', title], [`#/evidence/${state.evidenceMode}`, state.evidenceMode === 'receipts' ? 'Local mesh receipts' : 'Synthetic DSSE ledger']);
  } else if (id === 'decisions' && ['example', 'authorization'].includes(state.decisionsMode)) {
    crumbs.push(['#/decisions', title], [`#/decisions/${state.decisionsMode}`, state.decisionsMode === 'authorization' ? 'Authorization trace (D17/M1)' : 'Synthetic admission']);
  } else {
    crumbs.push([id === 'analytics' ? '#/analytics/live' : `#/${id}`, title]);
  }
  return `<nav class="display-breadcrumb" aria-label="Breadcrumbs"><ol>${crumbs.map(([href, label], idx) =>
    `<li><a href="${html(href)}"${idx === crumbs.length - 1 ? ' aria-current="page"' : ''}>${html(label)}</a></li>`
  ).join('')}</ol></nav>`;
}

export function liveView(state) {
  const survey = viewedSample(state);
  const allDestinations = [...destinations, ...backlogDestinations];
  const [id,title] = allDestinations.find(([key]) => key === state.destination) ?? (state.destination === 'policy' ? ['policy', 'Declarative policy & drift'] : destinations[0]);
  const workspace = inspectionWorkspaces.find(item => item.id === state.workspace) ?? inspectionWorkspaces[0];
  const scope = state.archive ? 'Session history' : survey.reason === 'standalone' ? 'Offline workbench' : 'Local workbench';
  const measured = id === 'analytics' && (state.analyticsLens ?? 'live') === 'live';
  const example = id === 'analytics' && !measured;
  const recordedWorkloads = id === 'workloads' && state.workloadsMode !== 'example';
  const workspaceExample = (id === 'workloads' && !recordedWorkloads) || id === 'assessments';
  const coverageExample = id === 'policy' || (id === 'coverage' && isCoverageExample(state.workspace));
  const overviewExample = id === 'overview' && state.overviewMode === 'example';
  const evidenceExample = id === 'evidence' && state.evidenceMode === 'example';
  const authorizationTrace = id === 'decisions' && state.decisionsMode === 'authorization';
  const decisionsExample = id === 'decisions' && state.decisionsMode === 'example';
  const backlogViews = { compare: compareView, drift: driftView, lineage: lineageView, 'mesh-cost': meshCostView, handoff: handoffView };
  const isBacklogView = Object.hasOwn(backlogViews, id);
  const exampleLenses = {workloads:['fleet','Fleet & mesh'], evidence:['provenance','Provenance'], assessments:['assessment','Threat reasoning'], decisions:['admission','Target admission'], coverage:['health','Latency & resources'], policy:['policy','Policy drift']};
  const linked = exampleLenses[id];
  const destinationSubtitles = {
    overview: 'Collector status and retained investigations',
    workloads: 'Distributed mesh & workload topology',
    evidence: 'Retained evidence, custody and process references',
    assessments: 'Causal threat reasoning & DAG lineage',
    decisions: 'Target admission & recovery ledger',
    coverage: 'Kernel sensors, latency SLA & infrastructure health',
    policy: 'Declarative policy & kernel state reconciliation',
    compare: 'Side-by-side run comparison and contradiction retention (R-01 / R-03)',
    drift: 'Configured endpoints vs observed collector state & staleness (P2-02)',
    lineage: 'Bounded-hop process, evidence & dependency exploration (R-10 / P3-03)',
    'mesh-cost': 'Directional per-hop mesh delivery cost & backlog (P3-04 / P3-05)',
    handoff: 'Sanitized handoff packet verification & formula-safe CSV export (P2-04 / R-04)',
  };
  const subtitle = authorizationTrace ? 'Retained evidence · D17/M1' : id === 'decisions' && !decisionsExample ? 'Retained target decisions and independent observations' : recordedWorkloads ? 'Retained node delivery · D07/M3' : workspaceExample || coverageExample || example || overviewExample || evidenceExample || decisionsExample
    ? 'Embedded example dataset · no live feed connected'
    : `${scope} · ${measured ? 'Guest and observer counters' : (destinationSubtitles[id] ?? 'Scoped investigation records')}`;
  const localCoverage = id === 'coverage' && ['services','fleet','incidents','kernel'].includes(state.workspace ?? 'services');
  const destContent = state.demo ? demoWorkspace(id, state) : isBacklogView ? backlogViews[id](state) : localCoverage ? '' : destinationRecords(id, state, survey);
  const overview = id === 'overview' && !overviewExample;
  const showCollector = !state.demo && ((id === 'coverage' && !coverageExample) || overview);
  const destMap = new Map(destinations);
  const navOpen = Boolean(state.mobileNavOpen);

  return `<section class="live-page operator-page">
    <nav class="destination-nav${navOpen ? ' open' : ''}" id="operator-sidebar" data-open="${navOpen}" aria-label="Operator destinations">
      ${!state.demo ? `<div class="nav-group live-demo-nav-group" role="group" aria-label="Interactive VM">
        <span class="nav-section-label">Interactive VM</span>
        <a class="live-demo-nav-link" href="#/live-demo">Live demo</a>
      </div>` : ''}
      ${destinationGroups.map(group => `<div class="nav-group" role="group" aria-label="${html(group.label)}">
        <span class="nav-section-label">${html(group.label)}</span>
        ${group.items.map(key => {
          const label = destMap.get(key) ?? key;
          return `<button type="button" data-action="DESTINATION" data-value="${key}" ${key === id ? 'aria-current="page"' : ''}>${html(label)}</button>`;
        }).join('')}
      </div>`).join('')}
      ${!state.demo ? `<div class="nav-group">
        <span class="nav-section-label">Investigate</span>
        <nav class="backlog-nav" aria-label="Investigations">
          ${backlogDestinations.map(([key,label]) =>
            `<a href="#/${key}" ${key === id ? 'aria-current="page"' : ''}>${html(label)}</a>`).join('')}
        </nav>
      </div>` : ''}
      <label class="destination-switch">Workspace <select data-action="DESTINATION_PICK">
        ${destinationGroups.map(group => `<optgroup label="${html(group.label)}">${group.items.map(key =>
          `<option value="${key}" ${key === id ? 'selected' : ''}>${html(destMap.get(key) ?? key)}</option>`).join('')}</optgroup>`).join('')}
        ${!state.demo ? `<optgroup label="Investigate">${backlogDestinations.map(([key,label]) =>
          `<option value="${key}" ${key === id ? 'selected' : ''}>${html(label)}</option>`).join('')}</optgroup>` : ''}
      </select></label>
    </nav>
    <div class="nav-drawer-backdrop" data-action="CLOSE_NAV_DRAWER" ${navOpen ? '' : 'hidden'}></div>
    <div class="inspection-sheet">
    ${liveBreadcrumbs(state, id, title)}
    <div class="dashboard-title live-title">
      <div><h1 class="route-focus-target" tabindex="-1">${html(title)}</h1><p>${state.demo ? 'Read-only demo workspace' : html(subtitle)}</p></div><div class="ana-title-actions">${state.demo ? `<a class="ana-entry" href="#/${id === 'analytics' ? 'analytics/live' : id}">Exit demo</a>` : id === 'overview' && !overviewExample ? '<a class="dest-link" href="#/analytics/live">Local telemetry</a><a class="ana-entry" href="#/live-demo">Live demo</a><a class="ana-entry" href="#/demo/overview">Open demo</a>' : ''}${id === 'handoff' && !state.demo && state.survey?.reason !== 'standalone' ? '<button class="outline-button live-refresh" data-action="LIVE_REFRESH">Refresh</button>' : ''}${state.demo || isBacklogView || overview || id === 'decisions' || recordedWorkloads || workspaceExample || coverageExample || example || overviewExample || evidenceExample || decisionsExample || authorizationTrace ? '' : sampleControls(state)}</div>
    </div>
    <p class="live-announcement" role="status" aria-live="polite"></p>
    <p id="inspection-coverage-announcement" class="sr-only" role="status" aria-live="polite"></p>
    ${!state.demo ? displayReadModelNotice(state) : ''}
    ${!state.demo && id === 'analytics' ? sourceNavigation(measured) : ''}
    ${!state.demo && example ? analyticsWorkspace(state) : showCollector ? `<div class="collector-context">
      <div id="collector-summary" class="collector-summary" aria-label="Local collector readings">${collectorSummary(survey,Boolean(state.archive))}</div>
      ${overview ? sampleControls(state) : ''}
      ${collectorHistoryBar(state)}
    </div>` : !state.demo && state.archive ? collectorHistoryBar(state) : ''}
    ${!state.demo && measured ? `<section id="live-telemetry" aria-label="Measured telemetry">${liveTelemetry(state,survey)}</section>
    ${!survey?.hostCounters && survey?.status !== 'checking' ? `<div class="live-empty-links" aria-label="Retained and reference telemetry alternatives">
      <span>Explore without a live guest:</span>
      <a class="outline-button" href="#/analytics/fleet">Reference telemetry</a>
      <a class="outline-button" href="#/recorded">Retained Linux captures</a>
      <a class="outline-button" href="#/coverage/infrastructure">Reference SLA &amp; budgets</a>
    </div>` : ''}` : ''}
    ${destContent || (id === 'coverage' ? inspectionDetails(state, survey, workspace) : '')}
    ${!state.demo ? `<div class="rail-pivots-group footer-pivots-strip">
      <span class="nav-section-label">Retained &amp; synthetic pivots</span>
      ${recordedAccess(state, {consoleView: true})}
    </div>` : ''}
    </div></section>`;
}
