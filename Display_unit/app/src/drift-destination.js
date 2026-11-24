import { copyHashMarkup, html, specRefsDetails } from './helpers.js';
import { inspectionEndpoints, inspectionSourceBoundary } from './inspection-contract.js';
import { formatBigIntCount } from './telemetry-contract.js';
import { ANALYTICS_FIXTURE } from './analytics-data.js';

const ORIGIN_BADGES = {
  configured: { cls: 'tag-info status-info', label: 'Configured' },
  observed: { cls: 'status-good', label: 'Observed' },
  derived: { cls: 'tag-warning status-warn', label: 'Derived' },
  inferred: { cls: 'tag-failed status-danger', label: 'Inferred' },
};

function originBadge(origin) {
  const meta = ORIGIN_BADGES[origin] ?? { cls: 'status-warn', label: origin };
  return `<span class="status-tag badge ${meta.cls}" data-origin="${html(origin)}">${html(meta.label)}</span>`;
}

function formatAgeMs(ageMs) {
  if (!Number.isFinite(ageMs) || ageMs < 0) return 'Unavailable';
  if (ageMs < 1000) return `${Math.round(ageMs)} ms`;
  const secs = ageMs / 1000;
  if (secs < 60) return `${secs.toFixed(1)} s`;
  const mins = Math.floor(secs / 60);
  const rem = Math.round(secs % 60);
  return `${mins}m ${rem}s`;
}

function resolveSurvey(state) {
  if (state?.archive && Number.isInteger(state.sampleIndex) && state.archive[state.sampleIndex]) {
    return state.archive[state.sampleIndex];
  }
  return state?.survey ?? state?.live ?? { status: 'unavailable', reason: 'standalone' };
}

function socketStateLabel(reading, survey) {
  if (survey?.status === 'stale') return { state: 'stale', text: 'stale (reading expired)', tone: 'status-warn' };
  if (!survey?.localSockets) {
    return survey?.reason === 'standalone'
      ? { state: 'unavailable', text: 'unavailable (offline preview)', tone: 'status-warn' }
      : { state: 'unavailable', text: 'unavailable (no filesystem reading)', tone: 'status-warn' };
  }
  const value = reading ?? 'unavailable';
  if (value === 'socket') return { state: 'socket', text: 'socket entry present (metadata only)', tone: 'status-good' };
  if (value === 'missing') return { state: 'missing', text: 'missing (path absent)', tone: 'tag-failed status-danger' };
  if (value === 'unexpected-type') return { state: 'unexpected-type', text: 'unexpected-type (drift)', tone: 'tag-failed status-danger' };
  return { state: 'unavailable', text: 'unavailable', tone: 'status-warn' };
}

function serviceStateLabel(unit, survey) {
  if (survey?.status === 'stale') return { text: 'stale (sample expired)', tone: 'status-warn' };
  if (!survey?.services?.length) return { text: 'unavailable', tone: 'status-warn' };
  if (!unit) return { text: 'not_configured / absent from inventory', tone: 'status-warn' };
  if (unit.load === 'not-found') return { text: 'not_configured (not-found)', tone: 'status-warn' };
  if (unit.active === 'active' && unit.sub === 'running') {
    const pid = unit.pid ? `PID ${unit.pid}` : 'PID unavailable';
    return { text: `active (${unit.sub}) · ${pid} · restarts ${unit.restarts ?? '0'}`, tone: 'status-good' };
  }
  return { text: `${unit.load} / ${unit.active ?? 'unknown'} (${unit.sub ?? 'unknown'})`, tone: 'tag-failed status-danger' };
}

function computeBoundaryResets(state, survey) {
  const history = state?.archive ?? state?.readings ?? state?.live?.readings ?? [];
  const list = [...history];
  if (survey?.checkedAt && !list.some(item => item?.checkedAt === survey.checkedAt)) {
    list.push(survey);
  }
  list.sort((a, b) => String(a?.checkedAt ?? '').localeCompare(String(b?.checkedAt ?? '')));
  const events = [];
  for (let i = 1; i < list.length; i++) {
    const prev = list[i - 1];
    const next = list[i];
    const boundary = inspectionSourceBoundary(prev, next);
    if (boundary) {
      events.push({
        boundary,
        fromTime: prev.checkedAt ?? 'Unavailable',
        toTime: next.checkedAt ?? 'Unavailable',
        fromBoot: prev.hostCounters?.boot ?? 'Unavailable',
        toBoot: next.hostCounters?.boot ?? 'Unavailable',
        fromGen: prev.observer?.generation ?? 'Unavailable',
        toGen: next.observer?.generation ?? 'Unavailable',
      });
    }
  }
  return { historyCount: list.length, events };
}

export function driftView(state = {}) {
  const survey = resolveSurvey(state);
  const nowMs = Number.isFinite(state?.now) ? state.now : Date.now();
  const checkedMs = survey?.checkedAt ? Date.parse(survey.checkedAt) : NaN;
  const lastGoodAt = state?.lastGoodInspectionAt ?? (survey?.status === 'sampled' ? survey.checkedAt : null) ?? state?.live?.lastGoodInspectionAt ?? null;
  const lastGoodMs = lastGoodAt ? Date.parse(lastGoodAt) : NaN;
  const sampleAgeMs = Number.isFinite(lastGoodMs) ? Math.max(0, nowMs - lastGoodMs) : Number.isFinite(checkedMs) ? Math.max(0, nowMs - checkedMs) : NaN;
  const isStale = survey?.status === 'stale' || (Number.isFinite(sampleAgeMs) && sampleAgeMs >= 30_000);
  const isOffline = ['offline', 'unavailable'].includes(survey?.status) || survey?.reason === 'standalone';
  const resets = computeBoundaryResets(state, survey);
  const services = survey?.services ?? [];

  const endpointRows = [
    ...inspectionEndpoints.map(ep => {
      const unitName = `${ep.service}.service`;
      const unit = services.find(item => item.id === unitName);
      const sock = socketStateLabel(survey?.localSockets?.[ep.id], survey);
      const svc = serviceStateLabel(unit, survey);
      const hasMeshReceipts = Boolean(survey?.meshReceipts?.rows?.length);
      const sessionText = ep.id.includes('mesh')
        ? (hasMeshReceipts ? `unavailable (only ${survey.meshReceipts.rows.length} bounded receipt hashes observed; peer TLS/Noise session unmeasured)` : 'unavailable (peer session state not in local collector)')
        : 'unavailable (client auth state not exposed by socket stat)';
      return {
        endpoint: ep.path,
        purpose: ep.purpose,
        zone: ep.zone,
        configuredUnit: unitName,
        restarts: unit?.restarts ?? null,
        socketInfo: sock,
        serviceInfo: svc,
        sessionText,
      };
    }),
    {
      endpoint: 'KARGUS_MESH_LISTEN (TCP/TLS)',
      purpose: 'Cross-node mesh transport bind',
      zone: 'Zone 1',
      configuredUnit: 'kargus-mesh.service',
      restarts: services.find(item => item.id === 'kargus-mesh.service')?.restarts ?? null,
      socketInfo: { state: 'not_configured', text: 'not_configured in local Unix-socket stat list', tone: 'status-warn' },
      serviceInfo: serviceStateLabel(services.find(item => item.id === 'kargus-mesh.service'), survey),
      sessionText: 'unavailable (live peer TLS sessions require peer control-plane feed)',
    },
  ];

  const originLedger = [
    {
      claim: 'Local Unix socket paths & expected services',
      origin: 'configured',
      value: `${inspectionEndpoints.length} fixed paths + KARGUS_MESH_LISTEN deployment bind`,
      isMonoValue: false,
      detail: 'Declared by shipped systemd unit contracts in inspection-contract.js.',
    },
    {
      claim: 'Filesystem socket metadata (stat file-type check)',
      origin: 'observed',
      value: survey?.localSockets
        ? `${Object.values(survey.localSockets).filter(v => v === 'socket').length} / ${inspectionEndpoints.length} socket entries present`
        : isStale ? 'stale (last socket reading expired)' : 'unavailable',
      isMonoValue: false,
      detail: 'File-type check only (socket, missing, unexpected-type, unavailable). Does not prove listener bind or UID ownership.',
    },
    {
      claim: 'Authenticated peer sessions (mTLS / WireGuard Noise)',
      origin: 'observed',
      value: 'unavailable',
      isMonoValue: false,
      detail: 'Active systemd unit state does not establish authenticated peer sessions or key exchange freshness.',
    },
    {
      claim: 'Observer process generation & uptime',
      origin: 'observed',
      value: survey?.observer
        ? `PID ${survey.observer.pid} · gen ${survey.observer.generation.slice(0, 8)}…${survey.observer.generation.slice(-6)} · boot ${survey.hostCounters?.boot ? `${survey.hostCounters.boot.slice(0, 8)}…` : 'unavailable'}`
        : isStale ? 'stale' : 'unavailable',
      isMonoValue: Boolean(survey?.observer),
      detail: 'Requires matching kargus-obs.service PID, hostCounters.boot, and unexpired 30s envelope.',
    },
    {
      claim: 'Last-good sample age & freshness verdict',
      origin: 'derived',
      value: Number.isFinite(sampleAgeMs)
        ? `${formatAgeMs(sampleAgeMs)} (${isStale ? 'stale' : survey?.status ?? 'unavailable'})`
        : `unavailable (${survey?.reason ?? 'no sample'})`,
      isMonoValue: false,
      detail: 'Computed from checkedAt / lastGoodInspectionAt against 30 s collector expiry window.',
    },
    {
      claim: 'Boot & observer generation reset transitions',
      origin: 'derived',
      value: resets.historyCount >= 2
        ? `${resets.events.length} reset boundary detected across ${resets.historyCount} readings`
        : `unavailable (requires ≥ 2 readings; ${resets.historyCount} present)`,
      isMonoValue: false,
      detail: 'Derived via inspectionSourceBoundary() comparing hostCounters.boot and observer.generation.',
    },
    {
      claim: 'Implicit trust from socket file existence or running unit',
      origin: 'inferred',
      value: 'WITHHELD / REJECTED — never inferred',
      isMonoValue: false,
      detail: 'K-ARGUS never upgrades inferred reachability, socket presence, or daemon active state into authenticated session or security posture claims.',
    },
  ];

  const driftItems = ANALYTICS_FIXTURE?.ZONE3_DECLARATIVE_POLICY?.drift_ledger?.items ?? [];

  return `<section class="console-page drift-destination" data-testid="drift-destination" aria-labelledby="drift-heading">
    <header class="dest-section panel">
      <div>
        <h2 id="drift-heading">Quality &amp; Drift Panel</h2>
        <p class="dest-source">Configured endpoints, filesystem metadata, authenticated sessions, sample age, and generation resets</p>
        ${specRefsDetails([
          ['Feature & spec', 'Feature 16 (P2-02)'],
          ['Origin separation', 'Configured · Observed · Derived · Inferred'],
          ['Expiry window', '30 s collector envelope'],
        ])}
      </div>
      <div class="drift-status-badges">
        <span class="status-tag badge ${isStale ? 'status-warn' : isOffline ? 'status-warn' : 'status-good'}">Collector: ${html(survey?.status ?? 'unavailable')}</span>
        <span class="status-tag badge tag-info status-info">Reason: ${html(survey?.reason ?? (survey?.status === 'sampled' ? 'sampled' : 'unavailable'))}</span>
      </div>
    </header>

    <dl class="source-context perspective-facts" aria-label="Sample freshness and reset summary">
      <div><dt>Last good sample</dt><dd class="mono">${html(lastGoodAt ?? 'unavailable')}</dd></div>
      <div><dt>Last-good sample age</dt><dd class="num">${html(Number.isFinite(sampleAgeMs) ? formatAgeMs(sampleAgeMs) : 'unavailable')}${isStale ? ' · stale' : ''}</dd></div>
      <div><dt>Host boot ID</dt><dd>${survey?.hostCounters?.boot ? copyHashMarkup(survey.hostCounters.boot, { label: 'host boot ID' }) : '<span class="mono">unavailable</span>'}</dd></div>
      <div><dt>Observer generation</dt><dd>${survey?.observer?.generation ? copyHashMarkup(survey.observer.generation, { label: 'observer generation' }) : '<span class="mono">unavailable</span>'}</dd></div>
      <div><dt>Boot / generation resets</dt><dd>${resets.events.length ? `${resets.events.length} reset(s) detected` : resets.historyCount >= 2 ? '0 resets across retained samples' : 'unavailable (single or no reading)'}</dd></div>
      <div><dt>Host uptime</dt><dd class="num">${survey?.hostCounters?.uptimeNs ? `${formatBigIntCount(survey.hostCounters.uptimeNs)} ns` : 'unavailable'}</dd></div>
    </dl>

    <section class="dest-section frame-panel panel" aria-labelledby="drift-endpoints-title">
      <header>
        <div>
          <h2 id="drift-endpoints-title">Configured Endpoints vs Filesystem Socket Metadata vs Authenticated Sessions</h2>
          <p class="dest-source">Each boundary carries its own availability state (unavailable / not_configured / stale)</p>
        </div>
      </header>
      <div class="dest-table-scroll" role="region" aria-label="Endpoint drift comparison" tabindex="0">
        <table class="dest-table data-table">
          <thead>
            <tr>
              <th scope="col">Configured endpoint <small>(configured)</small></th>
              <th scope="col">Filesystem / socket metadata <small>(observed)</small></th>
              <th scope="col">Systemd service state <small>(observed)</small></th>
              <th scope="col" class="num">Restarts</th>
              <th scope="col">Authenticated sessions <small>(observed / unavailable)</small></th>
            </tr>
          </thead>
          <tbody>
            ${endpointRows.map(row => `<tr>
              <th scope="row"><code class="mono">${html(row.endpoint)}</code><small>${html(row.purpose)} · ${html(row.zone)} · ${originBadge('configured')}</small></th>
              <td><span class="status-tag badge ${row.socketInfo.tone}">${html(row.socketInfo.text)}</span> ${originBadge('observed')}</td>
              <td><span class="status-tag badge ${row.serviceInfo.tone}">${html(row.serviceInfo.text)}</span><small class="mono">${html(row.configuredUnit)}</small></td>
              <td class="num">${row.restarts !== null ? html(String(row.restarts)) : 'Unavailable'}</td>
              <td><span class="status-tag badge status-warn">${html(row.sessionText)}</span></td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </section>

    ${resets.events.length ? `<section class="dest-section frame-panel panel" aria-labelledby="drift-resets-title">
      <header>
        <div>
          <h2 id="drift-resets-title">Detected Generation &amp; Boot Resets</h2>
          <p class="dest-source">Derived from sequential inspection snapshots via inspectionSourceBoundary()</p>
        </div>
        ${originBadge('derived')}
      </header>
      <div class="dest-table-scroll" role="region" aria-label="Boot and generation resets" tabindex="0">
        <table class="dest-table data-table">
          <thead>
            <tr>
              <th scope="col">Boundary event</th>
              <th scope="col">Window</th>
              <th scope="col">Previous boot / gen</th>
              <th scope="col">New boot / gen</th>
            </tr>
          </thead>
          <tbody>
            ${resets.events.map(ev => `<tr>
              <th scope="row">${html(ev.boundary)}</th>
              <td class="mono">${html(ev.fromTime)} → ${html(ev.toTime)}</td>
              <td class="mono">${html(ev.fromBoot.slice(0, 8))}… / ${html(ev.fromGen.slice(0, 8))}…</td>
              <td class="mono">${html(ev.toBoot.slice(0, 8))}… / ${html(ev.toGen.slice(0, 8))}…</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </section>` : ''}

    <details class="recorded-source disclosure" data-disclosure="drift-origin-ledger" aria-labelledby="drift-origins-title">
      <summary id="drift-origins-title">Claim Origin Ledger (${originLedger.length} claims: Configured · Observed · Derived · Inferred)</summary>
      <p class="fine-print">Strict origin separation prevents inferred state from masquerading as observed reality.</p>
      <div class="dest-table-scroll" role="region" aria-label="Origin ledger" tabindex="0">
        <table class="dest-table data-table">
          <thead>
            <tr>
              <th scope="col">Dimension</th>
              <th scope="col">Origin</th>
              <th scope="col">Current reading / status</th>
              <th scope="col">Basis &amp; boundary</th>
            </tr>
          </thead>
          <tbody>
            ${originLedger.map(row => `<tr>
              <th scope="row">${html(row.claim)}</th>
              <td>${originBadge(row.origin)}</td>
              <td${row.isMonoValue ? ' class="mono"' : ''}>${html(row.value)}</td>
              <td>${html(row.detail)}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </details>

    <details class="recorded-source disclosure" data-disclosure="drift-synthetic-policy">
      <summary>Synthetic declarative policy drift reference (${driftItems.length} modeled items, isolated from live collector)</summary>
      <p class="fine-print">Synthetic example from ANALYTICS_FIXTURE.ZONE3_DECLARATIVE_POLICY · Not measured on the local collector guest.</p>
      <div class="dest-table-scroll" role="region" aria-label="Synthetic policy drift ledger" tabindex="0">
        <table class="dest-table data-table">
          <thead>
            <tr>
              <th scope="col">Resource</th>
              <th scope="col">Expected <small>(configured)</small></th>
              <th scope="col">Modeled reality <small>(synthetic observed)</small></th>
              <th scope="col">Status</th>
            </tr>
          </thead>
          <tbody>
            ${driftItems.map(item => `<tr>
              <th scope="row"><code class="mono">${html(item.resource)}</code><small class="mono">${html(item.target)}</small></th>
              <td>${html(item.expected)} ${originBadge('configured')}</td>
              <td>${html(item.reality)} ${originBadge('observed')}</td>
              <td><span class="status-tag badge ${item.severity === 'CRITICAL' ? 'tag-failed status-danger' : 'status-warn'}">${html(item.status)}</span></td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </details>
  </section>`;
}
