import { html, kargusMeter } from './helpers.js';
import { FLEET_CAPTURE, RECORDED_EVIDENCE, ACTUATION_CAPTURE } from './recorded-evidence.js';
import { formatBigIntCount, formatNsAsMs, parseUnsigned64, unsignedCounter } from './telemetry-contract.js';

const number = new Intl.NumberFormat('en-US');
const formatCount = value => typeof value === 'string' && unsignedCounter(value) ? formatBigIntCount(value) : number.format(value);
const formatBytes = value => `${formatCount(value)} B`;
const validCounter = value => unsignedCounter(value);

export function runTotals(run) {
  return run.kernels.flatMap(kernel => kernel.nodes).reduce((totals, node) => ({
    signed: totals.signed + node.signed,
    admitted: totals.admitted + node.admitted,
    gaps: totals.gaps + node.gaps,
  }), { signed: 0, admitted: 0, gaps: 0 });
}

function quantityBar(fraction, label) {
  const pct = Math.max(0, Math.min(100, Math.round(fraction * 1000) / 10));
  return kargusMeter({ value: pct, max: 100, label, variant: 'bars' });
}

function deliveryChart(nodes) {
  const max = Math.max(...nodes.map(n => n.signed));
  return `<figure class="ana-delivery-chart"><figcaption><strong>Burst delivery by node</strong><span><i class="ana-admitted"></i>Admitted <i class="ana-missing"></i>Missing</span></figcaption>
    <div class="ana-columns">${nodes.map(n => {
      const missing = n.gaps / max * 100;
      const admitted = n.admitted / max * 100;
      return `<button data-action="OPEN_FLEET_CAPTURE" data-value="burst" data-id="${n.id}" aria-label="Open node ${n.id}, ${n.admitted} admitted, ${n.gaps} missing">
        <span>${n.gaps}</span><svg viewBox="0 0 32 100" preserveAspectRatio="none" aria-hidden="true"><rect class="ana-missing" x="0" width="32" y="${100 - admitted - missing}" height="${missing}"/><rect class="ana-admitted" x="0" width="32" y="${100 - admitted}" height="${admitted}"/></svg>
        <small>N${n.id}</small></button>`;
    }).join('')}</div><small>Labels above bars show missing receipts. Select a node to inspect its capture.</small></figure>`;
}

function nodeRow(nodeId, nominal, burst) {
  const nominalNode = nominal.kernels.flatMap(kernel => kernel.nodes).find(node => node.id === nodeId);
  const burstNode = burst.kernels.flatMap(kernel => kernel.nodes).find(node => node.id === nodeId);
  const maximum = Math.max(nominalNode.signed, burstNode.signed, 1);
  return `<tr>
    <th scope="row"><button class="ana-drill" data-action="OPEN_FLEET_CAPTURE" data-value="burst" data-id="${nodeId}" aria-label="Inspect burst capture for node ${nodeId}">Node ${nodeId}</button></th>
    <td class="num">${quantityBar(nominalNode.admitted / maximum, `Nominal delivery for node ${nodeId}`)}<span class="ana-exact">${formatCount(nominalNode.admitted)} / ${formatCount(nominalNode.signed)} admitted · ${formatCount(nominalNode.gaps)} gaps</span></td>
    <td class="num">${quantityBar(burstNode.admitted / maximum, `Burst delivery for node ${nodeId}`)}<span class="ana-exact">${formatCount(burstNode.admitted)} / ${formatCount(burstNode.signed)} admitted · ${formatCount(burstNode.gaps)} gaps</span></td>
  </tr>`;
}

function fleetAnalytics() {
  const nominal = FLEET_CAPTURE.runs.nominal;
  const burst = FLEET_CAPTURE.runs.burst;
  const nominalTotals = runTotals(nominal);
  const burstTotals = runTotals(burst);
  const ratio = totals => `${formatCount(totals.admitted)} / ${formatCount(totals.signed)} (${(totals.admitted / totals.signed * 100).toFixed(1)}%)`;
  const routedLoss = burst.kernels.reduce((sum, kernel) => sum + kernel.routedLoss, 0);
  const kernelDrops = burst.kernels.reduce((sum, kernel) => sum + kernel.kernelDrops, 0);
  return `<section class="ana-panel ana-fleet" aria-labelledby="ana-fleet-title">
    <header class="ana-heading"><div><p class="ana-source">Recorded native evidence · ${html(FLEET_CAPTURE.scope)}</p><h2 id="ana-fleet-title">Fleet receipt comparison</h2><p>Two pinned runs · 10 nodes · 2 Linux kernels. Receipt counts are scoped to each run.</p></div><button class="ana-drill" data-action="OPEN_FLEET_CAPTURE" data-value="burst">Open burst capture</button></header>
    <div class="ana-run-summary" aria-label="Run totals">
      <div><h3>Nominal</h3><p>${ratio(nominalTotals)} receipts admitted</p><small>${formatCount(nominalTotals.gaps)} missing receipts · run <span class="mono">${html(nominal.runId)}</span></small></div>
      <div><h3>Burst</h3><p>${ratio(burstTotals)} receipts admitted</p><small>${formatCount(burstTotals.gaps)} missing receipts · ${formatCount(routedLoss)} routed loss · ${formatCount(kernelDrops)} kernel drops · run <span class="mono">${html(burst.runId)}</span></small></div>
    </div>
    ${deliveryChart(burst.kernels.flatMap(k => k.nodes).sort((a, b) => a.id - b.id))}
    <details class="ana-details" data-disclosure="observed-node-counts"><summary>Compare exact counts for all ten nodes (10 nodes)</summary><div class="ana-table-wrap"><table class="ana-table"><caption>Per-node signed receipt admissions and gaps. Bars show admitted receipts relative to the 24 nominal or 152 burst receipts per node.</caption><thead><tr><th scope="col">Node</th><th scope="col" class="num">Nominal · admitted / signed</th><th scope="col" class="num">Burst · admitted / signed</th></tr></thead><tbody>${Array.from({ length: 10 }, (_, index) => nodeRow(index + 1, nominal, burst)).join('')}</tbody></table></div></details>
    <p class="ana-note">Burst gaps sum to the recorded per-kernel routed loss. Counts describe this capture pair; they are not live fleet health or a general reliability rate.</p>
  </section>`;
}

function actuationAnalytics() {
  const record = ACTUATION_CAPTURE;
  const spanNs = parseUnsigned64(record.spanNs, { allowSafeNumber: true }) ?? 0n;
  const budgetNs = parseUnsigned64(record.budgetNs, { allowSafeNumber: true }) ?? 0n;
  const spanMs = formatNsAsMs(spanNs, 6, { trimTrailingZeros: true });
  const budgetMs = formatNsAsMs(budgetNs, 6, { trimTrailingZeros: true });
  const overrunNs = spanNs > budgetNs ? spanNs - budgetNs : 0n;
  const overrunMs = formatNsAsMs(overrunNs, 6);
  const barWidth = spanNs > 0n ? Math.min(100, Number(budgetNs * 10000n / spanNs) / 100) : 0;
  return `<section class="ana-panel" aria-labelledby="ana-actuation-title">
    <header class="ana-heading"><div><p class="ana-source">Recorded native evidence · ${html(record.scope)}</p><h2 id="ana-actuation-title" tabindex="-1">Target actuation latency</h2></div><span class="ana-tag">Over budget</span></header>
    <figure class="ana-recorded-timing"><figcaption><strong>${html(spanMs)} ms</strong> observed · ${html(budgetMs)} ms budget</figcaption>
    <svg viewBox="0 0 100 14" preserveAspectRatio="none" role="img" aria-label="${html(spanMs)} ms observed versus ${html(budgetMs)} ms stage budget">
      <rect x="0" y="3" width="100" height="8" class="ana-track"/>
      <rect x="${barWidth}" y="3" width="${Math.max(0, 100 - barWidth)}" height="8" class="ana-missing"/>
      <rect x="0" y="3" width="${barWidth}" height="8" class="ana-fill"/>
      <line x1="${barWidth}" y1="0" x2="${barWidth}" y2="14" stroke="var(--ink)" stroke-width="1.5"/>
    </svg>
    <small>${html(overrunMs)} ms over the actuation budget in this run (tick marks ${html(budgetMs)} ms ceiling).</small></figure>
    <details class="ana-details" data-disclosure="actuation-source"><summary>Measurement and source</summary><dl class="ana-facts"><div><dt>Reported span</dt><dd>${formatBigIntCount(spanNs)} ns</dd></div>
    <div><dt>Run</dt><dd class="mono">${html(record.run)}</dd></div><div><dt>Local admissions / same-lease recoveries</dt><dd>${record.admissions} / ${record.recoveries}</dd></div>
    <div><dt>Native verifier output · SHA-256</dt><dd class="mono">${html(record.verificationSha256)}</dd></div></dl></details>
    <a class="ana-entry" href="#/decisions/authorization">Inspect the same run’s authorization and recovery</a></section>`;
}

function nativeCaseAnalytics() {
  const refused = RECORDED_EVIDENCE.cases.find(item => item.scenario === 'missing-proof');
  const recovered = RECORDED_EVIDENCE.cases.find(item => item.scenario === 'normal');
  const target = recovered.observation.targetHeartbeat;
  const bystander = recovered.observation.bystanderHeartbeat;
  return `<section class="ana-panel ana-cases" aria-labelledby="ana-cases-title">
    <header class="ana-heading"><div><p class="ana-source">Recorded native evidence · ${html(RECORDED_EVIDENCE.scope)}</p><h2 id="ana-cases-title">Recovery and refusal observations</h2><p>Two recorded cases; event loss is unknown in both.</p></div></header>
    <div class="ana-case-grid">
      <article><h3>Missing proof</h3><strong>Refused</strong><p>${html(refused.outcome)}</p><small>${html(refused.observation.kind)} · ${formatBigIntCount(refused.observation.windowNs)} ns observation window · cleanup ${html(refused.cleanup)}</small><button class="ana-drill" data-action="OPEN_NATIVE_CASE" data-index="${RECORDED_EVIDENCE.cases.indexOf(refused)}" data-value="decision">Inspect refusal record</button></article>
      <article><h3>Normal case</h3><strong>Same-incarnation recovery observed</strong><p>Target heartbeat ${formatBigIntCount(target[0])} → ${formatBigIntCount(target[1])}; bystander ${formatBigIntCount(bystander[0])} → ${formatBigIntCount(bystander[1])}.</p><small>Recorded heartbeat samples; they do not establish event-loss completeness.</small><button class="ana-drill" data-action="OPEN_NATIVE_CASE" data-index="${RECORDED_EVIDENCE.cases.indexOf(recovered)}" data-value="impact">Inspect recovery record</button></article>
    </div>
  </section>`;
}

function eligibleReadings(state, survey) {
  const selected = state.archive?.[state.sampleIndex] ?? survey;
  const all = state.archive ? state.archive : [...(state.readings ?? []), ...(survey ? [survey] : [])];
  const unique = new Map(all.filter(item => item?.source === 'lima-systemd' && item.status === 'sampled' && item.checkedAt)
    .map(item => [item.checkedAt, item]));
  const cutoff = selected?.checkedAt ? Date.parse(selected.checkedAt) : Infinity;
  return [...unique.values()].filter(item => Date.parse(item.checkedAt) <= cutoff).sort((a, b) => a.checkedAt.localeCompare(b.checkedAt)).slice(-6);
}

function memoryChart(readings) {
  const units = [...new Set(readings.flatMap(reading => (reading.services ?? []).map(service => service.id)))].sort();
  const points = units.flatMap(id => readings.map(reading => ({
    id, reading, service: (reading.services ?? []).find(item => item.id === id),
  })));
  const values = points.map(point => point.service?.memoryBytes).filter(validCounter).map(BigInt);
  const maximum = values.reduce((max, value) => value > max ? value : max, 0n);
  if (!units.length) return '<p class="ana-empty">No sampled service readings are available for this time scope.</p>';
  return `<div class="ana-table-wrap"><table class="ana-table ana-accounting-table"><caption>Systemd memory.current charge bytes per service and collector sample. Missing counters are labeled unavailable.</caption><thead><tr><th scope="col">Service unit</th>${readings.map((reading, index) => `<th scope="col" class="num"><time datetime="${html(reading.checkedAt)}">Sample ${index + 1}<small>${html(reading.checkedAt)}</small></time></th>`).join('')}</tr></thead><tbody>${units.map(id => `<tr><th scope="row" class="mono">${html(id)}</th>${readings.map(reading => {
    const service = (reading.services ?? []).find(item => item.id === id);
    if (!validCounter(service?.memoryBytes)) return '<td class="num"><span class="ana-unavailable">Unavailable</span></td>';
    const amount = BigInt(service.memoryBytes);
    const width = maximum ? Number(amount * 10000n / maximum) / 100 : 0;
    return `<td class="num">${quantityBar(width / 100, `Memory usage for ${id}`)}<span class="ana-exact">${formatBytes(amount)}</span></td>`;
  }).join('')}</tr>`).join('')}</tbody></table></div>`;
}

function collectorAccounting(state, survey) {
  const readings = eligibleReadings(state, survey);
  const selected = state.archive?.[state.sampleIndex] ?? survey;
  const historical = Boolean(state.archive);
  const sample = selected?.status === 'sampled' && selected?.source === 'lima-systemd' ? selected : null;
  const serviceRows = sample?.services ?? [];
  const cpuValues = serviceRows.filter(service => validCounter(service.cpuNanoseconds));
  const cpuTotal = cpuValues.reduce((sum, service) => sum + BigInt(service.cpuNanoseconds), 0n);
  const cpuText = cpuValues.length ? `${cpuTotal.toString()} cumulative ns` : 'Unavailable';
  const historyCaption = historical ? 'Historical readings at or before the selected collector sample' : 'Recent local collector samples';
  return `<section class="ana-panel ana-collector" aria-labelledby="ana-collector-title">
    <header class="ana-heading"><div><p class="ana-source">Observed local samples · systemd on kargus-demo</p><h2 id="ana-collector-title">Service resource accounting</h2><p>${html(historyCaption)}${sample?.checkedAt ? ` · as of ${html(sample.checkedAt)}` : ''}</p></div><span class="ana-status" data-status="${sample ? 'sampled' : html(selected?.status ?? 'unknown')}">${sample ? 'Sampled' : html(selected?.status ?? 'Unknown')}</span></header>
    ${sample ? `<p class="ana-units">${formatCount(serviceRows.length)} service rows · ${formatCount(cpuValues.length)} cumulative CPU readings totaling ${cpuText}</p>
      ${memoryChart(readings)}
      <div class="ana-table-wrap"><table class="ana-table ana-cpu-table"><caption>Systemd cumulative CPUUsageNSec at the selected sample, per service.</caption><thead><tr><th scope="col">Service unit</th><th scope="col" class="num">Cumulative CPU time (ns)</th></tr></thead><tbody>${serviceRows.map(service => `<tr><th scope="row" class="mono">${html(service.id)}</th><td class="num">${validCounter(service.cpuNanoseconds) ? `${formatCount(BigInt(service.cpuNanoseconds))} ns` : '<span class="ana-unavailable">Unavailable</span>'}</td></tr>`).join('')}</tbody></table></div>
      <p class="ana-note">Memory is systemd memory.current charged bytes, not process RSS. CPUUsageNSec is cumulative CPU time, not host CPU percentage. Values are local samples, not comparable across runs.</p>` : `<p class="ana-empty">${selected?.status === 'stale' ? 'The local collector sample is stale.' : 'No usable local service sample is available for the selected time.'} Resource accounting is shown as unavailable.</p>`}
  </section>`;
}

export function observedCollectorAnalytics(state, survey) {
  return collectorAccounting(state ?? {}, survey ?? {});
}

export function observedAnalytics(state, survey) {
  const current = survey ?? state?.survey ?? {};
  return `<div class="observed-analytics">${fleetAnalytics()}${actuationAnalytics()}${nativeCaseAnalytics()}<div id="observed-collector-analytics">${observedCollectorAnalytics(state ?? {}, current)}</div></div>`;
}
