import { html, kargusMeter } from './helpers.js';
import { ANALYTICS_FIXTURE } from './analytics-data.js';
import { analyticPanel, analyticTable, analyticDetails, analyticFacts, metricCards } from './analytics-ui.js';
import { securityAnalytics } from './security-analytics.js';
import { fleetAnalytics, kernelAnalytics } from './infrastructure-analytics.js';

export const analyticsLenses = [
  ['fleet','Fleet & mesh'], ['kernel','Kernel & ingestion'], ['assessment','Threat reasoning'],
  ['policy','Policy drift'], ['admission','Target admission'], ['provenance','Provenance'], ['health','Latency & resources'],
];

function resourcePlot(title, samples, target, unit) {
  const width = 320, height = 68;
  const max = Math.max(target,...samples);
  const points = samples.map((v,i) => [i * width/(samples.length-1),height - v/max*(height-6)]);
  const line = points.map(p => p.join(',')).join(' ');
  const limitY = height - target/max*(height-6);
  const latest = samples.at(-1);
  return `<figure class="ana-trend"><figcaption>${html(title)}<strong>${latest} ${html(unit)}</strong></figcaption>
    <svg viewBox="-2 0 324 74" preserveAspectRatio="none" role="img" aria-label="${html(title)}. Example sequence from ${samples[0]} to ${latest} ${html(unit)}. Nominal target ${target} ${html(unit)}."><line class="ana-limit" x1="0" x2="320" y1="${limitY}" y2="${limitY}"/><polygon class="ana-area" points="0,68 ${line} 320,68"/><polyline class="ana-line" points="${line}"/></svg>
    <small>Sample 1–${samples.length} · nominal target ${target} ${html(unit)}</small></figure>`;
}

export function healthAnalytics(data) {
  const health = data.SLA_INFRASTRUCTURE_HEALTH;
  const path = health.latency_waterfall, host = health.host_resource_budgets;
  const stages = path.stages;
  const stageSum = stages.reduce((sum,stage) => sum + stage.time_us,0) / 1000;
  const bars = stages.map(stage => {
    const stageMax = Math.round(stage.budget_us * 1.25);
    return `<li><span>${html(stage.id)}</span>${kargusMeter({
      value: stage.time_us,
      max: stageMax,
      label: `${stage.name}: ${stage.time_us} µs of ${stage.budget_us} µs stage budget`,
      variant: 'bars',
      budget: stage.budget_us,
    })}<b>${stage.time_us.toLocaleString('en-US')} µs</b></li>`;
  }).join('');
  const slaBar = `<div class="ana-sla-budget">
    <span class="ana-sla-label">Cumulative total (${stageSum.toFixed(2)} ms)</span>
    ${kargusMeter({
      value: Number(stageSum.toFixed(2)),
      max: Number((path.budget_max_ms * 1.2).toFixed(1)),
      label: `Cumulative stage latency ${stageSum.toFixed(2)} ms against ${path.budget_max_ms}.0 ms SLA budget`,
      variant: 'strip',
      budget: path.budget_max_ms,
      budgetLabel: `${path.budget_max_ms}.0 ms SLA`,
    })}
  </div>`;
  const resources = data.resourceSamples;
  return metricCards([
    ['End to end',path.total_measured_latency_ms+' ms','Reported example total'],
    ['Headroom',path.budget_margin_ms+' ms',path.budget_headroom_pct+'% of '+path.budget_max_ms+' ms'],
    ['Host CPU',host.cpu_overhead.measured_pct+'%',host.cpu_overhead.margin_pct+' percentage points below target'],
    ['Resident memory',host.resident_memory.measured_mb+' MB',host.resident_memory.margin_mb+' MB below target'],
  ]) + analyticPanel('Where the time goes',
    `<ol class="ana-waterfall" aria-label="Seven cumulative stages">${bars}</ol>${slaBar}<p class="ana-reconcile">The seven stages total <strong>${stageSum.toFixed(4)} ms</strong>. The example reports <strong>${path.total_measured_latency_ms} ms</strong> end to end and supplies no explanation for the difference.</p>` +
    analyticDetails('Stage budgets and durations',analyticTable('Latency stage budgets',['Stage','Duration (µs)','Budget (µs)','Budget used (%)'],stages.map(s=>[s.name,s.time_us,s.budget_us,s.pct_of_budget]))),
    'Each stage bar compares duration against its stage budget ceiling; the cumulative bar tracks the 10.0 ms SLA budget.') +
    analyticPanel('Host resource history', `<div class="ana-pair">${resourcePlot('CPU overhead',resources.cpu,host.cpu_overhead.target_ceiling_pct,'%')}${resourcePlot('Resident memory',resources.rss,host.resident_memory.target_ceiling_mb,'MB')}</div>` +
      analyticDetails('Exact samples',analyticTable('Example host samples',['Sample','CPU (%)','RSS (MB)'],resources.cpu.map((v,i)=>[i+1,v,resources.rss[i]]))) +
      analyticFacts([['Ring buffer lock contention',host.ring_buffer_contention.lock_contention_events],['Packet drops',host.packet_drops.total_drops]]),
      'Ten ordered samples. The source supplies no sampling interval.') +
    analyticPanel('Service guardrails',analyticTable('Example daemon resources',['Service','Zone','State','PID','RSS (MB)','Limit (MB)','CPU (%)','Restarts','Watchdog'],health.systemd_daemons.map(d=>[d.unit,d.zone,d.status,d.pid,d.memory_rss_mb,d.memory_max_mb,d.cpu_pct,d.restarts,d.watchdog_status])));
}

export function provenanceAnalytics(data) {
  const {audit_summary:s,dsse_inspection:e,chronological_audit_ledger:events} = data.CRYPTOGRAPHIC_PROVENANCE;
  const statement = e.in_toto_statement, p = statement.predicate;
  return metricCards([['Envelopes',s.total_verified_envelopes.toLocaleString('en-US'),'Reported verified in the example'],['Active signer keys',s.active_signer_keys_count,'Example trust inventory'],['Signature',s.signature_algorithm,'Signing algorithm'],['Digest',s.hash_algorithm,'Declared hash algorithm']]) +
    analyticPanel('Envelope inspection',analyticFacts([['Envelope',e.envelope_id],['Media type',e.payload_type],['Signer',e.signer_key_id],['Signature scheme',e.signer_algorithm],['Identity expires (UTC)',e.svid_expiration_utc],['Validity at capture',e.svid_validity_remaining],['Specification',s.specification],['Audit verdict in source',s.integrity_verdict]]) +
      analyticDetails('Attestation subject and predicate',analyticFacts([['Statement type',statement._type],['Predicate type',statement.predicateType],['Actuation',p.actuation],['Target PID',p.target_pid],['Initiator',p.initiator],['Target PEP',p.target_pep],['Reported admission',String(p.phi_admit_verified)],['Reported bystander count',p.collateral_bystander_count],['Undo receipt reference',p.undo_receipt_ref]])),
      'Example envelope metadata. Cryptographic verification is outside this display.') +
    analyticPanel('Audit chronology',analyticTable('Example audit chronology',['Time (UTC)','Event','Signer','Reported verdict','Envelope reference'],events.map(i=>[i.timestamp_utc,i.event_kind,i.signer_id,i.verdict,i.envelope_link])));
}

export function analyticMilestone(index) {
  const steps = ANALYTICS_FIXTURE.FORENSIC_TIMELINE.milestones;
  const step = steps[index];
  if (!step) return '';
  return `<time>${html(step.timestamp_utc)} UTC</time><strong>${html(step.title)}</strong><span>${html(step.stage)} · cgroup ${html(step.active_cgroup_state)}</span>`;
}

function forensicScrubber(index) {
  const {operating_modes:m,milestones:steps} = ANALYTICS_FIXTURE.FORENSIC_TIMELINE;
  const w = m.forensic_scrubber, s = m.live_stream;
  const markers = steps.map((event,i) => `<button type="button" data-action="ANALYTICS_EVENT" data-index="${i}" aria-pressed="${i===index}" aria-label="Milestone ${event.step}: ${html(event.title)}"><b>${event.step}</b><span>${html(event.stage.replaceAll('_',' ').toLowerCase())}</span></button>`).join('');
  return analyticPanel('Forensic timeline', `<div class="ana-markers" role="group" aria-label="Forensic milestones">${markers}</div><div class="ana-timeline"><label for="ana-milestone">Incident milestone</label><select id="ana-milestone">${steps.map((e,i)=>`<option value="${i}" ${i===index?'selected':''}>${e.step} of ${steps.length} · ${html(e.title)}</option>`).join('')}</select><output for="ana-milestone" id="ana-event-detail" aria-live="polite">${analyticMilestone(index)}</output></div>`,
    `Example window ${w.time_window_start_utc} – ${w.time_window_end_utc} · ${s.event_rate_per_sec} events/s · ${s.buffer_depth_events} buffered events`);
}

export function analyticsWorkspace(state) {
  const lens = state.analyticsLens ?? 'fleet';
  const data = ANALYTICS_FIXTURE;
  const body = lens === 'fleet' ? fleetAnalytics(data,state.analyticsNode) : lens === 'kernel' ? kernelAnalytics(data,state) :
    lens === 'health' ? healthAnalytics(data) : lens === 'provenance' ? provenanceAnalytics(data) : securityAnalytics(lens,data,state);
  return `<section class="ana-workspace"><nav class="ana-lenses-wrap" aria-label="Analytical views"><div class="ana-lenses" role="tablist" aria-label="Analytical views">${analyticsLenses.map(([id,name])=>{
      const selected = id === lens;
      return `<a href="#/analytics/${id}" role="tab" aria-selected="${selected}" ${selected?'aria-current="page"':''}>${html(name)}</a>`;
    }).join('')}</div></nav>
    <div class="ana-section-title"><h2 id="ana-lens-title" tabindex="-1">${html(analyticsLenses.find(([id])=>id===lens)[1])}</h2><span class="ana-tag">Analytical Model</span></div>
    <div class="ana-content" id="ana-lens-content" data-lens="${html(lens)}">${body}</div>${forensicScrubber(state.analyticsMilestone ?? 0)}</section>`;
}
