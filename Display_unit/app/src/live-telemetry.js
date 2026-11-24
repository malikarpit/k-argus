import { html, kargusMeter } from './helpers.js';
import { metricCards, analyticPanel, analyticTable } from './analytics-ui.js';

const integerText = value => BigInt(value).toLocaleString('en-US');
const unknownRate = 'Awaiting comparable samples';
const observerLabels = [
  ['kernel_received_records','Records received by broker'],
  ['broker_validated_records','Validation admissions'],
  ['broker_rejected_records','Validation rejections'],
  ['broker_queue_drops','Local broker queue drops'],
  ['local_egress_failures','Local egress failures or uncertain outcomes'],
  ['mesh_egress_drops','Mesh egress drops'],
  ['kernel_drops_lower_bound','Kernel drops · observed lower bound'],
];

export function exampleAnalytics(state) {
  return state.screen==='live' && state.destination==='analytics' && (state.analyticsLens ?? 'live')!=='live';
}

export function sourceNavigation(live) {
  return `<nav class="ana-lenses source-selection" aria-label="Analytics data source"><a href="#/analytics/live" ${live?'aria-current="page"':''}>Local telemetry</a><a href="#/analytics/fleet" ${live?'':'aria-current="page"'}>Reference Telemetry</a></nav>`;
}

function intervalNs(end,start) {
  const delta=BigInt(end)-BigInt(start);
  return delta>=1_000_000_000n && delta<=30_000_000_000n ? delta : null;
}

function adjacentReading(state,survey) {
  const history=state.archive ?? state.readings ?? [];
  const index=state.archive ? state.sampleIndex : history.findIndex(item=>item.checkedAt===survey.checkedAt);
  const previous=history[index-1];
  const elapsed=Date.parse(survey.checkedAt)-Date.parse(previous?.checkedAt);
  return previous?.hostCounters && previous.hostCounters.boot===survey.hostCounters?.boot &&
    elapsed>0 && elapsed<=30_000 && intervalNs(survey.hostCounters.uptimeNs,previous.hostCounters.uptimeNs) ? previous : null;
}

function cpuPercent(current,previous) {
  if (!current || !previous) return null;
  const delta=name=>BigInt(current[name])-BigInt(previous[name]);
  const busy=delta('busyTicks'),total=delta('totalTicks'),idle=delta('idleTicks'),wait=delta('iowaitTicks');
  if (total<=0n || busy<0n || idle<0n || wait<0n || busy+idle+wait>total) return null;
  return Number(10000n*busy/total)/100;
}

function healthPanel(host,previous) {
  const percent=cpuPercent(host.cpu,previous?.cpu);
  const memory=host.memory;
  const used=memory ? BigInt(memory.totalKiB)-BigInt(memory.availableKiB) : null;
  const mib=value=>(Number(value)/1024).toLocaleString('en-US',{maximumFractionDigits:1})+' MiB';
  const resource=(label,value,note,fraction) =>
    `<div><dt>${html(label)}</dt><dd>${html(value)}</dd>${fraction===null?'':kargusMeter({ value: fraction, max: 100, label: `${label} percentage`, variant: 'telemetry' })}<small>${html(note)}</small></div>`;
  const usedPercent=memory ? Number(used*10000n/BigInt(memory.totalKiB))/100 : null;
  return analyticPanel('Guest resources',`<dl class="ana-cards live-resource-cards">${resource('Busy CPU',percent===null ? 'Unavailable' : percent.toFixed(2)+'%',host.cpu ? (percent===null ? unknownRate : 'User, system and interrupt time across the guest') : 'CPU counters unavailable',percent)}${resource('Memory in use',memory?mib(used):'Unavailable',memory?mib(memory.availableKiB)+' available of '+mib(memory.totalKiB):'Memory counters unavailable',usedPercent)}</dl>`,
    'Guest-wide CPU and memory. Memory in use is MemTotal minus MemAvailable.');
}

function interfacePanel(host,previous) {
  const interfaces=host.interfaces;
  if (!interfaces?.length) return analyticPanel('Network interfaces',`<p>${interfaces?'No non-loopback interfaces in the sample.':'Interface counters unavailable.'}</p>`);
  const elapsed=previous ? intervalNs(host.uptimeNs,previous.uptimeNs) : null;
  const rows=interfaces.map(row=>{
    const prior=previous?.interfaces?.find(p=>p.index===row.index && p.name===row.name);
    const comparable=prior && elapsed && ['rxBytes','txBytes','rxDrops','txDrops'].every(key=>BigInt(row[key])>=BigInt(prior[key]));
    const rate=key=>comparable ? (Number(BigInt(row[key])-BigInt(prior[key]))*8000/Number(elapsed)).toLocaleString('en-US',{maximumFractionDigits:3}) : 'Unavailable';
    return [row.name,integerText(row.rxBytes),integerText(row.txBytes),rate('rxBytes'),rate('txBytes'),integerText(row.rxDrops),integerText(row.txDrops)];
  });
  return analyticPanel('Network interfaces',analyticTable('Linux network device counters',['Interface','Received (B)','Sent (B)','Receive (Mbit/s)','Send (Mbit/s)','RX drops','TX drops'],rows,{numericCols:[1,2,3,4,5,6],skipTdClass:true}),
    'Guest network devices excluding loopback. Rates use the interval between two readings of the same device. Traffic includes all guest applications.');
}

function brokerPanel(record,previous,unit) {
  if (!record) {
    let reason='A fresh snapshot and matching service identity are needed to display broker counters.';
    if(unit?.load==='not-found') reason='Systemd reports that kargus-obs.service is not installed in this guest.';
    else if(unit?.active && unit.active!=='active') reason='The observer service state is '+unit.active+'.';
    else if(unit?.active==='active') reason='No fresh snapshot matched the current observer process.';
    return analyticPanel('Observation broker','<p>'+html(reason)+'</p>', 'kargus-obs.service · counter snapshot interval 2 s');
  }
  const prior=previous?.observer;
  const elapsed=prior?.generation===record.generation ? intervalNs(record.sampleNs,prior.sampleNs) : null;
  const comparable=elapsed && observerLabels.every(([key])=>BigInt(record.counters[key])>=BigInt(prior.counters[key]));
  const received=BigInt(record.counters.kernel_received_records);
  const rate=comparable ? (Number(received-BigInt(prior.counters.kernel_received_records))*1e9/Number(elapsed)).toLocaleString('en-US',{maximumFractionDigits:1})+' /s' : 'Unavailable';
  const rows=observerLabels.map(([key,label])=>[label,integerText(record.counters[key])]);
  return analyticPanel('Observation broker',metricCards([['Received by broker',integerText(received),'Since this observer started'],['Receive rate',rate,comparable?'Between producer samples':unknownRate],['Kernel drop lower bound','≥ '+integerText(record.counters.kernel_drops_lower_bound),'Aggregate map samples during this invocation']])+
    analyticTable('Observer process counters',['Measurement','Cumulative count'],rows,{numericCols:[1]}),
    `kargus-obs.service · PID ${record.pid} · independent counter loads. Final kernel loss accounting requires shutdown reconciliation.`);
}

export function liveTelemetry(state,survey) {
  const historical=Boolean(state.archive);
  const scope=historical?'Saved collector reading':'Local collector';
  const markup=survey.hostCounters ? (() => {
    const previous=adjacentReading(state,survey);
    return healthPanel(survey.hostCounters,previous?.hostCounters)+brokerPanel(survey.observer,previous,survey.services?.find(unit=>unit.id==='kargus-obs.service'))+interfacePanel(survey.hostCounters,previous?.hostCounters);
  })() : analyticPanel('Guest telemetry unavailable',`<p>${html(({
    'standalone':'Open the locally served console to inspect the Linux guest.',
    'guest-stopped':'The kargus-demo guest is stopped.',
    'guest-absent':'Lima did not report a kargus-demo guest.',
    'stale':'This reading has expired.',
    'checking':'Waiting for the first local inspection.',
  })[survey.reason] ?? 'The collector has no usable Linux counter sample for this reading.')}</p>
    <p><a class="dest-link" href="#/demo/analytics">Open demo telemetry</a></p>`);
  return `<div class="ana-section-title"><h2 id="ana-lens-title" tabindex="-1">Local telemetry</h2><span class="ana-tag">${scope}</span></div>
    <p class="live-telemetry-scope">kargus-demo${survey.checkedAt?' · '+html(survey.checkedAt):''}</p><div class="ana-content">${markup}</div>`;
}
