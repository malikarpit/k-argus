import { FIXTURE, TRACE } from './fixtures.js';
import { clock, html } from './helpers.js';
import { receiptTitle } from './lifecycle.js';
import { replayClockDomain, replayElapsed, replayEndpoints, replayLanes, replayRecord, replayRecords } from './replay-flow.js';
import { uiIcon } from './recorded.js';

export function timeline(state) {
  const events = replayRecords({...state, traceStep: TRACE.length - 1});
  const selected = replayRecord(state.traceStep, state.path);
  const previous = events[selected.index - 1];
  const parent = events[selected.parent];
  const related = events.filter(record => record.parent === selected.index);
  const title = receiptTitle(selected.event, state.path);
  const [from,to] = replayEndpoints(selected);
  const baseDomain = replayClockDomain(events.map(record => record.event));
  const incompatibleClocks = state.displayFeed?.comparable_clock_domain === false ||
    (Array.isArray(state.displayFeed?.clock_domains) && new Set(state.displayFeed.clock_domains).size > 1);
  const domain = incompatibleClocks
    ? { comparable: false, reason: 'Incompatible clock domains, cross-clock elapsed comparison disabled', bound: 'cross-clock disabled' }
    : baseDomain;
  const scale = state.timelineScale === 'elapsed' && domain.comparable ? 'elapsed' : 'sequence';
  const progress = record => record.index === selected.index ? 'At cursor' : record.index < selected.index ? 'Reached' : 'Later in replay';
  const dotState = record => record.index === selected.index ? 'current' : record.index < selected.index ? 'reached' : 'planned';
  const jump = record => `<button class="timeline-join" data-action="TRACE_JUMP" data-index="${record.index}" title="${html(record.key)}">${html(record.kind)}</button>`;
  return `<footer class="timeline" aria-label="Shared investigation timeline"><div class="timeline-clock">
    <div class="meta-kicker">Cursor · UTC</div><strong>${clock(state.time)}</strong>
    <span class="mono muted">${FIXTURE.id} · ${selected.index + 1}/${events.length}</span>
    <small>${previous ? '+' + replayElapsed(previous, selected) + ' s since previous checkpoint' : 'First recorded checkpoint'}</small>
  </div>
  <div class="timeline-tracks">
    <div class="timeline-meta"><strong>Evidence timeline</strong>
      <div class="timeline-state-cues" aria-label="Timeline state cues"><span class="timeline-cue" data-cue-state="current"><i data-cue="current" aria-hidden="true"></i>Current</span><span class="timeline-cue" data-cue-state="reached"><i data-cue="reached" aria-hidden="true"></i>Reached</span><span class="timeline-cue" data-cue-state="planned"><i data-cue="planned" aria-hidden="true"></i>Later</span>${state.path==='veto'?`<span class="timeline-cue" data-cue-state="unavailable"><i data-cue="unavailable" aria-hidden="true"></i>${uiIcon('close', 11)} Vetoed</span>`:''}</div>
      <div class="timeline-meta-tools">
        <span class="mono muted">${clock(state.time)} UTC · ${scale === 'elapsed' ? html(domain.bound) : 'sequence scale'}${incompatibleClocks ? ` · ${html(domain.reason)}` : ''}</span>
        <button type="button" class="timeline-scale-btn" data-action="TIMELINE_SCALE" ${domain.comparable ? '' : 'disabled'} aria-pressed="${scale === 'elapsed'}" aria-label="${domain.comparable ? (scale === 'elapsed' ? 'Switch to sequence scale' : 'Switch to elapsed time scale') : html(domain.reason)}" title="${html(domain.comparable ? domain.bound : domain.reason)}">${scale === 'elapsed' ? 'Sequence scale' : 'Elapsed scale'}</button>
      </div>
    </div>
    <label class="timeline-picker">Replay event
      <select data-action="TIME_PICK">${events.map(record=>`<option value="${record.index}" ${selected.index===record.index?'selected':''}>${clock(record.event.time)} · ${html(receiptTitle(record.event,state.path))}</option>`).join('')}</select>
    </label>
    <div class="timeline-chart"><div class="track-labels">
      ${replayLanes.map(([id,label])=>`<span class="flow-${id}">${label}</span>`).join('')}
    </div>
    <div class="tracks-plot" data-scale="${scale}"><div class="track-cursor"></div>
      ${replayLanes.map(([id])=>`<div class="track-line flow-${id}"></div>`).join('')}
      ${events.map(record=>`<button class="event-dot flow-${record.lane} ${record.index===selected.index?'selected':record.index>selected.index?'future':''}" data-state="${dotState(record)}" data-action="TIME_EVENT" data-index="${record.index}" title="${html(record.kind)} · ${clock(record.event.time)} UTC · ${progress(record)}" aria-label="Jump to ${html(receiptTitle(record.event,state.path))} at ${clock(record.event.time)} UTC · ${progress(record)}" ${record.index===selected.index?'aria-current="step"':''}><span aria-hidden="true">${record.index+1}</span></button>`).join('')}
      ${state.path === 'veto' ? `<span class="event-dot-unavailable" data-state="unavailable" title="Commit and effect unavailable in veto branch" aria-label="Commit and effect unavailable in veto branch">${uiIcon('close', 12)}</span>` : ''}
    </div>
    <div class="timeline-axis mono">${events.map((record,index)=>{const labeled=index===0||index===events.length-1||index===Math.floor((events.length-1)/2);return `<span class="${labeled?'timeline-axis-tick':'timeline-axis-spacer'}"${labeled?` title="${clock(record.event.time)} UTC"`:' aria-hidden="true"'}>${labeled?clock(record.event.time):''}</span>`;}).join('')}</div></div>
  </div>
  <div class="timeline-events"><div class="timeline-active flow-${selected.lane}">
    <div class="timeline-record-head"><span class="timeline-record-type">${selected.event.receipt} · ${html(selected.relation)} · ${selected.count} ${selected.event.transport?'delivery':'record'}</span>
      <button type="button" class="timeline-inspect" aria-label="Inspect current checkpoint" data-action="RECEIPT" data-index="${selected.index}">Inspect</button></div>
    <strong>${html(title)}</strong><span>${html(from)} → ${html(to)}</span>
    <span>${html(selected.fields)}</span>
    <code class="timeline-record-key">${html(selected.key)}${selected.envelope?` · Envelope ${html(selected.envelope)}`:''}</code>
    ${parent||related.length?`<div class="timeline-joins" aria-label="Related checkpoints">${parent?`<span>From ${jump(parent)}</span>`:''}${related.length?`<span>Next ${related.map(jump).join(' ')}</span>`:''}</div>`:''}
  </div>
  <details class="timeline-event-list" data-disclosure="timeline-events"><summary>All replay events · ${events.length}</summary>
    ${events.map(record=>`<button data-action="TIME_EVENT" data-index="${record.index}" ${record.index===selected.index?'aria-current="step"':''}><time>${clock(record.event.time)}</time><strong>${record.event.receipt} ${record.kind==='Admission veto'?'veto':html(record.kind)}</strong><span>${progress(record)}</span></button>`).join('')}
  </details></div></footer>`;
}

export function placeTimeline(root, time, scale = 'sequence') {
  const marks = [...root.querySelectorAll('.event-dot')];
  if (!marks.length) return;
  const current = marks.findIndex(mark=>TRACE[Number(mark.dataset.index)].time===time);
  const events = marks.map(mark => TRACE[Number(mark.dataset.index)]);
  const domain = scale === 'elapsed' ? replayClockDomain(events) : { comparable: false };
  const left = index => {
    if (domain.comparable) {
      const ms = Date.parse(events[index]?.time);
      const pct = 6 + ((ms - domain.minMs) / (domain.maxMs - domain.minMs)) * 88;
      return pct.toFixed(2) + '%';
    }
    return (100 * (index + .5) / marks.length) + '%';
  };
  const cursor = root.querySelector('.track-cursor');
  if (cursor && current >= 0) cursor.style.left = left(current);
  for (const [index, mark] of marks.entries()) mark.style.left = left(index);
  const unavailableMark = root.querySelector('.event-dot-unavailable');
  if (unavailableMark) unavailableMark.style.left = '94%';
}
