import { OPS, REGIONS, coverageSummary } from './fixtures.js';
import { html, stateBadge } from './helpers.js';

const opsIcon = (kind) => {
  const paths = {
    check: '<path d="M3.5 8.5 6.5 11.5 12.5 4.5"/>',
    circle: '<circle cx="8" cy="8" r="4.5"/>',
    'arrow-left': '<path d="M12.5 8H3.5M7 4.5 3.5 8 7 11.5"/>',
    'arrow-up-right': '<path d="M5 11 11 5M6.5 5H11v4.5"/>',
  };
  return `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[kind] || ''}</svg>`;
};

const sentenceCase = (text) => {
  const value = String(text ?? '').trim();
  if (!value) return '';
  return value.charAt(0).toUpperCase() + value.slice(1).toLowerCase();
};

export function operationsView(state) {
  const dataset = OPS[state.operationsTab];
  const current = dataset.find(x => x.id === state.selectedRecord) || dataset[0];
  const c = coverageSummary();
  return `<section class="ops-page">
    <div class="section-header"><span>Operator workspace · Peacetime assurance</span><button class="outline-button" data-action="SCREEN" data-value="cell">${opsIcon('arrow-left')} Topology atlas</button></div>
    <h1>Continuous assurance <span class="muted">/ operational state</span></h1>
    <p class="muted">Designed for peacetime verification. Sample records are modeled data, not fleet measurements.</p>
    <div class="stats-grid"><div class="stat-card"><span>Expected hosts</span><strong>${c.expected.toLocaleString()}</strong><small>Synthetic</small></div><div class="stat-card"><span>Fresh</span><strong>${c.fresh.toLocaleString()}</strong><small>Modeled</small></div><div class="stat-card"><span>Stale / unknown</span><strong>${c.stale}</strong><small>Attention</small></div><div class="stat-card"><span>Maintenance</span><strong>${c.maintenance}</strong><small>Excluded from fresh</small></div></div>
    <div class="tab-strip" role="tablist" aria-label="Assurance domain">${[['coverage','Visibility'],['drift','Policy drift'],['resources','Resources'],['crypto','Crypto trust']].map(([id,label])=>`<button role="tab" id="domain-${id}" aria-controls="assurance-records" tabindex="${state.operationsTab===id?0:-1}" aria-selected="${state.operationsTab===id}" data-action="OPERATIONS_TAB" data-id="${id}" class="${state.operationsTab===id?'selected':''}">${label}</button>`).join('')}</div>
    <div class="ops-two-col" id="assurance-records" role="tabpanel" aria-labelledby="domain-${state.operationsTab}"><div class="frame-panel"><div class="panel-top"><span class="micro">Select a sample record</span><span class="small-tag">${dataset.length} samples</span></div><div class="record-list">${dataset.map(x=>`<button class="record ${current.id===x.id?'selected':''}" data-action="RECORD" data-id="${x.id}" aria-pressed="${current.id===x.id}"><span><strong>${html(x.name)}</strong><small>${html(x.source)}</small></span><span class="${stateBadge(x.status)}">${html(sentenceCase(x.status))}</span></button>`).join('')}</div></div>
    <div class="frame-panel"><span class="micro">Record · Model limit</span><h2>${html(current.name)}</h2><div class="inspector-record"><div>Status <b>${html(sentenceCase(current.status))}</b></div><div>Source <b>${html(current.source)}</b></div><div>Origin <b>Synthetic fixture</b></div></div><p>${html(current.detail)}</p><p class="fine-print">A missing observation, unsupported sensor, or stale cache must never be rendered as a healthy security state.</p></div></div>
  </section>`;
}

export function fleetView(state) {
  const total = coverageSummary();
  const filtered = REGIONS.filter(x => !state.attentionOnly || x.stale || x.maintenance);
  return `<section class="fleet-page"><div class="section-header"><span>Fleet · Four regional groups</span><button class="outline-button" data-action="SCREEN" data-value="cell">Cell-07 · Incident ${opsIcon('arrow-up-right')}</button></div>
    <h1>Fleet assurance <span class="muted">/ ${total.expected.toLocaleString()} expected</span></h1>
    <p class="muted">Aggregates only. No attempt to draw 5,000 individual security agents on one screen.</p>
    <div class="stats-grid"><div class="stat-card"><span>Expected</span><strong>${total.expected.toLocaleString()}</strong></div><div class="stat-card"><span>Fresh</span><strong>${total.fresh.toLocaleString()}</strong></div><div class="stat-card"><span>Stale / unknown</span><strong>${total.stale}</strong></div><div class="stat-card"><span>Maintenance</span><strong>${total.maintenance}</strong></div></div>
    <div class="fleet-actions"><span class="micro">Regional topology · Synthetic</span><button data-action="SCREEN" data-value="operations" class="outline-button">Inspect assurance records</button><button data-action="ATTENTION" class="outline-button" aria-pressed="${state.attentionOnly}">${state.attentionOnly ? opsIcon('check') : opsIcon('circle')} Attention only</button></div>
    <div class="region-grid">${filtered.map(r=>`<button class="region-card" data-action="REGION" data-id="${r.id}"><span class="micro">${html(r.name)} · ${r.cells} cells</span><strong>${r.expected.toLocaleString()} nodes</strong><div class="bar-track"><i data-coverage="${100*r.fresh/r.expected}"></i></div><span>${r.fresh.toLocaleString()} fresh · ${r.stale} stale · ${r.maintenance} maint.</span><span class="region-foot">${r.detail?'Cell-07 details available':'Aggregate only'} ${opsIcon('arrow-up-right')}</span></button>`).join('')}</div>
    <div class="frame-panel"><strong>Read-model boundary</strong><p>Region samples are invented for interaction testing. Only the US East / Cell 07 synthetic scenario has explicit peer-level fixtures.</p></div>
  </section>`;
}

export function regionView(state) {
  const region = REGIONS.find(r => r.id === state.selectedRegion) ?? REGIONS[0];
  return `<section class="region-page"><div class="section-header"><span>Fleet · ${html(region.name)} · Cells</span><button class="outline-button" data-action="SCREEN" data-value="fleet">${opsIcon('arrow-left')} All regions</button></div>
  <h1>${html(region.name)} <span class="muted">/ ${region.cells} cells</span></h1><div class="stats-grid"><div class="stat-card"><span>Expected</span><strong>${region.expected}</strong></div><div class="stat-card"><span>Fresh</span><strong>${region.fresh}</strong></div><div class="stat-card"><span>Stale</span><strong>${region.stale}</strong></div><div class="stat-card"><span>Maintenance</span><strong>${region.maintenance}</strong></div></div>
  <div class="region-grid"><div class="frame-panel"><span class="micro">${region.detail?'Cell-07 · 10 hosts':'Regional aggregate'}</span><h2>${region.detail?'Inspectable neighborhood':'Detail not available'}</h2><p>${region.detail?'10 source nodes · 9 fresh · 1 stale · source-local sample on Node 03 only':'This region has aggregate sample figures but no modeled node-level topology or local events.'}</p>${region.detail?`<button class="primary-button" data-action="CELL">Enter Cell-07 ${opsIcon('arrow-up-right')}</button>`:'<span class="status-tag status-warn">No node-level fixture</span>'}</div><div class="frame-panel"><span class="micro">Regional assurance</span><h2>Unknown is not healthy</h2><p>Region totals cannot establish that every peer or sensor is attached. Drill down only where explicit detail fixtures exist.</p></div></div></section>`;
}
