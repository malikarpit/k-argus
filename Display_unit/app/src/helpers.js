/** UI-only helpers. Never infer positive security state from absent or stale records. */
export const html = (value) => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
export const pad2 = value => {
  const s = String(value);
  return s.length < 2 ? '0' + s : s;
};
export function clock(time) { return time?.slice(11, 19) ?? '--'; }
export function classNames(...xs) { return xs.filter(Boolean).join(' '); }
export function stateBadge(status) {
  const good=['fresh','observed','committed','verified','admitted'];
  const bad=['veto','denied','disconnected','unknown','stale'];
  return classNames('status-tag',good.some(x=>String(status).toLowerCase().includes(x))?'status-good':'',bad.some(x=>String(status).toLowerCase().includes(x))?'status-warn':'');
}
export const getById = (xs, id) => xs.find(x=>x.id===id);

/**
 * Truncates long cryptographic digests with a middle ellipsis while keeping prefix and suffix identifiable.
 * @param {string} hash
 * @param {number} [head=8]
 * @param {number} [tail=6]
 * @returns {string}
 */
export function truncateHash(hash, head = 8, tail = 6) {
  if (!hash) return 'Unavailable';
  const str = String(hash);
  if (str.length <= head + tail + 3) return str;
  return `${str.slice(0, head)}…${str.slice(-tail)}`;
}

/**
 * Renders a middle-truncated digest paired with a 1-click Copy button wired to main.js COPY_SHA.
 * @param {string} hash
 * @param {{head?: number, tail?: number, label?: string, prefix?: string}} [opts]
 * @returns {string}
 */
export function copyHashMarkup(hash, { head = 8, tail = 6, label = 'SHA-256 digest', prefix = '' } = {}) {
  const full = String(hash ?? '');
  if (!full) return '<span class="muted">Unavailable</span>';
  const short = truncateHash(full, head, tail);
  return `<span class="kg-hash-cell"><code class="mono" title="${html(full)}">${html(prefix)}${html(short)}</code><button type="button" class="outline-button kg-copy-chip" data-action="COPY_SHA" data-copy-value="${html(full)}" aria-label="Copy ${html(label)}"><span class="copy-btn-stack"><span class="copy-btn-default">Copy</span><span class="copy-btn-done" aria-hidden="true">Copied</span></span></button></span>`;
}

/**
 * Renders a compact inline SVG right-chevron cue for linked rows.
 * @returns {string}
 */
export function rowChevronSvg() {
  return '<svg class="kg-row-chevron" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 3.5l4.5 4.5L6 12.5"/></svg>';
}

/**
 * Renders an expandable Verification & spec refs disclosure to keep headlines free of raw internal IDs.
 * @param {Array<[string, string]>} refs
 * @param {string} [summary='Verification & spec refs']
 * @returns {string}
 */
export function specRefsDetails(refs, summary = 'Verification & spec refs') {
  if (!Array.isArray(refs) || !refs.length) return '';
  return `<details class="recorded-source disclosure kg-spec-refs"><summary>${html(summary)}</summary><dl class="perspective-facts">${refs.map(([key, val]) => `<div><dt>${html(key)}</dt><dd class="mono">${html(val)}</dd></div>`).join('')}</dl></details>`;
}

function renderKargusMeterMarkup({ value = 0, max = 100, variant = 'telemetry', showPercent = true, budget = null, budgetLabel = '' } = {}) {
  const safeMax = Number(max) > 0 ? Number(max) : 100;
  const safeVal = Math.max(0, Number(value) || 0);
  const pct = Math.max(0, Math.min(100, (safeVal / safeMax) * 100));
  const segCount = variant === 'bars' || variant === 'strip' ? 12 : 16;
  const hasBudget = budget !== null && budget !== '' && Number.isFinite(Number(budget));
  const budgetPct = hasBudget ? Math.max(0, Math.min(100, (Number(budget) / safeMax) * 100)) : null;
  const budgetIdx = budgetPct !== null ? Math.max(0, Math.min(segCount - 1, Math.round((budgetPct / 100) * (segCount - 1)))) : -1;
  const overBudget = hasBudget && safeVal > Number(budget);
  const segs = Array.from({ length: segCount }, (_, i) => {
    const step = 100 / segCount;
    const prev = i * step;
    const next = (i + 1) * step;
    const state = pct >= next - 0.5 ? 'is-filled' : pct > prev + 0.5 ? 'is-partial' : 'is-empty';
    const isTick = i === budgetIdx;
    const tickCls = isTick ? ' is-budget-tick' : '';
    const tickAttr = isTick ? ` data-budget-tick="true" title="${html(budgetLabel || `Budget threshold (${budget})`)}"` : '';
    return `<span class="kg-seg ${state}${tickCls}"${tickAttr}></span>`;
  }).join('');
  const ring = variant === 'telemetry'
    ? `<span class="kg-ring" aria-hidden="true"><svg viewBox="0 0 36 36" class="kg-ring-svg"><circle class="kg-ring-bg" cx="18" cy="18" r="14" pathLength="100"></circle><circle class="kg-ring-fg" cx="18" cy="18" r="14" pathLength="100" stroke-dasharray="${pct.toFixed(1)} 100"></circle></svg></span>`
    : '';
  const pctBadge = showPercent ? `<span class="kg-meter-pct" aria-hidden="true">${pct.toFixed(1)}%</span>` : '';
  const budgetTag = budgetLabel ? `<span class="kg-meter-budget${overBudget ? ' is-over' : ''}">${html(budgetLabel)}</span>` : '';
  return `${ring}<span class="kg-seg-rail" aria-hidden="true">${segs}</span>${pctBadge}${budgetTag}`;
}

export function kargusMeter({ value = 0, max = 100, label = '', id = '', className = '', variant = 'telemetry', showPercent = false, budget = null, budgetLabel = '' } = {}) {
  const safeMax = Number(max) > 0 ? Number(max) : 100;
  const safeVal = Math.max(0, Number(value) || 0);
  const idAttr = id ? ` id="${html(id)}"` : '';
  const cls = classNames('kg-progress-widget', `kg-variant-${variant}`, className);
  const labelAttr = label ? ` aria-label="${html(label)}"` : '';
  const percentAttr = showPercent ? ' data-show-percent="true"' : '';
  const hasBudget = budget !== null && budget !== '' && Number.isFinite(Number(budget));
  const budgetAttr = hasBudget ? ` data-budget="${html(budget)}" data-over-budget="${safeVal > Number(budget) ? 'true' : 'false'}"` : '';
  const budgetLabelAttr = budgetLabel ? ` data-budget-label="${html(budgetLabel)}"` : '';
  return `<kargus-progress${idAttr} class="${html(cls)}" role="meter" aria-valuemin="0" aria-valuemax="${html(safeMax)}" aria-valuenow="${html(safeVal)}"${labelAttr} value="${html(safeVal)}" max="${html(safeMax)}" variant="${html(variant)}"${percentAttr}${budgetAttr}${budgetLabelAttr}>${renderKargusMeterMarkup({ value: safeVal, max: safeMax, variant, showPercent, budget, budgetLabel })}</kargus-progress>`;
}

export function registerKargusComponents() {
  if (typeof customElements === 'undefined' || customElements.get('kargus-progress')) return;
  class KargusProgressElement extends HTMLElement {
    static get observedAttributes() { return ['value', 'max', 'variant', 'data-show-percent', 'data-budget', 'data-budget-label']; }
    connectedCallback() { this._sync(); }
    attributeChangedCallback() { if (this.isConnected) this._sync(); }
    get value() { return Number(this.getAttribute('value') ?? 0); }
    set value(v) { this.setAttribute('value', String(v)); }
    get max() { return Number(this.getAttribute('max') ?? 100); }
    set max(v) { this.setAttribute('max', String(v)); }
    _sync() {
      const value = this.getAttribute('value');
      const max = this.getAttribute('max');
      const variant = this.getAttribute('variant') || 'telemetry';
      const showPercent = this.getAttribute('data-show-percent') === 'true';
      const budget = this.getAttribute('data-budget');
      const budgetLabel = this.getAttribute('data-budget-label') || '';
      this.setAttribute('role', 'meter');
      this.setAttribute('aria-valuemin', '0');
      this.setAttribute('aria-valuemax', String(Number(max) > 0 ? Number(max) : 100));
      this.setAttribute('aria-valuenow', String(Math.max(0, Number(value) || 0)));
      if (!this.querySelector('.kg-seg-rail')) {
        this.innerHTML = renderKargusMeterMarkup({ value, max, variant, showPercent, budget, budgetLabel });
      }
    }
  }
  customElements.define('kargus-progress', KargusProgressElement);
}
