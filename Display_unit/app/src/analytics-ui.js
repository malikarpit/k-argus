import { html, kargusMeter } from './helpers.js';

const NUMERIC_CELL_RE = /^[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?:\s*(?:%|ms|µs|μs|ns|B|kB|KB|MB|MiB|GB|Gbit\/s|Mbit\/s|events\/s|evt\/s|\/s|\/ sec|G \/ sec|CPI|drops(?:\s*\(modeled\))?|instructions|bytes))?(?:\s*\/\s*[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?:\s*(?:B|MB|instructions|bytes))?(?:\s*max)?)?(?:\s*\((?:Passed|[\d.]+%)\))?$/i;
const MONO_CELL_RE = /^(?:bpf_lsm_|kargus_|dsse-|cap-|thaw-|cont-|evt-|spiffe:\/\/|cgroup:|xdp_map:|nic:|\/sys\/|https?:\/\/|\d{2}:\d{2}:\d{2}\.\d)/;

function isNumericColumn(rows, colIndex) {
  let sawNumeric = false;
  for (const row of rows) {
    const raw = row[colIndex];
    if (raw === null || raw === undefined) continue;
    const text = String(raw).trim();
    if (!text || text === 'Unavailable' || text === 'Unavailable in fixture') continue;
    if (!NUMERIC_CELL_RE.test(text)) return false;
    sawNumeric = true;
  }
  return sawNumeric;
}

function isMonoCell(raw) {
  if (raw === null || raw === undefined) return false;
  return MONO_CELL_RE.test(String(raw).trim());
}

export function analyticPanel(title, body, subtitle = '') {
  return `<section class="ana-panel"><header><h3>${html(title)}</h3>${subtitle ? `<p>${html(subtitle)}</p>` : ''}</header>${body}</section>`;
}

export function metricCards(items) {
  return `<dl class="ana-cards">${items.map(([label,value,note]) => `<div><dt>${html(label)}</dt><dd>${html(value)}</dd><small>${html(note)}</small></div>`).join('')}</dl>`;
}

export function analyticTable(caption, headers, rows, options = {}) {
  const numericSet = options.numericCols
    ? new Set(options.numericCols)
    : options.autoNumeric === false
      ? new Set()
      : new Set(headers.map((_, idx) => (isNumericColumn(rows, idx) ? idx : -1)).filter(idx => idx >= 0));
  const monoSet = options.monoCols ? new Set(options.monoCols) : null;
  const skipTdClass = Boolean(options.skipTdClass);

  const headHtml = headers.map((label, idx) => {
    const cls = numericSet.has(idx) ? ' class="num"' : '';
    return `<th scope="col"${cls}>${html(label)}</th>`;
  }).join('');

  const bodyHtml = rows.map(cells => {
    const firstMono = monoSet ? monoSet.has(0) : isMonoCell(cells[0]);
    const firstAttr = numericSet.has(0) ? ' class="num"' : '';
    const firstContent = firstMono ? `<span class="mono">${html(cells[0])}</span>` : html(cells[0]);
    const restHtml = cells.slice(1).map((cell, offset) => {
      const colIdx = offset + 1;
      if (skipTdClass) return `<td>${html(cell)}</td>`;
      const cls = [
        numericSet.has(colIdx) ? 'num' : '',
        (monoSet ? monoSet.has(colIdx) : isMonoCell(cell)) ? 'mono' : '',
      ].filter(Boolean).join(' ');
      return `<td${cls ? ` class="${cls}"` : ''}>${html(cell)}</td>`;
    }).join('');
    return `<tr><th scope="row"${firstAttr}>${firstContent}</th>${restHtml}</tr>`;
  }).join('');

  return `<div class="ana-scroll" role="region" aria-label="${html(caption)}" tabindex="0"><table class="ana-table"><caption class="sr-only">${html(caption)}</caption><thead><tr>${headHtml}</tr></thead><tbody>${bodyHtml}</tbody></table></div>`;
}

export function analyticFacts(items) {
  return `<dl class="ana-facts">${items.map(([label,value]) => `<div><dt>${html(label)}</dt><dd${isMonoCell(value) ? ' class="mono"' : ''}>${html(value)}</dd></div>`).join('')}</dl>`;
}

export function analyticBars(title, items, unit) {
  const maximum = Math.max(1, ...items.map(([,value]) => value));
  return `<figure class="ana-bars"><figcaption>${html(title)}</figcaption>${items.map(([label,value]) => `<div><span>${html(label)}</span>${kargusMeter({ value: Number(value), max: maximum, label, variant: 'bars' })}<b class="num">${html(value)} ${html(unit)}</b></div>`).join('')}</figure>`;
}

export function analyticDetails(title, body) {
  return `<details class="ana-details"><summary>${html(title)}</summary>${body}</details>`;
}
