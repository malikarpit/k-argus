import { html } from './helpers.js';

const asList = value => (Array.isArray(value) ? value : []);
const asRecord = value => (value && typeof value === 'object' && !Array.isArray(value) ? value : {});
const shown = value => (value === null || value === undefined || value === '' ? 'Unavailable' : String(value));

function parseOffsetUs(text) {
  if (typeof text === 'number' && Number.isFinite(text)) return text;
  const raw = String(text ?? '').trim();
  const match = raw.match(/([+-]?\d+(?:\.\d+)?)\s*(ns|µs|μs|us|ms|s)\b/i);
  if (!match) return null;
  const val = Number(match[1]);
  if (!Number.isFinite(val)) return null;
  const unit = match[2].toLowerCase();
  if (unit === 'ns') return val / 1000;
  if (unit === 'ms') return val * 1000;
  if (unit === 's') return val * 1_000_000;
  return val;
}

function classifyVerdict(verdict) {
  const upper = String(verdict ?? '').toUpperCase();
  if (upper.includes('FREEZE') || upper.includes('FROZEN') || upper.includes('CONTAIN')) return 'freeze';
  if (upper.includes('ALLOW') || upper.includes('BENIGN') || upper.includes('SENSITIVE_READ')) return 'allow';
  if (upper.includes('REJECT') || upper.includes('BLOCK') || upper.includes('INTERCEPT') || upper.includes('ESCAPE') || upper.includes('ANOMAL')) return 'blocked';
  return 'other';
}

export function collectionPipelineDiagram(ring = {}, hooks = [], liveCounters = null) {
  const safeRing = asRecord(ring);
  const safeHooks = asList(hooks);
  const fillPct = safeRing.fill_watermark_pct != null ? `${shown(safeRing.fill_watermark_pct)}%` : 'Unavailable';
  const peakPct = safeRing.peak_watermark_pct != null ? `${shown(safeRing.peak_watermark_pct)}%` : 'Unavailable';
  const zeroSyscall = safeRing.zero_syscall_consume_rate_pct != null ? `${shown(safeRing.zero_syscall_consume_rate_pct)}%` : 'Unavailable';
  const epollSleep = safeRing.epoll_fallback_sleep_rate_pct != null ? `${shown(safeRing.epoll_fallback_sleep_rate_pct)}%` : 'Unavailable';
  const drops = safeRing.hardware_drops_count != null ? String(safeRing.hardware_drops_count) : 'Unavailable';
  const allocPerCore = safeRing.allocation_mb_per_core != null ? `${shown(safeRing.allocation_mb_per_core)} MiB/core` : 'Unavailable';
  const totalAlloc = safeRing.total_allocation_mb != null ? `${shown(safeRing.total_allocation_mb)} MiB` : 'Unavailable';
  const drainedSec = safeRing.events_drained_per_sec != null ? `${Number(safeRing.events_drained_per_sec).toLocaleString('en-US')} /s` : 'Unavailable';
  const batchEvents = safeRing.avg_batch_size_events != null ? `${shown(safeRing.avg_batch_size_events)} events` : 'Unavailable';

  const stages = [
    { zone: 'Zone 0', title: 'eBPF Hooks', metric: `${safeHooks.length} attached probes`, sub: 'Stack <= 512 B' },
    { zone: 'Zone 0', title: 'Per-CPU RINGBUF', metric: `${allocPerCore} (${totalAlloc})`, sub: `Fill ${fillPct} · peak ${peakPct}` },
    { zone: 'Zone 1', title: 'kargus-obs Drain', metric: 'ring_buffer__consume', sub: `${zeroSyscall} 0-syscall · ${epollSleep} epoll` },
    { zone: 'Zone 1', title: 'DSSEv1 + ReplayCache', metric: 'Ed25519 + BLAKE3', sub: `HW drops: ${drops}` },
    { zone: 'Zone 2', title: 'kargus-mesh WAL', metric: drainedSec, sub: `Batch ${batchEvents}` },
  ];

  const stageW = 164;
  const pitch = 198;
  const svgParts = stages.map((stage, idx) => {
    const x = 10 + idx * pitch;
    const y = 18;
    const h = 114;
    const arrow = idx < stages.length - 1
      ? `<line class="collect-pipeline-arrow" x1="${x + stageW + 2}" y1="${y + h / 2}" x2="${x + pitch - 8}" y2="${y + h / 2}" stroke="var(--ink)" stroke-width="1.75" marker-end="url(#collect-arrow)" />`
      : '';
    return `<g class="collect-pipeline-stage">
      <rect x="${x}" y="${y}" width="${stageW}" height="${h}" rx="7" fill="var(--well)" stroke="var(--stroke)" stroke-width="1.25" />
      <text x="${x + 12}" y="${y + 22}" font-size="10.5" font-weight="600" fill="var(--muted)">${html(stage.zone)}</text>
      <text x="${x + 12}" y="${y + 42}" font-size="12.5" font-weight="700" fill="var(--ink)">${html(stage.title)}</text>
      <line x1="${x + 12}" y1="${y + 54}" x2="${x + stageW - 12}" y2="${y + 54}" stroke="var(--hairline)" stroke-width="1" />
      <text x="${x + 12}" y="${y + 74}" font-size="11" font-weight="650" fill="var(--ink)">${html(stage.metric)}</text>
      <text x="${x + 12}" y="${y + 94}" font-size="10" fill="var(--muted)">${html(stage.sub)}</text>
    </g>${arrow}`;
  }).join('');

  const liveObj = liveCounters && typeof liveCounters === 'object' ? liveCounters : null;
  const liveMarkup = liveObj
    ? `<dl class="collect-live-strip" aria-label="Live collector counters">
        <div><dt>Live received</dt><dd class="num">${html(shown(liveObj.kernel_received_records))}</dd></div>
        <div><dt>Validated</dt><dd class="num">${html(shown(liveObj.broker_validated_records))}</dd></div>
        <div><dt>Rejected</dt><dd class="num">${html(shown(liveObj.broker_rejected_records))}</dd></div>
        <div><dt>Queue drops</dt><dd class="num">${html(shown(liveObj.broker_queue_drops))}</dd></div>
        <div><dt>Kernel drop bound</dt><dd class="num">${html(shown(liveObj.kernel_drops_lower_bound))}</dd></div>
      </dl>`
    : '<p class="collect-live-strip collect-live-unavailable">Live collector counters unavailable in this view; modeled Zone 0/1 pipeline values shown.</p>';

  return `<div class="collect-pipeline-wrap" role="region" aria-label="Zone 0 to Zone 2 telemetry collection pipeline">
    <div class="collect-pipeline-scroll" tabindex="0">
      <svg class="collect-pipeline-svg" viewBox="0 0 980 150" role="img" aria-label="Telemetry collection pipeline from eBPF hooks through ring buffer, kargus-obs, DSSE signing, and kargus-mesh WAL">
        <defs>
          <marker id="collect-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="var(--ink)" />
          </marker>
        </defs>
        ${svgParts}
      </svg>
    </div>
    <dl class="collect-pipeline-metrics">
      <div><dt>Ring fill</dt><dd class="num">${html(fillPct)}</dd></div>
      <div><dt>Zero-syscall drain</dt><dd class="num">${html(zeroSyscall)}</dd></div>
      <div><dt>Epoll fallback</dt><dd class="num">${html(epollSleep)}</dd></div>
      <div><dt>Hardware drops</dt><dd class="num">${html(drops)}</dd></div>
    </dl>
    ${liveMarkup}
  </div>`;
}

export function coreOccupancyHeatmap(ring = {}, hooks = [], state = {}) {
  const safeRing = asRecord(ring);
  const safeHooks = asList(hooks);
  const rawCores = asList(safeRing.per_core_metrics);
  const cores = rawCores.length
    ? rawCores
    : [{
      core_id: 0,
      fill_pct: safeRing.fill_watermark_pct ?? null,
      events_sec: safeRing.events_drained_per_sec ?? null,
      zero_syscall_pct: safeRing.zero_syscall_consume_rate_pct ?? null,
      drops: safeRing.hardware_drops_count ?? null,
    }];

  const requestedId = state?.collectCore != null ? String(state.collectCore) : String(cores[0].core_id);
  const activeCore = cores.find(c => String(c.core_id) === requestedId) || cores[0];
  const activeId = String(activeCore.core_id);

  const maxDrain = Math.max(1, ...cores.map(c => Number(c.events_sec) || 0));
  const rowH = 38;
  const topY = 34;
  const svgH = topY + cores.length * rowH + 10;
  const cols = [
    { label: 'Fill watermark', x: 112, w: 128 },
    { label: 'Drain rate', x: 252, w: 148 },
    { label: 'Zero-syscall', x: 412, w: 128 },
    { label: 'HW drops', x: 552, w: 112 },
  ];

  const headerSvg = cols.map(c => `<text x="${c.x + c.w / 2}" y="20" text-anchor="middle" font-size="11" font-weight="650" fill="var(--muted)">${html(c.label)}</text>`).join('');

  const rowsSvg = cores.map((core, idx) => {
    const cid = String(core.core_id);
    const y = topY + idx * rowH;
    const isSel = cid === activeId;
    const fillVal = core.fill_pct != null ? Number(core.fill_pct) : null;
    const drainVal = core.events_sec != null ? Number(core.events_sec) : null;
    const zeroVal = core.zero_syscall_pct != null ? Number(core.zero_syscall_pct) : null;
    const dropVal = core.drops != null ? Number(core.drops) : null;

    const cells = [
      { col: cols[0], text: fillVal != null ? `${fillVal}%` : 'Unavailable', intensity: fillVal != null ? Math.min(0.85, Math.max(0.12, fillVal / 30)) : 0 },
      { col: cols[1], text: drainVal != null ? `${drainVal.toLocaleString('en-US')} /s` : 'Unavailable', intensity: drainVal != null ? Math.min(0.85, Math.max(0.18, (drainVal / maxDrain) * 0.75)) : 0 },
      { col: cols[2], text: zeroVal != null ? `${zeroVal}%` : 'Unavailable', intensity: zeroVal != null ? Math.min(0.85, Math.max(0.2, zeroVal / 120)) : 0 },
      { col: cols[3], text: dropVal != null ? String(dropVal) : 'Unavailable', intensity: dropVal != null ? (dropVal > 0 ? 0.85 : 0.08) : 0 },
    ];

    const cellsMarkup = cells.map(({ col, text, intensity }) => {
      const darkText = intensity > 0.45 ? 'var(--paper)' : 'var(--ink)';
      const bgFill = intensity > 0 ? 'var(--ink)' : 'var(--well)';
      const opAttr = intensity > 0 ? ` fill-opacity="${intensity.toFixed(2)}"` : '';
      return `<rect x="${col.x}" y="${y + 4}" width="${col.w}" height="28" rx="4" fill="${bgFill}"${opAttr} stroke="${isSel ? 'var(--ink)' : 'var(--hairline)'}" stroke-width="${isSel ? '1.4' : '1'}" />
        <text x="${col.x + col.w / 2}" y="${y + 22}" text-anchor="middle" font-size="11" font-weight="650" fill="${intensity > 0 ? darkText : 'var(--muted)'}">${html(text)}</text>`;
    }).join('');

    return `<g class="collect-heatmap-row" data-core-id="${html(cid)}">
      <text x="12" y="${y + 22}" font-size="12" font-weight="${isSel ? '700' : '600'}" fill="var(--ink)">Core ${html(cid)}</text>
      ${cellsMarkup}
    </g>`;
  }).join('');

  const coreButtons = cores.map(core => {
    const cid = String(core.core_id);
    const selected = cid === activeId;
    return `<button type="button" class="outline-button collect-core-btn${selected ? ' is-selected' : ''}" data-action="COLLECT_CORE" data-id="${html(cid)}" aria-pressed="${selected}">Core ${html(cid)}</button>`;
  }).join('');

  const hookBars = safeHooks.map(hook => {
    const stackBytes = Number(hook.stack_depth_bytes);
    const maxStack = Number(hook.max_stack_bytes) || 512;
    const stackPct = Number.isFinite(stackBytes) ? Math.min(100, (stackBytes / maxStack) * 100) : 0;
    const insns = Number(hook.verifier_insns);
    const maxInsns = Number(hook.max_insns) || 1_000_000;
    const insnPct = Number.isFinite(insns) ? Math.min(100, (insns / maxInsns) * 100) : 0;
    const stackText = Number.isFinite(stackBytes) ? `${stackBytes} / ${maxStack} B (${stackPct.toFixed(1)}%)` : 'Unavailable';
    const insnText = Number.isFinite(insns) ? `${insns.toLocaleString('en-US')} / ${maxInsns.toLocaleString('en-US')} insns` : 'Unavailable';
    return `<div class="collect-hook-bar-row">
      <div class="collect-hook-label"><span class="mono">${html(hook.name)}</span><small>${html(stackText)} · ${html(insnText)}</small></div>
      <svg class="collect-hook-svg" viewBox="0 0 240 12" preserveAspectRatio="none" role="img" aria-label="${html(hook.name)} stack ${html(stackText)}">
        <rect x="0" y="2" width="240" height="8" rx="2" fill="var(--well)" stroke="var(--hairline)" stroke-width="0.75" />
        <rect x="0" y="2" width="${(240 * stackPct / 100).toFixed(1)}" height="8" rx="2" fill="var(--ink)" />
      </svg>
    </div>`;
  }).join('');

  return `<div class="collect-heatmap-wrap" role="region" aria-label="Per-core occupancy heatmap and eBPF hook stack bounds">
    <div class="collect-core-buttons" role="group" aria-label="Select CPU core">${coreButtons}</div>
    <div class="collect-heatmap-scroll" tabindex="0">
      <svg class="collect-heatmap-svg" viewBox="0 0 680 ${svgH}" role="img" aria-label="Per-core ring buffer occupancy heatmap across ${cores.length} cores">
        ${headerSvg}${rowsSvg}
      </svg>
    </div>
    <dl class="collect-core-detail" aria-label="Selected Core ${html(activeId)} telemetry">
      <div><dt>Selected core</dt><dd>Core ${html(activeId)}</dd></div>
      <div><dt>Fill watermark</dt><dd class="num">${activeCore.fill_pct != null ? `${html(shown(activeCore.fill_pct))}%` : 'Unavailable'}</dd></div>
      <div><dt>Drain throughput</dt><dd class="num">${activeCore.events_sec != null ? `${Number(activeCore.events_sec).toLocaleString('en-US')} events/s` : 'Unavailable'}</dd></div>
      <div><dt>Zero-syscall rate</dt><dd class="num">${activeCore.zero_syscall_pct != null ? `${html(shown(activeCore.zero_syscall_pct))}%` : 'Unavailable'}</dd></div>
      <div><dt>Hardware drops</dt><dd class="num">${activeCore.drops != null ? html(shown(activeCore.drops)) : 'Unavailable'}</dd></div>
      <div><dt>Per-core buffer</dt><dd class="num">${safeRing.allocation_mb_per_core != null ? `${html(shown(safeRing.allocation_mb_per_core))} MiB` : 'Unavailable'}</dd></div>
    </dl>
    ${hookBars ? `<div class="collect-hook-bars" aria-label="eBPF hook stack occupancy against 512 B verifier limit">${hookBars}</div>` : ''}
  </div>`;
}

export function temporalWaterfallView(events = [], state = {}) {
  const safeEvents = asList(events);
  const filter = ['all', 'blocked', 'allow', 'freeze'].includes(state?.syscallFilter) ? state.syscallFilter : 'all';
  const filters = [
    ['all', 'All'],
    ['blocked', 'Blocked'],
    ['allow', 'Allow'],
    ['freeze', 'Freeze'],
  ];

  const filterBar = `<div class="collect-filter-bar" role="group" aria-label="Filter syscall events by verdict">${filters.map(([id, label]) => {
    const active = filter === id;
    return `<button type="button" class="outline-button collect-filter-btn${active ? ' is-selected' : ''}" data-action="SYSCALL_FILTER" data-value="${id}" aria-pressed="${active}">${html(label)}</button>`;
  }).join('')}</div>`;

  const visibleEvents = safeEvents.filter(evt => filter === 'all' || classifyVerdict(evt.verdict) === filter);

  if (!visibleEvents.length) {
    const emptyMsg = filter === 'freeze'
      ? 'No syscall events match the freeze filter in this Zone 1 stream (cgroup freeze containment occurs downstream in Zone 3B).'
      : 'No syscall events match the selected verdict filter.';
    return `<div class="collect-waterfall-wrap" role="region" aria-label="Five-point temporal coordinate waterfall">${filterBar}<p class="collect-waterfall-empty">${html(emptyMsg)}</p></div>`;
  }

  const maxBrokerUs = 60;
  const rowsHtml = visibleEvents.map(evt => {
    const coords = asRecord(evt.temporal_coordinates);
    const toUs = parseOffsetUs(coords.t_o_formatted);
    const trUs = parseOffsetUs(coords.t_r_formatted);
    const tpUs = parseOffsetUs(coords.t_p_formatted);
    const tvUs = parseOffsetUs(coords.t_v_formatted);

    const obsUs = toUs != null ? Math.max(0, toUs) : 0;
    const normUs = toUs != null && trUs != null ? Math.max(0, trUs - toUs) : 0;
    const evidUs = trUs != null && tpUs != null ? Math.max(0, tpUs - trUs) : 0;
    const marginMs = tvUs != null && tpUs != null ? ((tvUs - tpUs) / 1000).toFixed(3) : null;

    const scale = 300 / maxBrokerUs;
    const obsW = Math.max(2, obsUs * scale);
    const normW = Math.max(2, normUs * scale);
    const evidW = Math.max(2, evidUs * scale);

    return `<article class="collect-waterfall-row" data-verdict-group="${html(classifyVerdict(evt.verdict))}">
      <div class="collect-waterfall-head">
        <strong class="mono">${html(shown(evt.id))}</strong>
        <span class="mono">${html(shown(evt.syscall))}</span>
        <span class="ana-tag">${html(shown(evt.verdict))}</span>
      </div>
      <div class="collect-waterfall-meta">
        <span>t_e <code class="mono">${html(shown(coords.t_e_formatted ?? coords.t_e_ns))}</code></span>
        <span>L_obs <code class="mono">${html(shown(coords.t_o_formatted))}</code></span>
        <span>L_norm <code class="mono">${html(shown(coords.t_r_formatted))}</code></span>
        <span>L_evid <code class="mono">${html(shown(coords.t_p_formatted))}</code></span>
        <span>t_v margin <code class="mono">${marginMs != null ? `${marginMs} ms / ${shown(coords.t_v_formatted)}` : html(shown(coords.t_v_formatted))}</code></span>
      </div>
      <svg class="collect-waterfall-svg" viewBox="0 0 320 18" preserveAspectRatio="none" role="img" aria-label="${html(shown(evt.id))} stage timing breakdown">
        <rect x="0" y="3" width="300" height="12" rx="2" fill="var(--well)" stroke="var(--hairline)" stroke-width="0.75" />
        <rect x="0" y="3" width="${obsW.toFixed(1)}" height="12" fill="var(--ink)" />
        <rect x="${obsW.toFixed(1)}" y="3" width="${normW.toFixed(1)}" height="12" fill="var(--muted)" />
        <rect x="${(obsW + normW).toFixed(1)}" y="3" width="${Math.min(300 - obsW - normW, evidW).toFixed(1)}" height="12" fill="var(--stroke)" />
        <line x1="300" y1="0" x2="300" y2="18" stroke="var(--ink)" stroke-width="1.25" />
      </svg>
    </article>`;
  }).join('');

  return `<div class="collect-waterfall-wrap" role="region" aria-label="Five-point temporal coordinate waterfall">
    ${filterBar}
    <div class="collect-waterfall-legend">
      <span>Scale: 0 to ${maxBrokerUs} µs (L_obs | L_norm | L_evid)</span>
      <span>Tick: 60 µs processing reference · t_v expiry window 10.00 ms</span>
    </div>
    <div class="collect-waterfall-list">${rowsHtml}</div>
  </div>`;
}
