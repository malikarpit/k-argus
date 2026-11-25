// Independent opaque-box oracles for K-ARGUS E2E tests.
// STRICT RULE: NEVER import anything from `app/src/`.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const APP_ROOT = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
export const HANDOVER_ROOT = resolve(APP_ROOT, '..');
export const REPO_ROOT = resolve(HANDOVER_ROOT, '..');
export const EXECUTION_ROOT = resolve(REPO_ROOT, 'docs/project-state/demo-phase-2-2026-11-02/execution');
export const DISPLAY_LAYER_ROOT = resolve(REPO_ROOT, 'docs/architecture-gap-and-evolution/display-layer');
export const DISPLAY_SCHEMA_PATH = resolve(DISPLAY_LAYER_ROOT, 'display-envelope.schema.json');
export const DISPLAY_EXAMPLE_PATH = resolve(APP_ROOT, 'fixtures/display-envelope.example.json');

// Public API contract: the 14 fixed systemd units from the K-ARGUS inspection contract.
export const SYSTEMD_UNITS = Object.freeze([
  'kargus-loader.service',
  'kargus-obs.service',
  'kargus-assess.service',
  'kargus-mesh.service',
  'kargus-auth.service',
  'kargus-pep.service',
  'kargus-demo-obs.service',
  'kargus-demo-assess.service',
  'kargus-demo-auth.service',
  'kargus-demo-pep.service',
  'kargus-demo-proof-pep.service',
  'kargus-demo-api.service',
  'kargus-demo-worker.service',
  'kargus-demo-store.service',
]);

// Public API contract: the 5 shipped UDS endpoints (ARCH-DISPLAY-013 §8.3).
export const SHIPPED_UDS_ENDPOINTS = Object.freeze([
  { id: 'observer-ingress', path: '/run/kargus-assess/obs.sock', owner: 'kargus-assess' },
  { id: 'peer-assessor-ingress', path: '/run/kargus-assess/mesh.sock', owner: 'kargus-assess' },
  { id: 'mesh-ingress', path: '/run/kargus/mesh-ingress.sock', owner: 'kargus-mesh' },
  { id: 'authority-ingress', path: '/run/kargus/kargus-auth.sock', owner: 'kargus-auth' },
  { id: 'target-pep-ingress', path: '/run/kargus/kargus-pep.sock', owner: 'kargus-pep' },
]);

export const DISPLAY_QUALITY_ENUM = Object.freeze([
  'fresh',
  'stale',
  'unknown',
  'unsupported',
  'not_configured',
  'source_disconnected',
  'export_lag',
  'resource_limited',
  'partial',
  'forbidden',
  'query_failed',
  'redacted',
]);

export const UINT64_MAX = 18446744073709551615n;

export const FORBIDDEN_FIXTURE_PATTERNS = Object.freeze([
  /RFC\s*9562/i,
  /100%\s*CRYPTOGRAPHICALLY\s*TAMPER-EVIDENT/i,
  /spiffe:\/\//i,
]);

export function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

export function buildServiceRow(id, overrides = {}) {
  return {
    id,
    load: 'not-found',
    active: null,
    sub: null,
    result: null,
    pid: null,
    restarts: null,
    memoryBytes: null,
    cpuNanoseconds: null,
    ...overrides,
  };
}

export function buildInspectionPayload(overrides = {}) {
  const { serviceOverrides = {}, ...rest } = overrides;
  const services =
    overrides.services ??
    SYSTEMD_UNITS.map((id) =>
      buildServiceRow(id, {
        load: 'loaded',
        active: 'active',
        sub: 'running',
        result: 'success',
        pid: '101',
        restarts: '0',
        memoryBytes: '8388608',
        cpuNanoseconds: '12500000',
        ...(serviceOverrides[id] || {}),
      }),
    );

  return {
    version: 1,
    source: 'lima-systemd',
    guest: 'kargus-demo',
    checkedAt: new Date().toISOString(),
    status: 'sampled',
    reason: null,
    lifecycle: 'running',
    bpfLsm: true,
    services,
    ...rest,
  };
}

export function buildDisplayEnvelope(overrides = {}) {
  const base = {
    schema_version: 1,
    mode: 'live',
    record_id: 'live:node-01:sample:001',
    source: {
      node_id: 'node-01',
      component: 'kargus-obs',
      generation: 'gen-001',
      clock_domain: 'source_boottime',
      source_time_ns: '9007199254740993',
      sampled_at: '2026-11-25T12:00:00Z',
    },
    received_at: '2026-11-25T12:00:01Z',
    availability: 'internal',
    origin: 'observed',
    quality: 'fresh',
    unavailable_reason: null,
    complete: true,
    hidden_count_decimal: '0',
    cursor: 'cur-0001',
    correlation: {
      event_ref: null,
      evidence_ref: null,
      proposal_ref: null,
      capability_ref: null,
      audit_ref: null,
      linkage_status: 'unavailable',
    },
    summary: {
      kind: 'node',
      title: 'Node 01 observer',
      status: 'fresh',
      source_label: 'node-01 / kargus-obs',
      target_label: null,
      counter_decimal: '42',
      value: null,
      unit: 'records',
    },
  };
  return {
    ...base,
    ...overrides,
    source: { ...base.source, ...(overrides.source || {}) },
    correlation:
      overrides.correlation === undefined
        ? base.correlation
        : overrides.correlation === null
          ? undefined
          : { ...base.correlation, ...overrides.correlation },
    summary: { ...base.summary, ...(overrides.summary || {}) },
  };
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function isValidRfc3339DateTime(str) {
  if (typeof str !== 'string') return false;
  const match = str.match(
    /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(\.\d{1,9})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/,
  );
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const dt = new Date(Date.UTC(year, month - 1, day));
  return dt.getUTCFullYear() === year && dt.getUTCMonth() === month - 1 && dt.getUTCDate() === day;
}

let cachedSchema = null;
export async function loadDisplaySchema() {
  if (!cachedSchema) {
    cachedSchema = JSON.parse(await readFile(DISPLAY_SCHEMA_PATH, 'utf8'));
  }
  return cachedSchema;
}

function checkPropertySchema(value, propSchema, path, errors) {
  if (!propSchema) return;
  if ('const' in propSchema && value !== propSchema.const) {
    errors.push(`${path}: expected const ${JSON.stringify(propSchema.const)}, got ${JSON.stringify(value)}`);
    return;
  }
  if (propSchema.enum && !propSchema.enum.includes(value)) {
    errors.push(`${path}: value ${JSON.stringify(value)} not in enum [${propSchema.enum.join(', ')}]`);
    return;
  }
  if (propSchema.type) {
    const allowed = Array.isArray(propSchema.type) ? propSchema.type : [propSchema.type];
    const actual =
      value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value === 'number' ? 'number' : typeof value;
    if (!allowed.includes(actual)) {
      errors.push(`${path}: expected type ${allowed.join('|')}, got ${actual}`);
      return;
    }
  }
  if (value === null) return;
  if (typeof value === 'string') {
    if (propSchema.minLength !== undefined && value.length < propSchema.minLength) {
      errors.push(`${path}: length ${value.length} < minLength ${propSchema.minLength}`);
    }
    if (propSchema.maxLength !== undefined && value.length > propSchema.maxLength) {
      errors.push(`${path}: length ${value.length} > maxLength ${propSchema.maxLength}`);
    }
    if (propSchema.pattern) {
      const re = new RegExp(propSchema.pattern);
      if (!re.test(value)) {
        errors.push(`${path}: does not match pattern ${propSchema.pattern}`);
      }
    }
    if (propSchema.format === 'date-time' && !isValidRfc3339DateTime(value)) {
      errors.push(`${path}: invalid RFC 3339 calendar date-time ${JSON.stringify(value)}`);
    }
    if (propSchema.pattern === '^[0-9]+$' && /^[0-9]+$/.test(value)) {
      const big = BigInt(value);
      if (big < 0n || big > UINT64_MAX) {
        errors.push(`${path}: decimal value ${value} exceeds uint64 max`);
      }
    }
  }
}

function checkObjectSchema(obj, objSchema, path, errors) {
  if (!isPlainObject(obj)) {
    errors.push(`${path}: expected object`);
    return;
  }
  for (const reqKey of objSchema.required || []) {
    if (!(reqKey in obj)) {
      errors.push(`${path}: missing required property '${reqKey}'`);
    }
  }
  const props = objSchema.properties || {};
  if (objSchema.additionalProperties === false) {
    for (const key of Object.keys(obj)) {
      if (!(key in props)) {
        errors.push(`${path}: unexpected additional property '${key}'`);
      }
    }
  }
  for (const [key, propSchema] of Object.entries(props)) {
    if (!(key in obj)) continue;
    const childPath = `${path}.${key}`;
    if (propSchema.type === 'object') {
      checkObjectSchema(obj[key], propSchema, childPath, errors);
    } else {
      checkPropertySchema(obj[key], propSchema, childPath, errors);
    }
  }
}

export async function validateDisplayEnvelope(envelope) {
  const schema = await loadDisplaySchema();
  const errors = [];
  checkObjectSchema(envelope, schema, '$', errors);

  if (isPlainObject(envelope) && envelope.availability === 'unavailable') {
    if (typeof envelope.unavailable_reason !== 'string' || envelope.unavailable_reason.length < 1) {
      errors.push('$.unavailable_reason: required non-empty string when availability === "unavailable"');
    }
  }

  return { valid: errors.length === 0, errors };
}

export async function checkNoHorizontalOverflow(page, expectedWidth) {
  return page.eval((width) => {
    const viewWidth = window.innerWidth;
    const scrollWidth = document.documentElement.scrollWidth;
    return {
      ok: scrollWidth <= viewWidth && (width === undefined || viewWidth === width),
      viewWidth,
      scrollWidth,
    };
  }, expectedWidth);
}

export async function checkWcagContrast(page, selectors, { minRatio = 4.5 } = {}) {
  const results = await page.eval((sels) => {
    const canvas = document.createElement('canvas');
    canvas.width = 1;
    canvas.height = 1;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    const rgba = (color) => {
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = color;
      ctx.fillRect(0, 0, 1, 1);
      return [...ctx.getImageData(0, 0, 1, 1).data];
    };
    const over = (fg, bg) => bg.map((ch, idx) => (fg[idx] * fg[3] + ch * (255 - fg[3])) / 255);
    const linear = (v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4);
    const lum = (rgb) => rgb.map(linear).reduce((sum, v, idx) => sum + v * [0.2126, 0.7152, 0.0722][idx], 0);

    return sels.map((selector) => {
      const node = document.querySelector(selector);
      if (!node) return { selector, missing: true, ratio: 0 };
      const layers = [];
      for (let el = node; el; el = el.parentElement) {
        layers.unshift(rgba(getComputedStyle(el).backgroundColor));
      }
      const bg = layers.reduce((acc, layer) => over(layer, acc), [255, 255, 255]);
      const fg = over(rgba(getComputedStyle(node).color), bg);
      const levels = [lum(bg), lum(fg)].sort((a, b) => a - b);
      const ratio = Number(((levels[1] + 0.05) / (levels[0] + 0.05)).toFixed(2));
      return { selector, missing: false, ratio };
    });
  }, selectors);

  const failed = results.filter((r) => r.missing || r.ratio < minRatio);
  return { ok: failed.length === 0, minRatio, results, failed };
}

export async function checkFocusVisibleBelowSticky(page, selector, stickySelector = '.source-context') {
  return page.eval(
    ([sel, stickySel]) => {
      const node = document.querySelector(sel);
      if (!node) return { ok: false, reason: `Missing ${sel}` };
      if (!node.checkVisibility?.({ checkVisibilityCSS: true })) {
        return { ok: false, reason: `${sel} is not visible` };
      }
      const rect = node.getBoundingClientRect();
      if (rect.top < 0 || rect.bottom > window.innerHeight || rect.left < 0 || rect.right > window.innerWidth) {
        return { ok: false, reason: `${sel} outside viewport`, rect: { top: rect.top, bottom: rect.bottom } };
      }
      const sticky = stickySel ? document.querySelector(stickySel) : null;
      const stickyRect = sticky ? sticky.getBoundingClientRect() : null;
      const stickyOverlap =
        stickyRect &&
        stickyRect.height > 0 &&
        getComputedStyle(sticky).position === 'sticky' &&
        rect.top < stickyRect.bottom - 1;
      const hit = document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
      const unobstructed = Boolean(hit && (node.contains(hit) || hit.contains(node)));
      return {
        ok: unobstructed && !stickyOverlap,
        reason: unobstructed ? (stickyOverlap ? 'obscured by sticky header' : 'ok') : 'covered by another element',
        rect: { top: rect.top, bottom: rect.bottom },
        stickyBottom: stickyRect?.bottom ?? 0,
      };
    },
    [selector, stickySelector],
  );
}

export async function measureWebVitals(page) {
  return page.eval(() => {
    return new Promise((resolvePromise) => {
      let lcpMs = 0;
      let cls = 0;
      try {
        for (const entry of performance.getEntriesByType('largest-contentful-paint') || []) {
          if (entry.startTime > lcpMs) lcpMs = entry.startTime;
        }
      } catch {
        // Fallback handled by PerformanceObserver below.
      }
      try {
        for (const entry of performance.getEntriesByType('layout-shift') || []) {
          if (!entry.hadRecentInput) cls += entry.value || 0;
        }
      } catch {
        // Fallback handled by PerformanceObserver below.
      }
      let lcpObs;
      let clsObs;
      try {
        lcpObs = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            if (entry.startTime > lcpMs) lcpMs = entry.startTime;
          }
        });
        lcpObs.observe({ type: 'largest-contentful-paint', buffered: true });
      } catch {
        // Ignore if unsupported.
      }
      try {
        clsObs = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            if (!entry.hadRecentInput) cls += entry.value || 0;
          }
        });
        clsObs.observe({ type: 'layout-shift', buffered: true });
      } catch {
        // Ignore if unsupported.
      }
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          try { lcpObs?.disconnect(); } catch {}
          try { clsObs?.disconnect(); } catch {}
          const nav = performance.getEntriesByType('navigation')?.[0];
          const fallbackLcp = lcpMs > 0 ? lcpMs : (nav ? nav.domContentLoadedEventEnd : performance.now());
          resolvePromise({ lcpMs: fallbackLcp, cls });
        });
      });
    });
  });
}

export async function measureInteractionLatency(page, fn) {
  await page.eval(() => {
    window.__kargusInpMax = 0;
    try {
      window.__kargusInpObs?.disconnect();
      window.__kargusInpObs = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          if (entry.duration > window.__kargusInpMax) window.__kargusInpMax = entry.duration;
        }
      });
      window.__kargusInpObs.observe({ type: 'event', buffered: false, durationThreshold: 0 });
    } catch {
      window.__kargusInpObs = null;
    }
  });
  const started = performance.now();
  await fn();
  const wallMs = performance.now() - started;
  const maxEventMs = await page.eval(() => {
    try { window.__kargusInpObs?.disconnect(); } catch {}
    return Number(window.__kargusInpMax || 0);
  });
  return { maxEventMs, wallMs };
}

export async function checkReducedMotion(page, selectors = ['.node-halo', '.workbench']) {
  return page.eval((sels) => {
    const matchesQuery = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const checks = sels.map((selector) => {
      const el = document.querySelector(selector);
      if (!el) return { selector, present: false, animationName: null, transitionMs: 0 };
      const cs = getComputedStyle(el);
      const parseDur = (val) => {
        if (!val || val === '0s') return 0;
        return val.endsWith('ms') ? parseFloat(val) : parseFloat(val) * 1000;
      };
      const animDur = parseDur(cs.animationDuration);
      const transDur = parseDur(cs.transitionDuration);
      return {
        selector,
        present: true,
        animationName: cs.animationName,
        animationMs: animDur,
        transitionMs: transDur,
      };
    });
    const ok =
      matchesQuery &&
      checks.every(
        (c) => !c.present || ((c.animationName === 'none' || c.animationMs <= 0.02) && c.transitionMs <= 0.02),
      );
    return { ok, matchesQuery, checks };
  }, selectors);
}

export async function checkLiveRegionStatus(page, selector, expectedSubstring) {
  const domText = await page.eval((sel) => {
    const el = document.querySelector(sel);
    if (!el) return null;
    const role = el.getAttribute('role');
    const ariaLive = el.getAttribute('aria-live');
    return { text: el.textContent.trim(), role, ariaLive };
  }, selector);

  const matchesText = (str) =>
    expectedSubstring instanceof RegExp ? expectedSubstring.test(str) : str.includes(String(expectedSubstring));

  const ax = await page.getAXTree();
  const nodes = ax?.nodes || [];
  const byId = new Map(nodes.map((n) => [n.nodeId, n]));
  const collectAxText = (nodeId, visited = new Set()) => {
    if (!nodeId || visited.has(nodeId)) return '';
    visited.add(nodeId);
    const n = byId.get(nodeId);
    if (!n) return '';
    const own = String(n.name?.value || '');
    const children = (n.childIds || []).map((cid) => collectAxText(cid, visited)).filter(Boolean);
    return [own, ...children].filter(Boolean).join(' ');
  };
  const axMatch = nodes.some(
    (node) => node.role?.value === 'status' && matchesText(collectAxText(node.nodeId)),
  );
  const domOk = Boolean(
    domText &&
      (domText.role === 'status' || domText.ariaLive === 'polite') &&
      matchesText(domText.text),
  );
  return { ok: domOk && axMatch, domOk, domText, axMatch };
}

export async function loadPinnedArtifacts() {
  const readJson = async (p) => JSON.parse(await readFile(p, 'utf8'));
  const readBuf = async (p) => readFile(p);

  const d06Dir = resolve(EXECUTION_ROOT, 'D06-M3/coordinator-closeout-1');
  const d07Dir = resolve(EXECUTION_ROOT, 'D07-M3/coordinator-closeout-1');
  const d12Dir = resolve(EXECUTION_ROOT, 'D12-M2');
  const d17Dir = resolve(EXECUTION_ROOT, 'D17-M1/coordinator-final-live-closeout-1');
  const d25Dir = resolve(EXECUTION_ROOT, 'D25-M1');
  const d26Dir = resolve(EXECUTION_ROOT, 'D26-M1');

  const [
    d06VerifierBuf,
    d06Acceptance,
    d07VerifierBuf,
    d12ReportBuf,
    d12Acceptance,
    d17ReportBuf,
    d25ReportBuf,
    d26PacketBuf,
    d26ManifestBuf,
    d26Acceptance,
    arm64Buf,
    schema,
    example,
    retainedTotals,
    observations,
  ] = await Promise.all([
    readBuf(resolve(d06Dir, 'independent-verification.json')),
    readJson(resolve(d06Dir, 'acceptance-receipt.json')),
    readBuf(resolve(d07Dir, 'independent-verification.json')),
    readBuf(resolve(d12Dir, 'native-projection-verification-3/report.json')),
    readJson(resolve(d12Dir, 'coordinator-closeout-1/acceptance-receipt.json')),
    readBuf(resolve(d17Dir, 'distinct-final-source-bytes-join.json')),
    readBuf(resolve(d25Dir, 'live-verification-1/coordinator-distinct-result.json')),
    readBuf(resolve(d26Dir, 'native-export-1/packet/packet.json')),
    readBuf(resolve(d26Dir, 'native-export-1/packet/manifest.json')),
    readJson(resolve(d26Dir, 'coordinator-closeout-1/acceptance-receipt.json')),
    readBuf(resolve(DISPLAY_LAYER_ROOT, 'verification/2026-11-22-arm64-cross-kernel-custody.json')),
    readJson(DISPLAY_SCHEMA_PATH),
    readJson(DISPLAY_EXAMPLE_PATH),
    readJson(resolve(DISPLAY_LAYER_ROOT, 'verification/2026-11-24-external-display-audit/retained-totals.json')),
    readJson(resolve(DISPLAY_LAYER_ROOT, 'verification/2026-11-24-external-display-audit/observations.json')),
  ]);

  return {
    d06: {
      data: JSON.parse(d06VerifierBuf.toString('utf8')),
      sha256: sha256Hex(d06VerifierBuf),
      acceptance: d06Acceptance,
    },
    d07: {
      data: JSON.parse(d07VerifierBuf.toString('utf8')),
      sha256: sha256Hex(d07VerifierBuf),
    },
    d12: {
      data: JSON.parse(d12ReportBuf.toString('utf8')),
      sha256: sha256Hex(d12ReportBuf),
      acceptance: d12Acceptance,
    },
    d17: {
      data: JSON.parse(d17ReportBuf.toString('utf8')),
      sha256: sha256Hex(d17ReportBuf),
    },
    d25: {
      data: JSON.parse(d25ReportBuf.toString('utf8')),
      sha256: sha256Hex(d25ReportBuf),
    },
    d26: {
      packet: JSON.parse(d26PacketBuf.toString('utf8')),
      packetBytes: d26PacketBuf.length,
      packetSha256: sha256Hex(d26PacketBuf),
      manifest: JSON.parse(d26ManifestBuf.toString('utf8')),
      manifestSha256: sha256Hex(d26ManifestBuf),
      acceptance: d26Acceptance,
    },
    arm64: {
      data: JSON.parse(arm64Buf.toString('utf8')),
      sha256: sha256Hex(arm64Buf),
    },
    schema,
    example,
    retainedTotals,
    observations,
  };
}

export function assertNoForbiddenPatterns(text, patterns = FORBIDDEN_FIXTURE_PATTERNS, label = 'DOM/output') {
  for (const pattern of patterns) {
    assert.doesNotMatch(String(text), pattern, `${label} matched forbidden pattern ${pattern}`);
  }
}

export function assertNoRawSecrets(text, label = 'export/DOM') {
  const secretPatterns = [
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    /\bboot_sha256\b/,
    /\braw_archive_sha256\b/,
    /\bgap_event_ids\b/,
  ];
  for (const pat of secretPatterns) {
    assert.doesNotMatch(String(text), pat, `${label} leaked forbidden raw field/secret ${pat}`);
  }
}

export function parseCsvRows(csvText) {
  const cleaned = csvText.startsWith('\uFEFF') ? csvText.slice(1) : csvText;
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (inQuotes) {
      if (ch === '"' && cleaned[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && cleaned[i + 1] === '\n') i++;
      row.push(cell);
      if (row.length > 1 || row[0] !== '') rows.push(row);
      row = [];
      cell = '';
    } else {
      cell += ch;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  return rows;
}

export function assertCsvFormulaSafe(csvText) {
  const rows = parseCsvRows(csvText);
  assert.ok(rows.length >= 1, 'CSV must contain at least a header row');
  const unsafeLead = /^[=+\-@\t\r]/;
  for (let r = 0; r < rows.length; r++) {
    for (let c = 0; c < rows[r].length; c++) {
      const val = rows[r][c];
      const stripped = val.replace(/^\uFEFF/, '');
      assert.ok(
        !unsafeLead.test(stripped),
        `CSV cell [${r},${c}] starts with unescaped formula trigger: ${JSON.stringify(val)}`,
      );
    }
  }
  return rows;
}

export function runCommand(cmd, args = [], { cwd = REPO_ROOT, env = {}, timeoutMs = 60000 } = {}) {
  return new Promise((resolvePromise) => {
    execFile(
      cmd,
      args,
      { cwd, env: { ...process.env, ...env }, timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 },
      (error, stdout, stderr) => {
        const code = error ? (typeof error.code === 'number' ? error.code : 1) : 0;
        resolvePromise({ code, stdout: String(stdout || ''), stderr: String(stderr || '') });
      },
    );
  });
}
