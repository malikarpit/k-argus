// display-validator.js — Display envelope validator & bounds enforcer
// Caps: 64 KiB envelope, 200 rows, 100 nodes, 300 edges, 2000 summary tokens, 12 series × 600 points each

export const CAPS = {
  envelopeBytes: 64 * 1024,
  rows: 200,
  nodes: 100,
  edges: 300,
  summaryTokens: 2000,
  seriesCount: 12,
  seriesPoints: 600,
};

const utf8Encoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;

function utf8ByteLength(str) {
  if (utf8Encoder) return utf8Encoder.encode(str).length;
  return str.length;
}

let _lastGood = null;
let _droppedCount = 0;

export function validateEnvelope(raw) {
  const errors = [];
  let truncated = false;

  // Size check (exact UTF-8 byte length)
  let serialized;
  try {
    serialized = typeof raw === 'string' ? raw : JSON.stringify(raw);
  } catch (e) {
    errors.push(`serialize error: ${e.message}`);
    return { ok: false, payload: null, errors, truncated: false, lastGood: _lastGood };
  }
  if (typeof serialized !== 'string') {
    errors.push('invalid envelope input');
    return { ok: false, payload: null, errors, truncated: false, lastGood: _lastGood };
  }
  const bytes = utf8ByteLength(serialized);
  if (bytes > CAPS.envelopeBytes) {
    errors.push(`envelope ${bytes}B exceeds ${CAPS.envelopeBytes}B cap`);
    return { ok: false, payload: null, errors, truncated: false, lastGood: _lastGood };
  }

  let parsed;
  try {
    parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
  } catch (e) {
    errors.push(`parse error: ${e.message}`);
    return { ok: false, payload: null, errors, truncated: false, lastGood: _lastGood };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    errors.push('envelope must be a non-null JSON object');
    return { ok: false, payload: null, errors, truncated: false, lastGood: _lastGood };
  }

  const payload = { ...parsed };

  // Handle special envelope types
  if (payload.type === 'resource-limited') {
    return { ok: true, payload, errors: [], truncated: false, lastGood: _lastGood, resourceLimited: true };
  }
  if (payload.type === 'out-of-order') {
    return { ok: false, payload: null, errors: ['out-of-order sequence'], truncated: false, lastGood: _lastGood };
  }
  if (payload.type === 'source_reset' || payload.reason === 'source_reset') {
    _lastGood = null;
    return { ok: true, payload, errors: [], truncated: false, lastGood: null, sourceReset: true };
  }

  // Schema-level fail-closed check when display-envelope availability is declared
  if (payload.availability === 'unavailable' && (typeof payload.unavailable_reason !== 'string' || !payload.unavailable_reason.trim())) {
    errors.push('unavailable envelope missing unavailable_reason');
    return { ok: false, payload: null, errors, truncated: false, lastGood: _lastGood };
  }

  // Bounds enforcement with truncation
  if (Array.isArray(payload.rows) && payload.rows.length > CAPS.rows) {
    payload.rows = payload.rows.slice(0, CAPS.rows);
    truncated = true;
    errors.push(`rows truncated to ${CAPS.rows}`);
  }
  if (Array.isArray(payload.items) && payload.items.length > CAPS.rows) {
    payload.items = payload.items.slice(0, CAPS.rows);
    truncated = true;
    errors.push(`items truncated to ${CAPS.rows}`);
  }
  if (Array.isArray(payload.nodes) && payload.nodes.length > CAPS.nodes) {
    payload.nodes = payload.nodes.slice(0, CAPS.nodes);
    truncated = true;
    errors.push(`nodes truncated to ${CAPS.nodes}`);
  }
  if (Array.isArray(payload.edges) && payload.edges.length > CAPS.edges) {
    payload.edges = payload.edges.slice(0, CAPS.edges);
    truncated = true;
    errors.push(`edges truncated to ${CAPS.edges}`);
  }
  if (typeof payload.summaryTokens === 'number' && payload.summaryTokens > CAPS.summaryTokens) {
    truncated = true;
    errors.push(`summaryTokens ${payload.summaryTokens} exceeds cap ${CAPS.summaryTokens}`);
  }
  if (Array.isArray(payload.series)) {
    if (payload.series.length > CAPS.seriesCount) {
      payload.series = payload.series.slice(0, CAPS.seriesCount);
      truncated = true;
      errors.push(`series truncated to ${CAPS.seriesCount}`);
    }
    payload.series = payload.series.map(s => {
      if (s && Array.isArray(s.points) && s.points.length > CAPS.seriesPoints) {
        truncated = true;
        errors.push(`series points truncated to ${CAPS.seriesPoints}`);
        return { ...s, points: s.points.slice(0, CAPS.seriesPoints) };
      }
      return s;
    });
  }

  _lastGood = payload;
  return {
    ok: true,
    payload,
    errors,
    truncated,
    lastGood: _lastGood,
    ...(payload.quality === 'resource_limited' ? { resourceLimited: true } : {}),
  };
}

export function getDroppedCount() { return _droppedCount; }
export function resetValidator() { _lastGood = null; _droppedCount = 0; }

// Queue cap: drop oldest when queue exceeds this many pending envelopes
export const QUEUE_CAP = 50;
export function enforceQueueCap(queue) {
  if (Array.isArray(queue) && queue.length > QUEUE_CAP) {
    const dropped = queue.length - QUEUE_CAP;
    _droppedCount += dropped;
    return queue.slice(dropped);
  }
  return queue;
}
