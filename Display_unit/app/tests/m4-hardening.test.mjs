import test from 'node:test';
import assert from 'node:assert/strict';
import { CAPS, QUEUE_CAP, enforceQueueCap, getDroppedCount, resetValidator, validateEnvelope } from '../src/display-validator.js';
import { handleDisplayMessage, bindLiveSocket } from '../src/live.js';
import { meshCostView } from '../src/mesh-cost-destination.js';
import { handoffView } from '../src/handoff-destination.js';
import { initialState } from '../src/state.js';

test('display-validator enforces 64 KiB cap, special envelope types, and truncates bounded collections', () => {
  resetValidator();
  const valid = validateEnvelope({ rows: [{ id: 1 }], summaryTokens: 120 });
  assert.equal(valid.ok, true);
  assert.equal(valid.truncated, false);

  const oversized = ' '.repeat(CAPS.envelopeBytes + 1);
  const rejected = validateEnvelope(oversized);
  assert.equal(rejected.ok, false);
  assert.deepEqual(rejected.lastGood, valid.payload);

  const ooo = validateEnvelope({ type: 'out-of-order' });
  assert.equal(ooo.ok, false);
  assert.match(ooo.errors[0], /out-of-order/);

  const overBounds = validateEnvelope({
    rows: Array.from({ length: 205 }, (_, i) => i),
    nodes: Array.from({ length: 105 }, (_, i) => i),
    edges: Array.from({ length: 305 }, (_, i) => i),
    summaryTokens: 2500,
  });
  assert.equal(overBounds.ok, true);
  assert.equal(overBounds.truncated, true);
  assert.equal(overBounds.payload.rows.length, CAPS.rows);
  assert.equal(overBounds.payload.nodes.length, CAPS.nodes);
  assert.equal(overBounds.payload.edges.length, CAPS.edges);

  const overSeries = validateEnvelope({
    series: Array.from({ length: 14 }, (_, s) => ({
      id: `s-${s}`,
      points: Array.from({ length: 605 }, (_, p) => p),
    })),
  });
  assert.equal(overSeries.ok, true);
  assert.equal(overSeries.truncated, true);
  assert.equal(overSeries.payload.series.length, CAPS.seriesCount);
  assert.equal(overSeries.payload.series[0].points.length, CAPS.seriesPoints);

  const resetRes = validateEnvelope({ type: 'source_reset' });
  assert.equal(resetRes.ok, true);
  assert.equal(resetRes.sourceReset, true);
  assert.equal(resetRes.lastGood, null);
});

test('enforceQueueCap drops oldest items past QUEUE_CAP and tracks dropped count', () => {
  resetValidator();
  const queue = Array.from({ length: QUEUE_CAP + 7 }, (_, i) => i);
  const capped = enforceQueueCap(queue);
  assert.equal(capped.length, QUEUE_CAP);
  assert.equal(capped[0], 7);
  assert.equal(getDroppedCount(), 7);
});

test('bindLiveSocket wraps onmessage with validateEnvelope and emits resource-limited on invalid payload', () => {
  resetValidator();
  const applied = [];
  const notices = [];
  const fakeSocket = { onmessage: () => {} };
  bindLiveSocket(fakeSocket, (p) => applied.push(p), (n) => notices.push(n));

  fakeSocket.onmessage({ data: JSON.stringify({ type: 'out-of-order' }) });
  assert.equal(applied.length, 0);
  assert.equal(notices.length, 1);
  assert.equal(notices[0].type, 'resource-limited');

  const direct = handleDisplayMessage(JSON.stringify({ rows: [1, 2] }), (p) => applied.push(p), (n) => notices.push(n));
  assert.equal(direct.ok, true);
  assert.equal(applied.length, 1);
});

test('M3 UI gaps fixed: meshCostView includes CPU delta pp and handoffView includes #handoff-note + user_annotation + sessionExpired clearing', () => {
  const state = initialState();
  const meshHtml = meshCostView(state);
  assert.match(meshHtml, /CPU delta|percentage points|\bpp\b/i);

  const handoffHtml = handoffView(state);
  assert.match(handoffHtml, /id="handoff-note"/);
  assert.match(handoffHtml, /user_annotation/);

  const expiredHtml = handoffView({ ...state, sessionExpired: true });
  assert.match(expiredHtml, /Session expired/i);
  assert.match(expiredHtml, /data-action="HANDOFF_COPY_CSV" disabled/);
  assert.doesNotMatch(expiredHtml, /id="handoff-csv-preview"/);
});
