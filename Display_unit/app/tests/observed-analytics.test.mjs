import test from 'node:test';
import assert from 'node:assert/strict';
import { observedAnalytics, observedCollectorAnalytics } from '../src/observed-analytics.js';

const at = value => `2026-11-20T10:00:0${value}.000Z`;
const reading = (checkedAt, memoryBytes, cpuNanoseconds, status='sampled') => ({
  source:'lima-systemd', status, checkedAt,
  services:[{id:'kargus-obs.service',memoryBytes,cpuNanoseconds}],
});

test('overview reports independent native D07 run totals and node drill-downs', () => {
  const panel = observedAnalytics({}, {status:'offline',reason:'connection-unavailable'});
  assert.match(panel,/Fleet receipt comparison/);
  assert.match(panel,/3.793232 ms/);
  assert.match(panel,/1.793232 ms over the actuation budget/);
  assert.match(panel,/240 \/ 240 \(100\.0%\)/);
  assert.match(panel,/1,308 \/ 1,520 \(86\.1%\)/);
  assert.match(panel,/212 missing receipts · 212 routed loss · 0 kernel drops/);
  assert.match(panel,/Node 1/);
  assert.match(panel,/108 \/ 152 admitted · 44 gaps/);
  assert.match(panel,/data-action="OPEN_FLEET_CAPTURE" data-value="burst" data-id="1"/);
  assert.match(panel,/event loss is unknown in both/);
  assert.match(panel,/Target heartbeat 2 → 3; bystander 107 → 122/);
  assert.match(panel,/id="observed-collector-analytics"/);
  assert.match(panel,/No usable local service sample/);
});

test('collector accounting preserves exact values, units, and known zero', () => {
  const survey=reading(at(1),'0','9007199254740993');
  const panel=observedCollectorAnalytics({survey,readings:[survey]},survey);
  assert.match(panel,/0 B/);
  assert.match(panel,/9,007,199,254,740,993 ns/);
  assert.match(panel,/memory\.current charged bytes, not process RSS/);
  assert.match(panel,/CPUUsageNSec is cumulative CPU time, not host CPU percentage/);
  assert.match(panel,/not process RSS/);
});

test('historical chart excludes samples after the frozen selected reading', () => {
  const first=reading(at(0),'10','100');
  const selected=reading(at(1),'20','200');
  const later=reading(at(2),'999999','999999');
  const state={archive:[first,selected,later],sampleIndex:1,readings:[first,selected,later]};
  const panel=observedCollectorAnalytics(state,later);
  assert.match(panel,/Historical readings at or before the selected collector sample/);
  assert.match(panel,/10 B/);
  assert.match(panel,/20 B/);
  assert.doesNotMatch(panel,/999,999 B/);
  assert.doesNotMatch(panel,/10:00:02/);
});

test('offline, stale, unavailable, and missing measurements stay distinct', () => {
  const offline=observedCollectorAnalytics({}, {status:'offline',reason:'connection-unavailable'});
  assert.match(offline,/data-status="offline"/);
  assert.match(offline,/No usable local service sample/);

  const stale=observedCollectorAnalytics({}, {status:'stale',reason:'stale'});
  assert.match(stale,/data-status="stale"/);
  assert.match(stale,/local collector sample is stale/);

  const sample=reading(at(1),null,null);
  const missing=observedCollectorAnalytics({readings:[sample]},sample);
  assert.match(missing,/Unavailable/);
  assert.match(missing,/Unavailable/);
});

test('collector accounting accepts 64-bit MAX_UINT64 strings and rejects overflow values', () => {
  const maxU64 = '18446744073709551615';
  const overflow = '18446744073709551616';
  const valid = reading(at(1), maxU64, maxU64);
  const validPanel = observedCollectorAnalytics({ survey: valid, readings: [valid] }, valid);
  assert.match(validPanel, /18,446,744,073,709,551,615 B/);
  assert.match(validPanel, /18,446,744,073,709,551,615 ns/);

  const bad = reading(at(1), overflow, overflow);
  const badPanel = observedCollectorAnalytics({ survey: bad, readings: [bad] }, bad);
  assert.doesNotMatch(badPanel, /18,446,744,073,709,551,616/);
  assert.match(badPanel, /Unavailable/);
});
