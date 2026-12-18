import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { buildAnalytics } from '../scripts/prepare-analytics.mjs';
import { ANALYTICS_FIXTURE as data } from '../src/analytics-data.js';
import { analyticsLenses, analyticsWorkspace, analyticMilestone } from '../src/analytics.js';
import { operatorRoute, readOperatorRoute } from '../src/routes.js';

const sourceUrl = new URL('../../../docs/architecture-gap-and-evolution/display-layer/prototype/production-data.json', import.meta.url);
const hasPrototypeArchive = existsSync(sourceUrl);
const source = hasPrototypeArchive ? JSON.parse(await readFile(sourceUrl)) : null;

test('offline projection reproduces the prototype measurements and excludes raw material', { skip: !hasPrototypeArchive && 'internal prototype archive omitted from public export' }, async () => {
  const module = await readFile(new URL('../src/analytics-data.js',import.meta.url),'utf8');
  assert.equal(await buildAnalytics(),module);
  function compare(part, original) {
    if (part !== null && typeof part === 'object') {
      for (const [key,value] of Object.entries(part)) {
        assert.doesNotMatch(key,/^(nonce|token_id|signature|signed_hash|subject_hash|yaml_content|websocket_endpoint|details|capability_token_ref|signed_envelope)$/);
        compare(value,original[key]);
      }
    } else assert.equal(part, original);
  }
  for (const key of Object.keys(source)) compare(data[key],source[key]);
  assert.deepEqual(data.resourceSamples.cpu,[.22,.24,.25,.23,.26,.28,.27,.28,.29,.28]);
  assert.deepEqual(data.resourceSamples.rss,[21.5,22,22.8,23.1,23.8,24.2,24.5,24.8,24.8,24.8]);
});

test('analytical routes resolve and expose the source with no actuation controls',()=>{
  assert.equal(analyticsLenses.length,7);
  for (const [lens] of analyticsLenses) {
    const hash='#/analytics/'+lens;
    const route=readOperatorRoute(hash);
    assert.equal(operatorRoute(route),hash);
    const markup=analyticsWorkspace(route);
    assert.match(markup,/Analytical Model/);
    assert.doesNotMatch(markup,/undefined|NaN|<form\b|data-action="(?:THAW|FREEZE|AUTHORIZE)"/);
  }
  for (const hash of ['#/analytics/missing','#/analytics/health/extra','#/analytics//']) assert.equal(readOperatorRoute(hash),null);
  assert.equal(readOperatorRoute('#/analytics').analyticsLens,'live');
});

test('health separates reported end-to-end timing and the sum of stage durations', { skip: !hasPrototypeArchive && 'internal prototype archive omitted from public export' }, ()=>{
  const markup=analyticsWorkspace({analyticsLens:'health'});
  assert.match(markup,/6\.98 ms/);
  assert.match(markup,/7\.0141 ms/);
  assert.match(markup,/3,850 µs/);
  assert.equal((markup.match(/<polyline /g) ?? []).length,2);
  assert.ok(analyticMilestone(7).includes(source.FORENSIC_TIMELINE.milestones[7].timestamp_utc));
  assert.equal(analyticMilestone(8),'');
});

test('node scope includes both incoming and outgoing peer measurements', { skip: !hasPrototypeArchive && 'internal prototype archive omitted from public export' }, ()=>{
  const fleet=source.FLEET_TOPOLOGY;
  for (const n of fleet.cell_07.nodes) {
    const markup=analyticsWorkspace({analyticsLens:'fleet',analyticsNode:n.id});
    const table = markup.split('<caption class="sr-only">Directed links ·')[1].split('</tbody>')[0];
    const links=fleet.peer_link_matrix.filter(l=>l.source===n.id||l.target===n.id);
    assert.equal((table.match(/<th scope="row">/g)??[]).length,links.length);
    for(const l of links) assert.ok(table.includes(l.source+' → '+l.target));
  }
});

test('interactive kernel, policy, and admission visuals respond to state filters cleanly',()=>{
  const kernelMarkup=analyticsWorkspace({analyticsLens:'kernel',collectCore:'2',syscallFilter:'blocked'});
  assert.match(kernelMarkup,/collect-pipeline-wrap/);
  assert.match(kernelMarkup,/Selected Core 2 telemetry/);
  assert.doesNotMatch(kernelMarkup,/undefined|NaN|<form\b|data-action="(?:THAW|FREEZE|AUTHORIZE)"/);

  const freezeMarkup=analyticsWorkspace({analyticsLens:'kernel',collectCore:'0',syscallFilter:'freeze'});
  assert.match(freezeMarkup,/No syscall events match the freeze filter in this Zone 1 stream/);
  assert.doesNotMatch(freezeMarkup,/undefined|NaN/);

  const policyMarkup=analyticsWorkspace({analyticsLens:'policy',policyStatusFilter:'drifted',policyCell:'nic-eth0:node-03',policySimMode:'dry-run'});
  assert.match(policyMarkup,/policy-matrix-panel/);
  assert.match(policyMarkup,/Zero mutation/);
  assert.match(policyMarkup,/policy-matrix-cell[^"]*is-selected|data-id="nic-eth0:node-03"[^>]*data-selected="true"/);
  assert.doesNotMatch(policyMarkup,/undefined|NaN|<form\b|data-action="(?:THAW|FREEZE|AUTHORIZE)"/);

  const vetoMarkup=analyticsWorkspace({analyticsLens:'admission',enforceOutcome:'veto',enforceTrack:'nginx-ingress'});
  assert.match(vetoMarkup,/Phi_5 RejectedClockUncertain/);
  assert.match(vetoMarkup,/VETO \(SAFE_HOLD\)/);
  assert.match(vetoMarkup,/SKIPPED/);
  assert.match(vetoMarkup,/data-selected-track="nginx-ingress"/);
  assert.doesNotMatch(vetoMarkup,/undefined|NaN|<form\b|data-action="(?:THAW|FREEZE|AUTHORIZE)"/);
});
