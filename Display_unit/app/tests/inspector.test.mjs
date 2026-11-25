import test from 'node:test';
import assert from 'node:assert/strict';
import { FIXTURE, LINKS, NODES, TRACE } from '../src/fixtures.js';
import { inspector } from '../src/inspector.js';
import { initialState } from '../src/state.js';

function inspect(type, id, {path = 'admitted', traceStep = 8} = {}) {
  return inspector({...initialState(), screen:'cell', path, traceStep, inspectorOpen:true, selection:{type,id}});
}

test('peer links outside the replay peering and evidence views have no relay provenance', () => {
  for (const [screen,lens] of [['node','peering'],['trace','peering'],['cell','workload']]) {
    const markup=inspector({...initialState(),screen,lens,traceStep:3,inspectorOpen:true,
      selection:{type:'edge',id:'node-05:node-07'}});
    assert.match(markup,/node-05 ↔ node-07/);
    assert.match(markup,/No envelope reference for this selection/);
    assert.doesNotMatch(markup,/MODELED QUANTITY|Receiving peer/);
  }
});

function panels(markup) {
  return Object.fromEntries(['details','attributes','provenance','raw'].map(name => {
    const content = markup.match(new RegExp(`<div id="tab-${name}"[^>]*>([\\s\\S]*?)(?=<div id="tab-|</aside>)`));
    assert.ok(content, `${name} panel exists`);
    return [name, content[1]];
  }));
}

function assertNoCredentialClaims(markup) {
  const {provenance, raw} = panels(markup);
  assert.match(provenance, /Ed25519 Signer Key<\/dt><dd class="mono">Unavailable in fixture/);
  assert.match(provenance, /No verifier result in fixture/);
  assert.match(raw, /Synthetic fixture record · INC-2048/);
  assert.doesNotMatch(markup, /spiffe:\/\/|blake3:|RFC 9562|ZERO MUTATIONS|6h 17m remaining|9a4f8c2e|mTLS wire session/);
}

test('all node inspector panels agree on stale and fixture-only identity', () => {
  for (const node of NODES) {
    const markup = inspect('node', node.id);
    assertNoCredentialClaims(markup);
    const {details, attributes, provenance} = panels(markup);
    if (node.status === 'stale') assert.match(details, /STALE \/ UNKNOWN/);
    if (node.hasLocalAncestry) {
      assert.match(attributes, /miner\.elf · partial anchor \(pid=4892\)/);
    } else {
      assert.match(attributes, /Process Identity<\/dt><dd class="mono">Unavailable in fixture/);
    }
    assert.match(provenance, /No envelope reference for this selection/);
  }
});

test('all logical links distinguish modeled transport from an established session', () => {
  for (const link of LINKS) {
    const markup = inspect('edge', link.id, {traceStep:0});
    assertNoCredentialClaims(markup);
    const {details, provenance} = panels(markup);
    assert.match(details, link.status === 'unknown' ? /Authentication status is unavailable/ : /MODELED IN FIXTURE/);
    assert.match(details, /WORKLOAD SESSION <b>UNCONFIRMED/);
    assert.match(provenance, /No envelope reference for this selection/);
  }
  const relayLink = 'node-05:node-07';
  assert.match(panels(inspect('edge',relayLink,{traceStep:2})).provenance, /No envelope reference/);
  assert.match(panels(inspect('edge',relayLink,{traceStep:3})).provenance, /INC-2048\/O2 · modeled DSSE/);
});

test('admitted and veto checkpoints retain only supported evidence relationships', () => {
  for (const path of ['admitted','veto']) {
    TRACE.forEach((event,index) => {
      const markup = inspect('receipt', index, {path});
      if (path === 'veto' && event.admittedOnly) {
        assert.match(markup, /No selection/);
        assert.doesNotMatch(markup, /Raw JSON Representation/);
        return;
      }
      assertNoCredentialClaims(markup);
      const {details,provenance} = panels(markup);
      if (event.receipt === 'O2') {
        assert.ok(provenance.includes(`${FIXTURE.id}/O2 · modeled DSSE`));
        assert.ok(provenance.includes(`Original observer</dt><dd>${FIXTURE.originNode}`));
      } else assert.match(provenance, /No envelope reference for this selection/);
      if (event.transport) {
        assert.ok(provenance.includes(`Sending peer</dt><dd>${event.transport[0]}`));
        assert.ok(provenance.includes(`Receiving peer</dt><dd>${event.transport[1]}`));
        assert.match(provenance, /Transport peer identity<\/dt><dd>Unavailable in fixture/);
      }
      if (event.id === 'admission' && path === 'veto') assert.match(details, /target refused the request/);
    });
  }
  assert.match(inspect('receipt',3,{traceStep:2}), /No selection/);
});

test('inspector attributes and provenance include 5-tuple fields, availability row, and why-unavailable disclosures', () => {
  const markup = inspect('node', 'node-03');
  const { attributes, provenance } = panels(markup);
  for (const label of ['Host Boot UUID', 'Cgroup UUID', 'Pidfd Birth (ns)', 'Host PID', 'Mount Namespace', 'Why unavailable?']) {
    assert.ok(attributes.includes(label), `attributes missing ${label}`);
  }
  for (const label of ['Availability', 'Cryptographic verification', 'Why unavailable?']) {
    assert.ok(provenance.includes(label), `provenance missing ${label}`);
  }
});
