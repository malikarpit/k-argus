import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [driver, input] = process.argv.slice(2);
const { Browser } = await import(pathToFileURL(resolve(driver)));
const base = input.startsWith('http://127.0.0.1:') ? input : pathToFileURL(resolve(input)).href;
const browser = await Browser.launch();
let checks = 0;
const check = (condition, note) => { assert.ok(condition, note); checks++; };

try {
  const page = await browser.newPage({width:1440,height:900,reducedMotion:true});
  const exceptions = [];
  browser.on(page.sessionId, 'Runtime.exceptionThrown', event => exceptions.push(event.exceptionDetails.text));
  await page.send('Runtime.enable');
  const click = selector => page.eval(s => {
    const control = document.querySelector(s);
    if (!control) throw Error(`Missing ${s}`);
    control.dispatchEvent(new MouseEvent('click', {bubbles:true}));
  }, selector);
  const read = selector => page.eval(s => document.querySelector(s).textContent, selector);
  const dismiss = () => click('.inspector-dismiss');
  const tab = async name => {
    await click(`#inspector-tab-${name}`);
    check(await page.eval(id => !document.getElementById(id).hidden, `tab-${name}`), `${name} is visible`);
    return read(`#tab-${name}`);
  };
  const provenance = async () => {
    const facts = await tab('provenance');
    check(facts.includes('Ed25519 Signer KeyUnavailable in fixture'), 'signer is explicitly unavailable');
    check(facts.includes('No verifier result in fixture'), 'no assumed verifier result');
    check(!/spiffe:\/\/|RFC 9562|ZERO MUTATIONS|6h 17m remaining/.test(facts), 'no fabricated cryptographic claims');
    return facts;
  };

  await page.goto(base + '#/replay', {settleMs:100});
  await click('.mesh-page .mesh-node[data-id=node-09]');
  check((await tab('details')).includes('STALE / UNKNOWN'), 'stale node stays stale');
  check((await tab('attributes')).includes('Process IdentityUnavailable in fixture'), 'stale node process identity is unavailable');
  await provenance();
  const stale = JSON.parse(await read('#tab-raw code'));
  check(stale.id === 'node-09' && stale.status === 'stale' && stale.lineage === null, 'raw fixture matches stale scope');
  await tab('raw');
  await dismiss();

  await click('.mesh-page .mesh-node[data-id=node-03]');
  check((await tab('attributes')).includes('miner.elf · partial anchor (pid=4892)'), 'reporting source shows the available partial anchor');
  check((await provenance()).includes('No envelope reference for this selection'), 'node metadata has no envelope claim');
  await dismiss();

  await click('.mesh-page .unknown-link');
  check((await tab('details')).includes('Authentication status is unavailable'), 'unconfirmed peer keeps unknown authentication');
  check(!(await tab('attributes')).includes('mTLS wire session'), 'unconfirmed peer has no asserted session');
  await provenance();
  await dismiss();

  await click('.replay-nav [data-value=console]');
  await click('.console-tabs [data-value=evidence]');
  for (const [index, sender, receiver] of [[2,'node-03','node-05'],[3,'node-05','node-07']]) {
    await click(`.console-record[data-index="${index}"]`);
    const facts = await provenance();
    check(facts.includes('INC-2048/O2 · modeled DSSE'), 'both hops refer to the original envelope');
    check(facts.includes('Original observernode-03'), 'origin remains node 03');
    check(facts.includes(`Sending peer${sender}`), 'sending peer agrees with fixture');
    check(facts.includes(`Receiving peer${receiver}`), 'receiving peer agrees with fixture');
    check(facts.includes('Transport peer identityUnavailable in fixture'), 'transport peer identity has its own status');
    check(JSON.parse(await read('#tab-raw code')).node === receiver, 'raw fixture retains the receiver field');
    await dismiss();
  }

  await click('.console-tabs [data-value=actions]');
  await click('.console-record[data-index="6"]');
  check((await tab('details')).includes('Target-local admission decision') || (await read('#record-inspector h2')).includes('admission decision'), 'admitted decision is inspectable');
  await dismiss();
  await click('.replay-branch');
  await click('.console-record[data-index="6"]');
  check((await tab('details')).includes('The target refused the request'), 'veto decision is inspectable');
  check((await read('#record-inspector h2')).includes('veto'), 'veto is visible in inspector heading');
  await provenance();
  await dismiss();
  check(await page.eval(() => !document.querySelector('.console-record[data-index="7"], .console-record[data-index="8"]')), 'veto has no commit or effect rows');
  check(exceptions.length === 0, 'no browser exceptions');
  console.log(`${checks} inspector checks passed in Chrome at 1440 × 900`);
} finally {
  await browser.close();
}
