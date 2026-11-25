import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [driver,input] = process.argv.slice(2);
const { Browser } = await import(pathToFileURL(resolve(driver)));
const base = input.startsWith('http://127.0.0.1:') ? input : pathToFileURL(resolve(input)).href;
const browser = await Browser.launch();
let checks = 0;
const equal = (actual, expected, label) => { assert.equal(actual,expected,label); checks++; };

try {
  const origin = await browser.newPage({width:1440,height:900});
  const opener = await browser.newPage({width:1440,height:900});
  const text = (page, selector) => page.eval(s => document.querySelector(s).textContent.trim(), selector);
  const has = (page, selector) => page.eval(s => Boolean(document.querySelector(s)), selector);
  const click = async (page, selector) => {
    await page.eval(s => {
      const control = document.querySelector(s);
      if (!control) throw Error(`Missing ${s}`);
      control.dispatchEvent(new MouseEvent('click', {bubbles:true}));
    }, selector);
    await page.eval(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  };
  const link = (page, selector) => page.eval(s => document.querySelector(s).getAttribute('href'),selector);
  const hash = page => page.eval(() => location.hash);
  const settle = page => page.eval(() => new Promise(resolve => setTimeout(resolve,125)));
  const loaded = new Set();
  const open = async (page, route) => {
    if (!loaded.has(page)) {
      await page.goto(base + route, {settleMs:125});
      loaded.add(page);
      return;
    }
    await page.eval(value => {location.hash=value;},route);
    await settle(page);
  };
  const branch = page => text(page,'.replay-branch');
  const step = page => text(page,'.kg-scrubber-label');
  const drawerLink = '#record-inspector a[href^="#/replay/inspect/"]';

  await open(origin,'#/replay');
  equal(await hash(origin),'#/replay','legacy replay workspace link stays valid');
  equal(await step(origin),'Step 8/9','legacy replay starts at default checkpoint');
  await click(origin,'.replay-branch');
  await click(origin,'.replay-nav [data-value=console]');
  await click(origin,'.console-tabs [data-value=actions]');
  await click(origin,'.console-record[data-index="6"]');
  const veto = await link(origin,drawerLink);
  equal(veto,'#/replay/inspect/v1/INC-2048/veto/admission/console/node-03/receipt/admission','veto selection encodes fixture, branch, cursor and receipt');
  await open(opener,veto);
  equal(await hash(opener),veto,'exact link survives bootstrap');
  equal(await branch(opener),'Veto path ⇄','fresh page uses veto branch');
  equal(await step(opener),'Step 7/7','fresh page uses exact checkpoint');
  equal(await text(opener,'#record-inspector h2'),'Target-local veto','fresh page restores receipt');
  equal(await has(opener,'.event-dot[data-index="7"],.event-dot[data-index="8"]'),false,'veto never displays a future commit/effect');

  await open(opener,'#/replay/node/node-07');
  equal(await hash(opener),'#/replay/node/node-07','legacy node route remains valid');
  equal(await has(opener,'.workbench[data-selection=node-07]'),true,'legacy link still selects the requested node');
  const node = await link(opener,'#kg-mode-banner a[href^="#/replay/inspect/"]');
  await click(opener,'#kg-mode-banner a[href^="#/replay/inspect/"]');
  await settle(opener);
  equal(await hash(opener),node,'explicit link installs an exact address');
  equal(await text(opener,'#record-inspector h2'),'node-07','exact node restores selected node');
  await opener.eval(() => history.back());
  await settle(opener);
  equal(await hash(opener),'#/replay/node/node-07','back returns to legacy link');
  equal(await has(opener,'#record-inspector.open'),false,'legacy page does not open inspector');
  await opener.eval(() => history.forward());
  await settle(opener);
  equal(await hash(opener),node,'forward returns to exact link');
  equal(await text(opener,'#record-inspector h2'),'node-07','forward restores exact selection');

  const edge = '#/replay/inspect/v1/INC-2048/admitted/relay-2/cell/node-03/edge/node-05:node-07';
  await open(opener,edge);
  equal(await step(opener),'Step 4/9','valid relay checkpoint is restored');
  equal(await text(opener,'#record-inspector h2'),'node-05 ↔ node-07','edge selection is restored');

  await open(origin,'#/replay/node/node-03');
  if((await branch(origin))!=='Veto path ⇄')await click(origin,'.replay-branch');
  await click(origin,'.kg-milestone-btn[data-index="3"]');
  equal(await step(origin),'Step 4/7','node view is on the second relay of the veto branch');
  const peerSelector = '.node-peer-list a[href$="/workspace/node-05"]';
  const peerLink = await link(origin,peerSelector);
  const freshPeer = await browser.newPage({width:1440,height:900});
  await open(freshPeer,peerLink);
  equal(await text(freshPeer,'#node-title'),'node-05 / mesh-relay','peer link selects the exact node in a fresh tab');
  equal(await branch(freshPeer),'Veto path ⇄','peer link preserves branch in a fresh tab');
  equal(await step(freshPeer),'Step 4/7','peer link preserves cursor in a fresh tab');
  equal(await has(freshPeer,'#record-inspector.open'),false,'peer navigation opens the node workspace');
  equal(await text(freshPeer,'.flow-panel-head > strong'),'0 local · 1 in · 1 out','peer workspace keeps both reached deliveries');
  await origin.send('Page.bringToFront');
  await origin.eval(value => document.querySelector(value).focus(),peerSelector);
  await origin.send('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13,text:'\r'});
  await origin.send('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
  await settle(origin);
  equal(await hash(origin),peerLink,'peer link works in the same tab');
  equal(await origin.eval(() => document.activeElement.id),'node-title','peer navigation focuses the selected node heading');
  await origin.eval(() => {
    const picker = document.querySelector('[data-action="NODE_DETAIL_PICK"]');
    picker.value='node-07';
    picker.dispatchEvent(new Event('change',{bubbles:true}));
  });
  await settle(origin);
  equal(await hash(origin),peerLink.replaceAll('node-05','node-07'),'node picker changes only node identity');
  equal(await step(origin),'Step 4/7','node picker preserves cursor');
  const meshLink = await link(origin,'.node-page .display-breadcrumb a');
  await click(origin,'.node-page .display-breadcrumb a');
  await settle(origin);
  equal(await hash(origin),meshLink,'mesh breadcrumb retains exact source scope');
  equal(await branch(origin),'Veto path ⇄','mesh retains veto branch');
  equal(await step(origin),'Step 4/7','mesh retains cursor');
  await origin.eval(() => history.back());
  await settle(origin);
  equal(await hash(origin),meshLink.replace('/cell/','/node/'),'Back restores the exact node workspace');
  equal(await branch(origin),'Veto path ⇄','Back keeps the veto branch');
  equal(await step(origin),'Step 4/7','Back keeps the relay cursor');
  await origin.eval(() => history.forward());
  await settle(origin);
  equal(await hash(origin),meshLink,'Forward restores the scoped mesh');
  equal(await step(origin),'Step 4/7','Forward keeps the relay cursor');

  await click(origin,'.lens-btn[data-value="evidence"]');
  await click(origin,'.mesh-node[data-id="node-03"]');
  const evidenceLensLink = await link(origin,drawerLink);
  equal(evidenceLensLink.includes('?lens=evidence'),true,'non-default evidence lens is encoded in inspection link');
  const freshEvidence = await browser.newPage({width:1440,height:900});
  await open(freshEvidence,evidenceLensLink);
  equal(await hash(freshEvidence),evidenceLensLink,'evidence lens link survives fresh bootstrap');
  equal(await freshEvidence.eval(()=>document.querySelector('.lens-btn[data-value="evidence"]').getAttribute('aria-pressed')),'true','fresh page restores evidence lens');
  await open(freshEvidence,'#/replay');
  await click(freshEvidence,'.lens-btn[data-value="authority"]');
  await click(freshEvidence,'.mesh-node[data-id="node-05"]');
  const authorityLink = await link(freshEvidence,drawerLink);
  equal(authorityLink.includes('?lens=authority'),true,'non-default authority lens is encoded in inspection link');
  await click(freshEvidence,drawerLink);
  await settle(freshEvidence);
  equal(await hash(freshEvidence),authorityLink,'authority lens link navigates in same tab');
  await freshEvidence.eval(() => history.back());
  await settle(freshEvidence);
  await freshEvidence.eval(() => history.forward());
  await settle(freshEvidence);
  equal(await hash(freshEvidence),authorityLink,'forward restores authority lens inspection link');
  equal(await freshEvidence.eval(()=>document.querySelector('.lens-btn[data-value="authority"]').getAttribute('aria-pressed')),'true','authority lens survives back/forward navigation');

  for (const malformed of [veto.replace('/veto/admission/','/veto/commit/'), veto.replace(/admission$/,'effect'), edge.replace('INC-2048','INC-UNKNOWN'), `${edge}?lens=bogus`, `${edge}?lens=peering&extra=1`]) {
    await open(opener,malformed);
    equal(await text(opener,'#main-content h1'),'Replay inspection link unavailable','invalid scope is explicitly unresolved');
    equal(await has(opener,'.timeline,#record-inspector,.replay-branch'),false,'invalid link renders no replay result');
    equal(await hash(opener),malformed,'invalid link remains available for diagnosis');
  }
  await click(opener,'#main-content a[href="#/replay"]');
  await settle(opener);
  equal(await hash(opener),'#/replay','unresolved link can return to replay workspace');
  equal(await has(opener,'.timeline'),true,'normal timeline resumes in workspace');
  console.log(`${checks} replay link checks passed in Chrome at 1440 × 900`);
} finally {
  await browser.close();
}
