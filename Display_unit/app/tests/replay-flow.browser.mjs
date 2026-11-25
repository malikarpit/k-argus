import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [driver, input, output] = process.argv.slice(2);
const { Browser } = await import(pathToFileURL(resolve(driver)));
const url = input.startsWith('http://') ? input : pathToFileURL(resolve(input)).href;
if (output) await mkdir(output, {recursive:true});
const browser = await Browser.launch();
let checks = 0;
const equal = (actual, expected, label) => {assert.equal(actual, expected, label); checks++;};
const expect = (value, label) => equal(Boolean(value), true, label);

try {
  const page = await browser.newPage({width:1440,height:900,reducedMotion:true});
  const requests = [];
  browser.on(page.sessionId, 'Network.requestWillBeSent', request => requests.push(request.request.url));
  await page.send('Network.enable');
  await page.goto(url);
  const text = selector => page.eval(s=>document.querySelector(s).textContent.trim(), selector);
  const count = selector => page.eval(s=>document.querySelectorAll(s).length, selector);
  const click = selector => page.eval(s=>{
    const control = document.querySelector(s);
    if (!control || control.disabled) throw Error('Control unavailable: '+s);
    control.scrollIntoView({block:'nearest',inline:'nearest'});
    control.focus();
    control.dispatchEvent(new MouseEvent('click',{bubbles:true}));
  }, selector);
  const shot = name => output && page.screenshot({path:join(output,name+'.png'),format:'png'});
  const enter = async () => {
    await page.send('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13,text:'\r'});
    await page.send('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
  };
  const viewport = async (width,height) => {
    await page.setViewport({width,height});
    await page.eval(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  };

  await click('#kg-mode-forensic');
  equal(await count('.track-labels span'),5,'five named signal lanes');
  equal(await count('.event-dot'),9,'admitted branch exposes nine checkpoints');
  equal(await count('.mesh-link.has-delivery'),2,'default topology identifies both reached deliveries');
  expect((await text('.flow-panel-head')).includes('2 deliveries · 1 unique envelope'),'delivery count and origin count stay distinct');
  expect((await text('.timeline-active')).includes('Target PEP → Kernel policy map'),'cursor exposes local producer and consumer');
  await shot('replay-desktop');
  await click('.mesh-delivery-link');
  equal(await page.eval(()=>document.activeElement.id),'mesh-deliveries-title','inventory shortcut focuses the delivery table');
  expect((await text('.flow-table')).includes('node-03 · Mesh sender → node-05 · Mesh receiver'),'peer direction identifies transport components');

  await click('.replay-step-control[data-action=TRACE_PREV]');
  equal(await text('.replay-outcome strong'),'ADMITTED','step backward distinguishes admission from commit');
  equal(await page.eval(()=>document.activeElement.getAttribute('aria-label')),'Previous checkpoint','step buttons keep focus');
  await click('.timeline-joins .timeline-join[data-index="5"]');
  equal(await text('.replay-outcome strong'),'ISSUED','declared join moves the shared cursor');
  expect((await text('.timeline-active')).includes('30 s lease'),'selected grant includes scoped fixture metadata');
  await click('.event-dot[data-index="1"]');
  equal(await count('.mesh-link.has-delivery'),0,'rewind hides future deliveries');
  expect((await text('.timeline-joins')).includes('Action proposal'),'sealed evidence links to the separate local branch');
  expect((await text('.timeline-joins')).includes('Relay 1'),'sealed evidence links to relay custody');
  await click('.event-dot[data-index="3"]');
  equal(await count('.mesh-link.has-delivery'),2,'second hop restores both deliveries');
  expect((await text('.timeline-active')).includes('node-05 · Mesh sender → node-07 · Mesh receiver'),'timeline reports directed hop');
  expect((await text('.replay-current')).includes('O2 · Envelope delivery'),'header identifies current record type');
  expect((await text('.timeline-record-key')).includes('INC-2048/O2'),'timeline exposes original envelope correlation');
  equal(await count('.flow-edge-marker.is-current[data-index="3"]'),1,'graph arrow highlights the current hop');
  equal(await count('svg animateMotion'),0,'mesh uses stable arrows under reduced motion');
  await page.eval(()=>document.querySelector('.flow-edge-marker[data-index="2"]').focus());
  await enter();
  equal(await count('.event-dot[data-index="2"][aria-current="step"]'),1,'keyboard arrow navigation updates timeline selection');
  equal(await count('.flow-record-button[data-index="2"][aria-current="step"]'),1,'arrow updates exact transfer row');
  equal(await page.eval(()=>document.activeElement.matches('.flow-record-button[data-index="2"]')),true,'keyboard arrow lands on its matching exact row');
  await enter();
  expect((await text('#record-inspector h2')).includes('hop 1'),'exact row opens the selected checkpoint inspector');
  expect((await text('#tab-details')).includes('INC-2048/relay-1'),'inspector states the exact hop reference');
  expect((await text('#tab-details')).includes('1 modeled delivery'),'inspector states the exact quantity and unit');
  expect((await text('.timeline-record-key')).includes('INC-2048/relay-1'),'timeline carries the same hop reference');
  await click('.inspector [data-action=INSPECTOR_CLOSE]');
  equal(await page.eval(()=>document.activeElement.matches('.flow-record-button[data-index="2"]')),true,'closing the inspector returns focus to the exact row');
  await click('.event-dot[data-index="3"]');
  await click('.mesh-link.has-delivery[data-id="node-05:node-07"]');
  expect((await text('.inspector-content')).includes('1 delivery · INC-2048/O2'),'edge opens exact envelope and count');
  await click('.inspector [data-action=OPEN_TRACE_RECORD]');
  expect((await text('.flow-panel-head')).includes('node-07'),'trace scopes delivery to receiving node');
  equal(await count('.flow-table tbody tr'),1,'receiving node has one fixture transfer');
  await click('.replay-nav [data-value=cell]');
  await click('.mesh-node[data-id=node-05]');
  await click('.inspector [data-action=INSPECTOR_CLOSE]');
  assert.deepEqual(await page.eval(()=>[...document.querySelectorAll('.replay-node-counts span')].map(span=>span.textContent)),
    ['0 local','1 in','1 out'],'relay shows inbound and outbound');
  checks++;
  await click('.replay-node-card button');
  equal(await count('.component-flows li'),2,'relay handoffs represented individually');
  expect((await text('.replay-flows')).includes('Wire bytes and throughput are unavailable'),'missing wire measurements are explicit');
  await click('.component-flows button[data-index="3"]');
  equal(await page.eval(()=>document.activeElement.matches('#node-transfers .flow-record-button[data-index="3"]')),true,'component arrow lands on its exact row');
  await click('#node-transfers .flow-record-button[data-index="2"]');
  equal(await count('.event-dot[data-index="2"][aria-current="step"]'),1,'opening an earlier row rewinds the shared cursor');
  expect((await text('#tab-details')).includes('INC-2048/relay-1'),'earlier row opens its exact inspector record');
  const scopedLink = await page.eval(()=>document.querySelector('#record-inspector a[href^="#/replay/inspect/"]').getAttribute('href'));
  expect(scopedLink.endsWith('/node/node-05/receipt/relay-1'),'inspector bookmark carries selected node and exact hop');
  await click('.inspector [data-action=INSPECTOR_CLOSE]');
  await click('.event-dot[data-index="3"]');
  await click('.node-page [data-value=cell]');
  await click('.mesh-node[data-id=node-03]');
  await click('.inspector [data-action=INSPECTOR_CLOSE]');
  await click('.replay-node-card button');
  await click('.event-dot[data-index="8"]');
  equal(await count('.component-flows li[data-direction="Local"]'),7,'origin has seven local handoffs by effect');
  equal(await count('.component-flows li[data-direction="Out"]'),1,'origin diagram includes its mesh output');
  equal(await count('.component-flows li'),await count('#node-transfers .flow-table tbody tr'),'diagram matches all exact transfer rows');
  expect((await text('.component-flows')).includes('Independent effect observer'),'effect source is separate from local PEP');
  await page.eval(()=>document.querySelector('.replay-flows').scrollIntoView({block:'start'}));
  await shot('node-component-flow');
  await click('.replay-branch');
  equal(await text('.replay-outcome strong'),'LOCALLY VETOED','veto clamps cursor');
  equal(await count('.component-flows li[data-direction="Local"]'),5,'veto excludes downstream local handoffs');
  equal(await count('.component-flows li[data-direction="Out"]'),1,'veto preserves the prior relay delivery');
  equal(await count('.component-flows li button[data-index="7"],.component-flows li button[data-index="8"]'),0,'veto diagram has no commit or effect');
  equal(await count('.event-dot'),7,'veto omits commit and effect checkpoints');

  await click('.workbench-nav [data-value=live]');
  equal(await count('.timeline,.replay-flows'),0,'operational source excludes fixture records');
  await click('.workbench-nav [data-value=recorded]');
  equal(await count('.timeline,.replay-flows'),0,'recorded evidence excludes fixture records');
  await click('#kg-mode-forensic');
  await click('[data-action=RESET]');
  await click('[data-action=THEME]');
  expect(await page.eval(()=>document.querySelector('.workbench').classList.contains('theme-dark')),'dark theme applies across replay');
  await shot('replay-dark');
  await click('[data-action=THEME]');

  for (const [width,height] of [[1280,720],[1366,768],[1440,900]]) {
    await viewport(width,height);
    const geometry=await page.eval(()=>{
      const main = document.querySelector('.main-view').getBoundingClientRect();
      const legend = document.querySelector('.graph-legend').getBoundingClientRect();
      const timeline = document.querySelector('.timeline').getBoundingClientRect();
      const inspect = document.querySelector('.timeline-inspect').getBoundingClientRect();
      return {mainBottom:main.bottom,legendBottom:legend.bottom,timelineBottom:timeline.bottom,inspectBottom:inspect.bottom,viewport:innerHeight};
    });
    expect(geometry.legendBottom<=geometry.mainBottom+1&&geometry.timelineBottom<=geometry.viewport+1&&geometry.inspectBottom<=geometry.timelineBottom,
      'map legend, timeline and inspector affordance fit '+width+'×'+height+' '+JSON.stringify(geometry));
    await shot(`replay-${width}`);
  }
  for (const [width,height] of [[768,900],[390,844],[320,760]]) {
    await viewport(width,height);
    equal(await count('.timeline-picker option'),9,'compact selector retains all checkpoints at '+width);
    expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'no page overflow at '+width);
    expect(await page.eval(()=>document.querySelector('.timeline-picker select').getBoundingClientRect().height>=44),
      'compact picker has a 44px target at '+width);
  }
  equal(page.consoleErrors.length,0,'zero browser console errors');
  expect(requests.length&&requests.every(request=>url.startsWith('file:')?request===url:request.startsWith(new URL(url).origin+'/')),
    'all requests stay local');
  console.log('Chrome passed '+checks+' correlated replay assertions on '+(url.startsWith('file:')?'offline':'served')+'.');
} finally {
  await browser.close();
}
