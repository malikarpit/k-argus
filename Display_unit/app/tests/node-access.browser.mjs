import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [driver,input,output]=process.argv.slice(2);
const {Browser}=await import(pathToFileURL(resolve(driver)));
const url=input.startsWith('http://')?input:pathToFileURL(resolve(input)).href;
if(output)await mkdir(output,{recursive:true});
const browser=await Browser.launch();
let checks=0;
const equal=(actual,expected,note)=>{assert.equal(actual,expected,note);checks++;};
const includes=(actual,expected,note)=>equal(actual.includes(expected),true,note);

try {
  const page=await browser.newPage({width:1440,height:900,reducedMotion:true});
  const requests=[];
  browser.on(page.sessionId,'Network.requestWillBeSent',item=>requests.push(item.request.url));
  await page.send('Network.enable');
  await page.goto(url);
  const text=selector=>page.eval(s=>document.querySelector(s).textContent.trim(),selector);
  const count=selector=>page.eval(s=>document.querySelectorAll(s).length,selector);
  const settle=()=>page.eval(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  const click=async selector=>{
    await page.eval(s=>{const control=document.querySelector(s);control.focus();control.click();},selector);
    await settle();
  };
  const shot=name=>output&&page.screenshot({path:join(output,name+'.png'),format:'png'});
  const focused=()=>page.eval(()=>document.activeElement.textContent.trim());
  const contextVisible=()=>page.eval(()=>{
    const context=document.querySelector('.source-context');
    const rect=context.getBoundingClientRect();
    return context.checkVisibility({checkVisibilityCSS:true}) && rect.height>0 && rect.top>=0 && rect.bottom<=innerHeight;
  });
  const recordButton='.data-access a[href="#/delivery/burst/1"]';
  await shot('console-direct-access');
  equal(await count('.operator-page '+recordButton),1,'console has a direct native node entry');
  const direct=key=>`.data-access a[data-direct-access="${key}"]`;
  for(const key of ['node','transfers','path','decisions','coverage'])equal(await count(direct(key)),1,`console exposes ${key} directly`);
  includes(await text('.source-context'),'kargus-demo · local collector','console states local collector scope');
  equal(await contextVisible(),true,'console source strip is on-screen');
  await page.eval(s=>document.querySelector(s).focus(),direct('transfers'));
  await page.send('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
  await page.send('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
  await settle();
  equal(await page.eval(()=>location.hash),'#/delivery/burst/1/transfers','keyboard opens the exact retained node transfers');
  equal(await focused(),'Node 1 · Kernel A','transfer link focuses the selected node data');
  await click('[data-action=FLEET_CAPTURE_NODE][data-id="10"]');
  includes(await text('.source-context'),'127/152 assessor receipts · 25 gaps','retained scope discloses selected node completeness');
  equal(await contextVisible(),true,'retained source strip is on-screen');
  equal(await count('#recorded-fleet-matrix tbody tr'),10,'fleet matrix covers all recorded nodes');
  equal(await page.eval(()=>[...document.querySelectorAll('#recorded-fleet-matrix tr[data-node="10"] td')].map(cell=>cell.textContent).join('|')),
    'B|152|127|25|10','node row distinguishes D07 accounting from D06 matches');
  await page.eval(()=>history.back());
  await settle();
  equal(await text('h1'),'Overview','back returns to console overview');
  equal(await focused(),'Recorded node transfers','back restores the triggering link');
  equal(await page.eval(s=>document.querySelector(s).getAttribute('href'),direct('transfers')),'#/delivery/burst/1/transfers','back preserves originating node scope');
  await click('.operator-page .data-access a[href="#/evidence/receipts"]');
  equal(await text('#live-receipts-title'),'Local mesh receipts','console links to the collector receipt panel');
  equal(await count('.evidence-index'),0,'receipt route is scoped to current local source');
  await click('.operator-page .data-access a[href="#/recorded"]');
  equal(await text('h1'),'Recorded evidence library','console can open the retained library directly');
  equal(await count('.evidence-library-card'),4,'library summarizes the four retained record groups');
  equal(await count('.timeline,.mesh-svg'),0,'recorded library contains no synthetic timeline');
  for(const key of ['node','transfers','path','decisions','coverage'])equal(await count(direct(key)),1,`recorded library exposes ${key} directly`);
  await click(direct('path'));
  includes(await text('.source-context'),'Kernel A → B','direct custody path carries its own scope');
  await page.eval(()=>history.back());
  await settle();
  equal(await focused(),'Recorded evidence path','back restores the recorded library link');
  await shot('recorded-library');

  await click('.evidence-library a[href="#/decisions/authorization"]');
  includes(await text('.source-context'),'D17/M1','authorization trace preserves the historical run scope');
  includes(await text('#authorization-timing'),'1.793232 ms over the stage budget','exact D17 stage overrun is visible');
  includes(await text('.authorization-trace .evidence-path-stages'),'1 recorded target-local admission','target admission is separately stated');
  includes(await text('.authorization-trace .evidence-path-stages'),'Kernel commitCommit status is unconfirmed','commit has its own evidence state');
  includes(await text('.authorization-trace .evidence-path-stages'),'Unfrozen → Frozen → Unfrozen','physical effect and recovery remain inspectable');
  equal(await page.eval(()=>document.querySelector('#authorization-source-title').checkVisibility()),true,'source references are visible without opening a disclosure');
  await shot('recorded-d17-stage-evidence');
  for (const [section,heading] of [['authorization-witness','Independent physical observation'],
    ['authorization-recovery','Same-lease recovery'], ['authorization-source','Source references']]) {
    await click(`.authorization-trace [data-id="${section}"]`);
    equal(await focused(),heading,`${section} shortcut focuses its heading`);
    equal(await page.eval(()=>{
      const target=document.activeElement.getBoundingClientRect();
      return target.top>=document.querySelector('.source-context').getBoundingClientRect().bottom && target.bottom<=innerHeight;
    }),true,`${section} heading stays visibly below source context`);
  }
  equal(await page.eval(()=>location.hash),'#/decisions/authorization','inspection shortcuts preserve the D17 address');
  await page.eval(()=>history.back());
  await settle();
  await click('.evidence-library '+recordButton);
  includes(await text('.delivery-detail h3'),'Node 1 · Kernel A','node link has a stable scope');
  equal(await count('#recorded-node-observations tbody tr'),10,'each fixture case is visible for a single node');
  equal(await count('.recorded-event-refs code'),10,'only ten matched event hashes appear');
  includes(await text('#recorded-node-observations'),'24 signed observations in this capture','whole capture and targeted matches are separate');
  includes(await text('.recorded-node-comparison'),'44','native burst missing receipt count is displayed');
  const priorHash=await text('.recorded-event-refs code');
  await click('[data-action=FLEET_CAPTURE_NODE][data-id="10"]');
  includes(await text('.delivery-detail h3'),'Node 10 · Kernel B','node switch preserves the reference run');
  includes(await text('.delivery-detail'),'Bounded burst operations128','workload operations keep their own denominator');
  includes(await text('.delivery-detail'),'Signed records152','signed observations remain explicit');
  includes(await text('.delivery-detail'),'Recorded source healthDegraded','source health follows the accepted node row');
  await click('[data-action=OPEN_DATA_SECTION][data-id=recorded-kernel-accounting]');
  equal(await focused(),'Kernel B accounting','direct shortcut focuses kernel accounting');
  equal(await page.eval(()=>{
    const heading=document.activeElement.getBoundingClientRect();
    const strip=document.querySelector('.source-context').getBoundingClientRect();
    return heading.top>=strip.bottom && heading.bottom<=innerHeight;
  }),true,'sticky source context leaves the focused accounting heading visible');
  const kernelText=await text('#recorded-kernel-accounting');
  includes(kernelText,'5,834','burst kernel reception comes from Kernel B');
  includes(kernelText,'5,074','burst broker rejected tally is separate');
  includes(kernelText,'no per-node attribution','kernel counts remain outside node scope');
  await shot('recorded-kernel-accounting');
  await click('[data-action=FLEET_RUN][data-value=nominal]');
  includes(await text('#recorded-kernel-accounting'),'4,669','nominal selection replaces burst kernel counts');
  equal((await text('.delivery-detail')).includes('Bounded burst operations'),false,'nominal capture withholds burst-only population');
  await click('[data-action=FLEET_RUN][data-value=burst]');
  equal(await count('.recorded-event-refs code'),10,'node switch projects only its own ten hashes');
  equal((await text('#recorded-node-observations')).includes(priorHash),false,'previous node event hashes do not leak across scope');
  await click('[data-action=OPEN_DATA_SECTION][data-id=recorded-node-observations]');
  includes(await focused(),'Kernel hook observations · Node 10','direct hook button focuses the evidence heading');
  equal(await page.eval(()=>location.hash),'#/delivery/burst/10','node and run are bookmarkable');
  await shot('recorded-node-hook-data');

  await click('.console-tabs [data-action=RECORDED_CASE][data-index="0"]');
  equal(await count('.case-data-access button'),4,'recorded case exposes stage, provenance, comparison and handoff shortcuts');
  await click('.case-data-access [data-id=recorded-source]');
  equal(await page.eval(()=>document.querySelector('#recorded-source').open),true,'provenance button opens disclosure');
  await click('.case-data-access [data-id=recorded-comparison]');
  equal(await count('#recorded-comparison[open] tbody tr'),2,'comparison is one action away');
  await click('.case-data-access [data-id=recorded-handoff]');
  const refusalHandoff=await page.eval(()=>document.querySelector('#case-handoff-text').value);
  includes(refusalHandoff,'Independent observation: SAMPLED_UNFROZEN','handoff binds the refusal witness to the selected case');
  if(!/Manifest SHA-256: [0-9a-f]{64}/.test(refusalHandoff))throw Error('Missing verified manifest digest in handoff');
  checks++;
  includes(await text('#recorded-stages'),'Kernel commitmentRequest refused before actuation','refusal has its own scoped kernel stage');
  await click('.console-tabs [data-action=RECORDED_CASE][data-index="1"]');
  includes(await text('#recorded-stages'),'Kernel commitmentSeparate kernel receipt unavailable','admission and effect leave the missing commit receipt explicit');
  includes(await text('#recorded-stages'),'Independent recoverySame process resumed','retained recovery preserves the independent witness');
  await click('.case-data-access [data-id=recorded-handoff]');
  const recoveryHandoff=await page.eval(()=>document.querySelector('#case-handoff-text').value);
  includes(recoveryHandoff,'Target heartbeat after thaw: 2 → 3','handoff includes the scoped recovery witness');
  equal(recoveryHandoff.includes('SAMPLED_UNFROZEN'),false,'recovery summary does not mix the refusal case');
  await shot('recorded-decision-handoff');
  await click('.recorded-page .data-access a[href="#/recorded"]');
  await click('.evidence-library a[href="#/evidence/path/arm64-a-to-b"]');
  equal(await count('.evidence-path-stage-table tbody tr'),4,'ARM64 table and ladder stop at supported custody');
  await click('.evidence-path-stages [data-custody-stage="ack"]');
  equal(await focused(),'Peer admission acknowledged','ladder stage focuses its exact proof');
  equal(await count('.evidence-path-stage-table tr[data-current] [data-custody-stage="ack"]'),1,'exact table follows the ladder');
  await click('.evidence-path-stage-table [data-custody-stage="assessor"]');
  equal(await count('.evidence-path-stages [data-custody-stage="assessor"][aria-current="true"]'),1,'ladder follows the exact table');
  equal(await page.eval(()=>location.hash),'#/evidence/path/arm64-a-to-b/assessor','proof selection retains the ARM64 route and stage');
  includes(await text('#evidence-stage-proof'),'Assessor KMR2 SHA-256','proof names the retained receipt');
  includes(await text('.evidence-path-scope'),'Remote exec projectionUnverified','unproven ARM64 projection remains visible');
  includes(await text('.source-context'),'09:26:58–09:28:01 UTC','ARM64 capture window is visible and source-scoped');
  await shot('arm64-custody-stage');
  await click('.evidence-path-page [data-id=evidence-path-source]');
  equal(await page.eval(()=>document.querySelector('#evidence-path-source').open),true,'exact cross-kernel references are one action away');

  await click('.workbench-nav [data-value=live]');
  await click('.operator-page a[href="#/replay/node/node-03"]');
  includes(await text('h1'),'node-03','explicit synthetic node link opens a node directly');
  equal(await count('#node-identity-coverage'),1,'selected node renders identity & coverage panel');
  equal(await count('#node-identity-coverage a[href="#/coverage/kernel"]')>=1,true,'identity panel provides Coverage link');
  await click('[data-disclosure="node-why-unavailable"] summary');
  equal(await page.eval(()=>document.querySelector('[data-disclosure="node-why-unavailable"]').open),true,'why-unavailable disclosure opens on click');
  includes(await text('#node-peer-context'),'non-adjacent fixture nodes omitted','peer panel counts omitted nodes');
  equal(await count('#node-peer-context table.flow-table tbody tr')>=1,true,'peer panel renders typed peer table');
  await click('.replay-step-control[data-action=TRACE_NEXT]');
  await click('.event-dot[data-index="0"]');
  equal(await count('#node-transfers tbody tr'),1,'first observation is the only reached transfer');
  includes(await text('.component-flows'),'Zone 0','diagram identifies the modeled kernel zone');
  includes(await text('.component-flows'),'Zone 1','diagram identifies the modeled broker zone');
  includes(await text('.component-link'),'1 record','diagram exposes the quantity and unit');
  includes(await text('.flow-breakdown'),'1 Observation','typed total shows the observation record');
  equal(await count('.node-checkpoints [data-stage="Later in replay"]'),7,'remaining node checkpoints are plainly labeled');
  equal(await count('.node-process-lineage code'),4,'partial anchors are visible without a tooltip');
  await click('[data-action=OPEN_DATA_SECTION][data-id=node-checkpoints]');
  equal(await focused(),'Branch checkpoints','direct node control focuses its section');
  await shot('replay-node-checkpoints');
  await click('.node-checkpoints [data-index="8"]');
  equal(await count('#node-transfers tbody tr'),8,'jump updates the same node transfer totals');
  await click('.replay-branch');
  equal(await count('.node-checkpoints [data-index="7"],.node-checkpoints [data-index="8"]'),0,'veto branch never lists commit or effect');
  await click('.event-dot[data-index="3"]');
  await click('.node-peer-list a[href$="/workspace/node-05"]');
  includes(await text('h1'),'node-05','relay workspace opens on the same checkpoint');
  equal(await text('.flow-envelope-summary'),'2 modeled deliveries · 1 unique envelope','two hops keep one source envelope');
  includes(await text('.flow-breakdown [data-direction="In"]'),'1 Envelope delivery','received delivery is counted by type');
  includes(await text('.flow-breakdown [data-direction="Out"]'),'1 Envelope delivery','forwarded delivery is counted by type');
  includes(await text('#node-transfers tbody tr:first-child'),'INC-2048/relay-1','inbound row shows its own reference');
  includes(await text('#node-transfers tbody tr:last-child'),'INC-2048/relay-2','outbound row shows its own reference');
  equal(await count('#node-transfers tbody tr'),2,'exact table has two row references');
  equal(await page.eval(()=>Array.from(document.querySelectorAll('#node-transfers tbody tr')).filter(row=>row.textContent.includes('INC-2048/O2')).length),2,'both receipts link to the same envelope');
  await click('[data-action=OPEN_DATA_SECTION][data-id=node-transfers]');
  await shot('replay-relay-accounting');
  await page.eval(()=>{
    const picker=document.querySelector('[data-action=NODE_DETAIL_PICK]');
    picker.value='node-09';
    picker.dispatchEvent(new Event('change',{bubbles:true}));
  });
  await settle();
  includes(await text('h1'),'node-09','node selector opens the selected workspace directly');
  includes(await text('#node-checkpoints'),'Runtime activity is unknown','empty fixture reports unavailable runtime coverage');
  equal(await count('.flow-breakdown'),0,'unknown runtime has no synthetic transfer totals');

  await click('.replay-nav [data-value=cell]');
  equal(await contextVisible(),true,'compact replay dashboard source strip is on-screen');

  for(const width of [1280,768,390,320]){
    await page.setViewport({width,height:850});
    await settle();
    for(const route of ['#/recorded','#/delivery/burst/10','#/evidence/path/arm64-a-to-b/assessor','#/replay/node/node-03','#/decisions/authorization']){
      await page.eval(hash=>{location.hash=hash;},route);
      await settle();
      equal(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),true,route+' fits at '+width);
    }
  }
  equal(page.consoleErrors.length,0,'zero browser console errors');
  equal(requests.every(request=>url.startsWith('file:')?request.startsWith(url):request.startsWith(new URL(url).origin+'/')),true,'all requests stay local');
  console.log('Chrome passed '+checks+' direct node and evidence access assertions.');
} finally {
  await browser.close();
}
