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

try {
  const page=await browser.newPage({width:1440,height:900,reducedMotion:true});
  const requests=[];
  browser.on(page.sessionId,'Network.requestWillBeSent',item=>requests.push(item.request.url));
  await page.send('Network.enable');
  await page.goto(url);
  const settle=()=>page.eval(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  const click=async selector=>{
    await page.eval(sel=>{const element=document.querySelector(sel);element.focus();element.click();},selector);
    await settle();
  };
  const activate=async route=>{
    await page.eval(next=>{location.hash=next;},route);
    await settle();
  };
  const search=async (selector,value)=>{
    await page.eval(([sel,text])=>{const field=document.querySelector(sel);field.focus();field.value=text;
      field.dispatchEvent(new Event('input',{bubbles:true}));},[selector,value]);
    await settle();
  };
  const key=async (key,code,windowsVirtualKeyCode,modifiers=0)=>{
    await page.send('Input.dispatchKeyEvent',{type:'keyDown',key,code,windowsVirtualKeyCode,modifiers});
    await page.send('Input.dispatchKeyEvent',{type:'keyUp',key,code,windowsVirtualKeyCode,modifiers});
    await settle();
  };
  const shot=name=>output&&page.screenshot({path:join(output,name+'.png'),format:'png'});
  const focused=()=>page.eval(()=>document.activeElement.id||document.activeElement.dataset.action);
  const finderCount=()=>page.eval(()=>document.querySelectorAll('#finder-results a').length);

  await click('.finder-trigger');
  equal(await focused(),'finder-query','visible finder enters its labeled search field');
  equal(await page.eval(()=>document.querySelector('#workspace-finder').matches(':modal')),true,'finder is a native modal');
  equal(await page.eval(()=>document.querySelectorAll('.finder-group').length),3,'finder separates the three sources');
  await search('#finder-query','nonexistent control');
  equal(await finderCount(),0,'finder has a readable empty state');
  equal(await page.eval(()=>document.querySelector('.finder-results .display-empty').textContent.includes('No views')),true,'empty state helps reset the query');
  await key('Escape','Escape',27);
  equal(await focused(),'OPEN_FINDER','Escape restores the original finder control');
  await key('k','KeyK',75,2);
  equal(await focused(),'finder-query','Control+K opens finder');
  await search('#finder-query','recorded node 10');
  equal(await finderCount(),1,'multiword search finds the exact native node');
  await shot('finder');
  await key('ArrowDown','ArrowDown',40);
  equal(await page.eval(()=>document.activeElement.getAttribute('href')),'#/delivery/burst/10','arrow key focuses the matching route');
  await key('Enter','Enter',13);
  equal(await page.eval(()=>location.hash),'#/delivery/burst/10','keyboard navigation opens the retained node');
  equal(await page.eval(()=>document.querySelector('#workspace-finder').open),false,'finder closes on route selection');

  await activate('#/recorded');
  await search('#library-query','unknown capture');
  equal(await page.eval(()=>document.querySelectorAll('.evidence-library-card:not([hidden])').length),0,'library distinguishes filter empty from missing captures');
  equal(await page.eval(()=>document.querySelector('#library-empty').hidden),false,'empty library guidance is visible');
  await search('#library-query','D06/M3');
  equal(await page.eval(()=>document.querySelectorAll('.evidence-library-card:not([hidden])').length),1,'library filter matches a capture scope');
  await click('.header-actions [data-action=THEME]');
  equal(await page.eval(()=>document.querySelector('#library-query').value),'D06/M3','filter persists across appearance changes');
  equal(await page.eval(()=>document.querySelectorAll('.evidence-library-card:not([hidden])').length),1,'appearance changes preserve the filtered set');
  await click('[data-action=CLEAR_LIBRARY_FILTER]');
  equal(await page.eval(()=>document.querySelector('#library-count').textContent),'4 of 4 evidence groups','clearing restores all direct evidence access');
  equal(await focused(),'library-query','clear restores filter focus');
  await click('.header-actions [data-action=THEME]');

  const routes=[
    ['#/overview','Console','overview'],['#/analytics/live','Console','analytics'],
    ['#/workloads','Console','workloads'],['#/evidence','Console','evidence'],
    ['#/assessments','Console','assessments'],['#/decisions','Console','decisions'],['#/coverage/services','Console','coverage'],
    ['#/evidence/receipts','Console','receipts'],['#/coverage/endpoints','Console','endpoints'],
    ['#/compare','Console','compare'],['#/drift','Console','drift'],['#/lineage','Console','lineage'],
    ['#/mesh-cost','Console','mesh-cost'],['#/handoff','Console','handoff'],
    ['#/recorded','Recorded evidence','library'],['#/case/normal/overview','Recorded evidence','case'],
    ['#/delivery/burst/10','Recorded evidence','node-delivery'],['#/evidence/path/a-to-b','Recorded evidence','evidence-path'],
    ['#/replay','Synthetic replay','replay'],['#/replay/node/node-03','Synthetic replay','replay-node'],
  ];
  for(const [width,height] of [[1440,900],[1024,768],[736,900],[320,760]]){
    await page.setViewport({width,height});
    await settle();
    for(const [route,source,name] of routes){
      await activate(route);
      const [active,fits,replay]=await page.eval(()=>[
        document.querySelector('.workbench-nav [aria-current]').textContent.trim(),
        document.documentElement.scrollWidth<=innerWidth,Boolean(document.querySelector('.timeline')),
      ]);
      equal(active,source,'source label '+route+' at '+width);
      equal(fits,true,route+' fits '+width);
      equal(replay,source==='Synthetic replay','timeline remains scoped '+route);
      if(width===1440&&['overview','library','replay','replay-node','case'].includes(name))await shot(name);
    }
  }
  await click('.header-actions [data-action=THEME]');
  for(const [route,name] of [['#/overview','overview'],['#/recorded','library'],['#/replay','replay']]){
    await activate(route);
    equal(await page.eval(()=>document.querySelector('.workbench').classList.contains('theme-dark')),true,'dark mode follows '+route);
    await shot(name+'-dark-mobile');
  }
  const sources=[
    ['#/analytics/health','Synthetic analytics'],['#/overview/example','Synthetic overview'],
    ['#/workloads/example','Synthetic topology'],['#/evidence/example','Synthetic evidence'],
    ['#/decisions/example','Synthetic admission'],['#/decisions/authorization','Recorded native evidence'],
    ['#/coverage/policy','Synthetic coverage'],['#/demo/overview','Demo data'],
    ['#/evidence/path/arm64-a-to-b','Recorded native evidence'],
  ];
  for(const [route,label] of sources){
    await activate(route);
    equal(await page.eval(()=>document.querySelector('.statusbar strong').innerText),label,route+' names its data source');
    equal(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),true,route+' fits with dark theme');
  }
  await activate('#/replay');
  await page.eval(()=>{const s=document.querySelector('[data-action=THEME_MODE]');s.value='system';s.dispatchEvent(new Event('change',{bubbles:true}));});
  await settle();
  equal(await page.eval(()=>document.querySelector('.workbench').dataset.themeMode),'system','theme selector supports system preference');
  await page.eval(()=>{const s=document.querySelector('[data-action=THEME_MODE]');s.value='light';s.dispatchEvent(new Event('change',{bubbles:true}));});
  await settle();
  const seqLeft=await page.eval(()=>document.querySelector('.event-dot[data-index="2"]').style.left);
  await click('[data-action=TIMELINE_SCALE]');
  equal(await page.eval(()=>document.querySelector('[data-action=TIMELINE_SCALE]').getAttribute('aria-pressed')),'true','timeline scale toggles to elapsed time');
  equal(await page.eval(prev=>document.querySelector('.event-dot[data-index="2"]').style.left!==prev,seqLeft),true,'elapsed scale repositions checkpoints by timestamp');

  await activate('#/compare');
  await click('[data-action=COMPARE_MODE][data-value=contradictions]');
  equal(await page.eval(()=>document.querySelector('[data-action=COMPARE_MODE][data-value=contradictions]').getAttribute('aria-pressed')),'true','compare filter updates active mode');
  await activate('#/lineage');
  await click('[data-action=LINEAGE_HOPS][data-value="1"]');
  equal(await page.eval(()=>document.querySelector('[data-action=LINEAGE_HOPS][data-value="1"]').getAttribute('aria-pressed')),'true','lineage hop filter updates');
  await click('[data-action=LINEAGE_PLANE][data-value=evidence_lifecycle]');
  equal(await page.eval(()=>document.querySelector('[data-action=LINEAGE_PLANE][data-value=evidence_lifecycle]').getAttribute('aria-pressed')),'true','lineage plane filter updates');
  await activate('#/handoff');
  await click('[data-action=HANDOFF_TAMPER_SIM]');
  equal(await page.eval(()=>document.querySelector('[data-action=HANDOFF_TAMPER_SIM]').getAttribute('aria-pressed')),'true','tamper simulation toggle activates');
  await click('[data-action=HANDOFF_COPY_CSV]');
  equal(await page.eval(()=>document.querySelector('#handoff-csv-status').textContent.length>0),true,'CSV export action updates status');
  equal(page.consoleErrors.length,0,'no runtime browser errors');
  equal(requests.length>0&&requests.every(request=>url.startsWith('file:')?request.startsWith(url):request.startsWith(new URL(url).origin+'/')),true,'only local requests');
  console.log('Chrome passed '+checks+' display-unit assertions across '+(routes.length+sources.length)+' routes.');

} finally {
  await browser.close();
}
