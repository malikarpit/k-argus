import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const [driver, input, output]=process.argv.slice(2);
const {Browser}=await import(pathToFileURL(resolve(driver)));
const url=input.startsWith('http://')?input:pathToFileURL(resolve(input)).href;
if(output)await mkdir(output,{recursive:true});
const browser=await Browser.launch();
let checks=0;
const expect=(value,label)=>{assert.ok(value,label);checks++;};
const equal=(a,b,label)=>{assert.equal(a,b,label);checks++;};
try{
  const page=await browser.newPage({width:1440,height:900,reducedMotion:true});
  const requests=[];
  await page.send('Network.enable');
  browser.on(page.sessionId,'Network.requestWillBeSent',e=>requests.push(e.request.url));
  const open=()=>page.goto(url,{settleMs:130});
  const setViewport=async bounds=>{
    await page.setViewport(bounds);
    await page.eval(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  };
  const load=async()=>{await open();await click('.workbench-nav [data-value=cell]');};
  const shot=async name=>{if(output)await page.screenshot({path:join(output,name+'.png'),format:'png'});};
  const click=selector=>page.eval(selector=>{
    const el=document.querySelector(selector);
    if(!el||el.disabled)throw Error('Unavailable control '+selector);
    el.focus({preventScroll:true});
    el.dispatchEvent(new MouseEvent('click',{bubbles:true}));
  },selector);
  const text=selector=>page.eval(sel=>document.querySelector(sel).textContent.trim(),selector);
  const count=selector=>page.eval(sel=>document.querySelectorAll(sel).length,selector);
  const focused=()=>page.eval(()=>document.activeElement.dataset.action||document.activeElement.id);
  const searchUnit=value=>page.eval(next=>{
    const input=document.querySelector('[data-action=LIVE_QUERY]');
    input.focus();
    input.value=next;
    input.dispatchEvent(new Event('input',{bubbles:true}));
  },value);
  const key=async (key,code,windowsVirtualKeyCode)=>{
    await page.send('Input.dispatchKeyEvent',{type:'keyDown',key,code,windowsVirtualKeyCode});
    await page.send('Input.dispatchKeyEvent',{type:'keyUp',key,code,windowsVirtualKeyCode});
  };
  const jump=step=>click('[data-action=TRACE_JUMP][data-index="'+step+'"]');
  await open();
  equal(await text('h1'),'Overview','overview is the entry');
  equal(await count('.destination-nav button'),7,'seven primary investigation destinations');
  equal(await count('.analyst-findings tbody tr'),3,'overview lists two retained cases and one fleet investigation');
  expect((await text('.analyst-findings')).includes('212 of 1,520'),'recorded burst gaps shown with their source');
  await shot('operator-overview');
  await click('[data-action=SHOW_ACTUATION]');
  equal(await focused(),'ana-actuation-title','observed actuation tile opens its source panel');
  expect((await text('.ana-recorded-timing')).includes('3.793232 ms'),'recorded target latency uses the native sample');
  equal(await count('.ana-columns button'),10,'recorded delivery chart has a drill-down for each node');
  await click('.ana-columns button[data-id="1"]');
  expect((await text('.delivery-detail')).includes('Node 1 · Kernel A'),'chart opens its recorded evidence');
  await click('.native-return');
  await click('.destination-nav [data-value=analytics]');
  equal(await text('#ana-lens-title'),'Local telemetry','Analytics opens on measured telemetry');
  equal(await count('#live-telemetry'),1,'live source and its availability are visible');
  expect(await page.eval(()=>location.hash==='#/analytics/live'),'live telemetry is deep-linkable');
  await click('.source-selection [href="#/analytics/fleet"]');
  for(let i=0;i<60 && !await count('#ana-node-filter');i++)await delay(20);
  equal(await text('.statusbar strong'),'Synthetic analytics','analytical source mode is explicit');
  equal(await count('#collector-summary'),0,'collector statistics do not mix with example values');
  equal(await count('nav[aria-label="Analytical views"] a'),7,'all prototype views are reachable');
  await page.eval(()=>{
    const select=document.querySelector('#ana-node-filter');
    select.value='node-03';
    select.dispatchEvent(new Event('change',{bubbles:true}));
  });
  equal(await page.eval(()=>document.activeElement.id),'ana-node-filter','node selection retains keyboard focus');
  expect((await text('.ana-fleet-lens')).includes('Selected: node-03'),'selected node scopes its links');
  equal(await count('.ana-mesh-diagram line'),await count('.ana-topology-links li'),'diagram and directed pairs match the selected node');
  await page.eval(()=>document.querySelector('.ana-mesh-diagram [data-id="node-02"]').focus());
  await key('Enter','Enter',13);
  equal(await page.eval(()=>document.querySelector('#ana-node-filter').value),'node-02','keyboard activation on the mesh scopes its links');
  equal(await page.eval(()=>document.activeElement.dataset.id),'node-02','mesh node retains keyboard focus');
  await shot('analytics-fleet');
  for(const [lens,title] of [['kernel','Kernel & ingestion'],['assessment','Threat reasoning'],['policy','Policy drift'],['admission','Target admission'],['provenance','Provenance'],['health','Latency & resources']]){
    await click('.ana-lenses a[href="#/analytics/'+lens+'"]');
    for(let i=0;i<60 && await text('#ana-lens-title')!==title;i++)await delay(20);
    equal(await text('#ana-lens-title'),title,'lens navigation opens '+title);
    equal(await focused(),'ana-lens-title','keyboard focus moves to '+title);
    expect(await page.eval(()=>[...document.querySelectorAll('.ana-table')].every(t=>[...t.tBodies[0].rows].every(r=>r.cells.length===t.tHead.rows[0].cells.length))),'each value has a matching column on '+title);
    await setViewport({width:320,height:760});
    expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'no document overflow on mobile '+title);
    await setViewport({width:1440,height:900});
  }
  equal(await count('.ana-waterfall li'),7,'latency waterfall has seven measured stages');
  expect((await text('.ana-reconcile')).includes('7.0141 ms'),'stage-sum discrepancy stays visible');
  await page.eval(()=>{const e=document.querySelector('#ana-milestone');e.value='7';e.dispatchEvent(new Event('change',{bubbles:true}));});
  expect((await text('#ana-event-detail')).includes('UTC'),'milestone includes its time');
  equal(await page.eval(()=>document.querySelector('#ana-milestone').selectedIndex),7,'eighth forensic milestone is reachable');
  await click('.ana-markers button[data-index="2"]');
  equal(await page.eval(()=>document.querySelector('#ana-milestone').selectedIndex),2,'timeline strip and selector share the same event');
  await page.eval(()=>document.querySelector('#ana-lens-title').scrollIntoView({block:'start'}));
  await shot('analytics-health');
  await setViewport({width:320,height:760});
  expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'analytical charts fit a 320px viewport');
  await shot('analytics-mobile');
  await setViewport({width:1440,height:900});
  await click('.destination-nav [data-value=workloads]');
  equal(await count('.dest-table tbody tr'),10,'ten logical nodes in the selected capture');
  await click('.dest-sort[data-id="4"]');
  await click('.dest-sort[data-id="4"]');
  equal(await text('.dest-table tbody tr:first-child td:last-child'),'44','numeric sorting ranks the largest burst gap first');
  equal(await page.eval(()=>document.activeElement.dataset.action),'DESTINATION_SORT','sort stays keyboard reachable');
  await click('[data-action=DESTINATION_RUN][data-value=nominal]');
  await page.eval(()=>{
    const input=document.querySelector('[data-action=DESTINATION_QUERY]');
    input.value='node 10';input.dispatchEvent(new Event('input',{bubbles:true}));
  });
  equal(await count('.dest-table tbody tr'),1,'node query filters the retained inventory');
  await click('.dest-table [data-action=OPEN_FLEET_CAPTURE]');
  expect((await text('.delivery-detail')).includes('Node 10 · Kernel B'),'pivot preserves the logical node');
  expect((await text('.delivery-detail')).includes('Missing receipts0'),'pivot preserves the nominal run');
  equal(await page.eval(()=>location.hash),'#/delivery/nominal/10','node has a scoped stable link');
  await click('[data-action=FLEET_RUN][data-value=burst]');
  await page.eval(()=>history.back());
  for(let i=0;i<40 && !await count('#destination-results');i++)await delay(25);
  equal(await count('.dest-table tbody tr'),1,'browser Back restores the filtered inventory');
  equal(await text('.dest-table tbody td:last-child'),'0','browser Back restores the originating capture after inspecting another run');
  equal(await focused(),'OPEN_FLEET_CAPTURE','browser Back restores focus to the selected node');
  await click('.dest-table [data-action=OPEN_FLEET_CAPTURE]');
  await click('.native-return');
  equal(await count('.dest-table tbody tr'),1,'return retains the filtered source');
  await click('[data-action=DESTINATION_RUN][data-value=burst]');
  await click('.destination-nav [data-value=assessments]');
  expect((await text('.assessment-empty')).includes('No live assessment feed is connected'),'missing scoped assessments stay explicit');
  await click('.destination-nav [data-value=decisions]');
  await click('.dest-table [data-index="0"]');
  expect((await text('.case-chain')).includes('Grant receipt unavailable'),'decision chain separates issuer evidence');
  expect((await text('.case-chain')).includes('Sampled unfrozen'),'independent effect retains observation scope');
  await click('.case-handoff summary');
  expect((await text('#case-handoff-text')).includes('SAMPLED_UNFROZEN'),'handoff includes only the selected observation');
  await shot('operator-case');
  await click('.native-return');
  await click('.destination-nav [data-value=evidence]');
  equal(await count('.evidence-index .dest-table tbody tr'),7,'evidence index includes the native cases, evidence paths and fleet runs');
  await setViewport({width:320,height:760});
  expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'evidence fits a 320px viewport');
  await shot('operator-evidence-mobile');
  await page.eval(()=>{
    const picker=document.querySelector('[data-action=DESTINATION_PICK]');
    picker.value='assessments';picker.dispatchEvent(new Event('change',{bubbles:true}));
  });
  equal(await text('h1'),'Assessments','mobile workspace selector reaches assessments');
  await setViewport({width:1440,height:900});
  await click('.destination-nav [data-value=coverage]');
  equal(await count('.timeline,.mesh-svg,.coverage-rail'),0,'model topology and clock stay out of system inspection');
  expect((await text('.live-coverage')).includes('Physical effect & recovery'),'inspector coverage includes recovery');
  if(url.startsWith('file:')){
    equal(await text('.live-condition h2'),'Offline preview','standalone declares its collection limit');
    equal(await text('.statusbar strong'),'Offline preview','shell labels the offline mode');
    equal(await count('[data-action=LIVE_REFRESH]'),0,'standalone does not offer a network refresh');
  }else{
    const deadline=Date.now()+15_000;
    while(await text('.live-condition h2')==='Checking local system'&&Date.now()<deadline)await delay(75);
    expect((await text('.live-condition h2'))!=='Checking local system','live source reaches a terminal reading');
    expect(requests.includes(new URL('/api/v1/inspection',url).href),'served browser requests the local inspection endpoint');
  }
  expect(await page.eval(()=>Math.abs(document.querySelector('.live-services').getBoundingClientRect().bottom -
    document.querySelector('.live-coverage').getBoundingClientRect().bottom)<1),'system inspection columns have aligned bottom edges');
  await click('.live-coverage-foot [data-action=OPEN_FLEET_CAPTURE]');
  await shot('recorded-fleet-delivery');
  expect((await text('.delivery-summary')).includes('212'),'burst capture exposes measured delivery gaps');
  await click('[data-action=FLEET_CAPTURE_NODE][data-id="10"]');
  expect((await text('.delivery-detail')).includes('Missing receipts25'),'node 10 has 25 missing burst receipts');
  await click('[data-action=FLEET_RUN][data-value=nominal]');
  expect((await text('.delivery-detail')).includes('Node 10 · Kernel B'),'changing capture keeps the selected logical node');
  expect((await text('.delivery-detail')).includes('Missing receipts0'),'nominal run supplies its own node readings');
  equal(await count('.delivery-nodes button'),10,'both Linux kernels expose five nodes each');
  await click('.native-return');
  equal(await focused(),'OPEN_FLEET_CAPTURE','return focuses the originating fleet investigation link');
  await click('.live-coverage-foot [data-action=OPEN_NATIVE_CASE]');
  equal(await text('#case-perspective h2'),'What happened to the workload?','landing page opens the workload perspective');
  await click('[data-action=CASE_PERSPECTIVE][data-value=decision]');
  expect((await text('#case-perspective')).includes('ADMITTED_AND_ENFORCED'),'target perspective exposes the recorded decision');
  await click('.console-tabs [data-index="0"]');
  expect((await text('#case-perspective')).includes('REJECTED_PRESENTER_MISMATCH'),'same perspective follows the selected case');
  equal(await count('.delivery-summary'),0,'fleet measurements stay scoped to their capture');
  await click('.native-return');
  equal(await count('.inspection-nav button'),10,'coverage exposes separate observation and example views');
  for(const workspace of ['fleet','incidents','kernel']){
    await click('[data-action=WORKSPACE][data-value='+workspace+']');
    equal(await text('.domain-sheet .source-limit'),'Feed unavailable','security telemetry coverage for '+workspace);
    expect((await text('.domain-archive')).includes('Recorded native evidence'),'archive has a distinct source in '+workspace);
  }
  await click('[data-action=OPEN_NATIVE_CASE]');
  equal(await text('h1'),'Recorded evidence','native case opens its recorded source');
  equal(await text('#case-perspective h2'),'What can be verified?','evidence workspace opens the audit perspective');
  await click('[data-action=CASE_PERSPECTIVE][data-value=overview]');
  await click('.case-comparison summary');
  equal(await count('.case-comparison tbody tr'),2,'both native outcomes are comparable');
  await click('.native-return');
  equal(await text('.inspection-nav [aria-current]'),'Kernel sensors','return preserves the originating workspace');
  await click('[data-action=WORKSPACE][data-value=services]');
  await click('[data-gap="0"]');
  await click('.live-coverage-items [data-action=WORKSPACE][data-value=kernel]');
  equal(await text('.inspection-category'),'Kernel sensors','a sensor visibility gap leads to its workspace');
  expect(await page.eval(()=>document.activeElement===document.querySelector('.inspection-category')),'gap route focuses the destination heading');
  await click('[data-action=WORKSPACE][data-value=services]');
  await click('[data-gap="0"]');
  await click('[data-action=LIVE_COVERAGE]');
  equal(await page.eval(()=>document.activeElement.dataset.gap),'0','posture shortcut focuses the first coverage disclosure');
  const gap='.live-coverage [data-gap="6"]';
  await page.eval(sel=>document.querySelector(sel).focus(),gap);
  await page.send('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13,text:'\r'});
  await page.send('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
  expect(await page.eval(sel=>document.querySelector(sel).parentElement.open,gap),'coverage expands with the keyboard');
  await click('[data-action=THEME]');
  equal(await text('[data-action=THEME]'),'Light mode','dark theme offers the light theme');
  expect(await page.eval(sel=>document.querySelector(sel).parentElement.open,gap),'theme change preserves the open explanation');
  await click('[data-action=THEME]');
  equal(await text('[data-action=THEME]'),'Dark mode','light theme offers the dark theme');
  await click(gap);
  await click(gap);
  await click('.workbench-nav [data-value=recorded]');
  await click('.recorded-source summary');
  await click('.workbench-nav [data-value=live]');
  expect(await page.eval(sel=>document.querySelector(sel).parentElement.open,gap),'coverage stays open across workspaces');
  await click('.workbench-nav [data-value=recorded]');
  expect(await page.eval(()=>document.querySelector('.recorded-source').open),'provenance stays open across workspaces');
  await click('.recorded-source summary');
  await click('.workbench-nav [data-value=live]');
  await click(gap);
  await click('.workbench-nav [data-value=recorded]');
  expect(await page.eval(()=>!document.querySelector('.recorded-source').open),'explicitly closed provenance stays closed');
  await click('.workbench-nav [data-value=live]');
  expect(await page.eval(sel=>!document.querySelector(sel).parentElement.open,gap),'explicitly closed coverage stays closed');
  await shot('live-system');
  await setViewport({width:390,height:844});
  expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'live inspection fits on a phone');
  await shot('live-mobile');
  await setViewport({width:320,height:760});
  expect(await page.eval(()=>{
    const nav=[...document.querySelectorAll('.workbench-nav button')];
    return nav.every(button=>button.offsetTop===nav[0].offsetTop);
  }),'all three source workspaces fit on one navigation row at 320px');
  expect(await page.eval(()=>document.querySelector('.live-title p').getBoundingClientRect().height>0),'the monitored source is readable on a small phone');
  await click('.workbench-nav [data-value=cell]');
  equal(await count('.timeline-picker option'),9,'compact timeline offers all admitted replay events');
  await page.eval(()=>{
    const select=document.querySelector('[data-action=TIME_PICK]');
    select.focus();
    select.value='3';
    select.dispatchEvent(new Event('change',{bubbles:true}));
  });
  equal(await focused(),'TIME_PICK','stepping the compact timeline keeps keyboard focus');
  expect((await text('.timeline-meta')).includes('16:22:48'),'the compact timeline updates the shared clock');
  await click('.replay-nav [data-value=trace]');
  await click('[data-action=TRACE_PATH]');
  equal(await count('.timeline-picker option'),7,'compact timeline ends at the target refusal on the veto path');
  await click('[data-action=RESET]');
  await click('.workbench-nav [data-value=live]');
  await page.setViewport({width:1440,height:900});
  if(!url.startsWith('file:')){
    // A browser-only response exercises rendering states without booting a VM or altering the collector.
    const endpoint=new URL('/api/v1/inspection',url).href;
    const service=(id,load,active,result,memoryBytes)=>({
      id,load,active,result,memoryBytes,sub:null,pid:null,restarts:null,cpuNanoseconds:null,
    });
    const {units: fixedUnits}=await import('../src/inspection-contract.js');
    let readingUnavailable=false;
    let alterReading=value=>value;
    const sample=()=>({
      version:1,source:'lima-systemd',guest:'kargus-demo',checkedAt:new Date().toISOString(),
      status:readingUnavailable?'unavailable':'sampled',lifecycle:'running',
      reason:readingUnavailable?'services-unavailable':null,bpfLsm:true,services:readingUnavailable?[]:[
        service('kargus-obs.service','loaded','active','success','67108864'),
        ...fixedUnits.filter(id=>!['kargus-obs.service','kargus-assess.service'].includes(id)).map(id=>service(id,'not-found',null,null,null)),
        service('kargus-assess.service','loaded','failed','exit-code',null),
      ],
    });
    await page.send('Fetch.enable',{patterns:[{urlPattern:endpoint}]});
    let latency=1200;
    browser.on(page.sessionId,'Fetch.requestPaused',async ({requestId})=>{
      await delay(latency);
      await page.send('Fetch.fulfillRequest',{requestId,responseCode:200,
        responseHeaders:[{name:'Content-Type',value:'application/json'}],
        body:Buffer.from(JSON.stringify(alterReading(sample()))).toString('base64')});
    });
    await open();
    await click('.destination-nav [data-value=coverage]');
    await click('[data-action=LIVE_REFRESH]');
    equal(await text('[data-action=LIVE_REFRESH]'),'Refreshing…','manual refresh shows a pending automatic request');
    latency=350;
    const deadline=Date.now()+5000;
    while(!await count('.live-service-table')&&Date.now()<deadline)await delay(70);
    await click('.destination-nav [data-value=analytics]');
    alterReading=value=>{
      const t=Date.parse(value.checkedAt);
      const cpu={busyTicks:'12',totalTicks:'100',idleTicks:'80',iowaitTicks:'5'};
      const memory={totalKiB:'16384',availableKiB:'4096'};
      return {...value,services:value.services.map(r=>r.id==='kargus-obs.service'?{...r,pid:'18',sub:'running'}:r),
        hostCounters:{boot:'b'.repeat(64),uptimeNs:'82000000000',cpu,memory,interfaces:[]},
        observer:{pid:'18',generation:'c'.repeat(64),sampleNs:'80000000000',expiresAt:t+2500,
          counters:{kernel_received_records:'10003',broker_validated_records:'10000',broker_rejected_records:'3',
            broker_queue_drops:'0',local_egress_failures:'1',mesh_egress_drops:'0',kernel_drops_lower_bound:'2'}}};
    };
    await click('[data-action=LIVE_REFRESH]');
    for(let i=0;i<85 && !(await text('#live-telemetry')).includes('10,003');i++)await delay(50);
    expect((await text('#live-telemetry')).includes('10,003'),'validated observer counters appear on the live route');
    expect((await text('#live-telemetry')).includes('12 MiB'),'guest memory is measured independently');
    expect(!(await text('#live-telemetry')).includes('Synthetic example'),'no examples in the measured panels');
    await shot('local-telemetry');
    for(let i=0;i<90 && (await text('#live-telemetry')).includes('10,003');i++)await delay(50);
    expect(!(await text('#live-telemetry')).includes('10,003') && (await text('#live-telemetry')).includes('12 MiB'),'observer expires while host readings remain available');
    alterReading=value=>value;
    await click('.destination-nav [data-value=coverage]');
    equal(await count('[data-unit-row]'),14,'sampled inventory starts with complete scope');
    equal(await text('.live-service-table tbody th'),'kargus-assess.service','failed unit appears first');
    expect((await text('.live-topology')).includes('1 of 14 checked'),'active total reconciles with displayed service inventory');
    await searchUnit('PEP');
    await click('[data-action=LIVE_REVIEW_ISSUES]');
    equal(await count('[data-unit-row]'),1,'verdict opens the issue filter and clears old search');
    equal(await focused(),'LIVE_FILTER','verdict action moves focus to the issue filter');
    equal(await text('.live-service-table tbody th'),'kargus-assess.service','issue filter omits units merely missing');

    await click('[data-action=LIVE_UNIT]');
    expect((await text('.live-unit-detail')).includes('exit-code'),'failed unit exposes its exact result');
    equal(await focused(),'LIVE_UNIT','opening a unit preserves row focus');
    await shot('controlled-failed-unit');
    await click('[data-action=LIVE_UNIT]');
    equal(await count('.live-unit-detail'),0,'same control closes the details');
    await click('[data-action=LIVE_FILTER][data-value=other]');
    equal(await count('[data-unit-row]'),13,'other states includes failed and missing units');
    equal(await focused(),'LIVE_FILTER','filter changes retain keyboard focus');
    await click('[data-action=LIVE_FILTER][data-value=active]');
    equal(await text('.live-service-table tbody th'),'kargus-obs.service','active filter scopes to the active unit');
    await click('[data-action=LIVE_UNIT]');
    expect((await text('.live-unit-detail')).includes('67,108,864'),'service numbers are grouped without changing units');
    expect((await text('.live-unit-detail')).includes('Systemd on kargus-demo'),'unit detail exposes its source');
    await searchUnit('PEP');
    equal(await count('[data-unit-row]'),0,'search and state filter compose');
    await click('[data-action=LIVE_CLEAR_SEARCH]');
    equal(await count('[data-unit-row]'),14,'empty-state action clears the search and filter');
    equal(await focused(),'LIVE_QUERY','clearing returns focus to search');
    await searchUnit('KARGUS-OBS');
    equal(await count('[data-unit-row]'),1,'case-insensitive search scopes inventory');
    equal(await focused(),'LIVE_QUERY','typing leaves focus in search');
    equal(await count('.live-unit-detail'),1,'selection follows its ID through filtering');
    await click(gap);
    await click('[data-action=LIVE_REFRESH]');
    equal(await text('[data-action=LIVE_REFRESH]'),'Refreshing…','manual refresh indicates it is in progress');
    await page.eval(()=>{
      const input=document.querySelector('[data-action=LIVE_QUERY]');
      input.focus();
      input.setSelectionRange(1,2);
    });
    const waitForRefresh=async()=>{
      const deadline=Date.now()+5000;
      while(await text('[data-action=LIVE_REFRESH]')!=='Refresh'&&Date.now()<deadline)await delay(70);
    };
    await waitForRefresh();
    equal(await text('[data-action=LIVE_REFRESH]'),'Refresh','refresh finishes');
    equal(await count('[data-unit-row]'),1,'refresh preserves search');
    equal(await count('.live-unit-detail'),1,'refresh keeps the inspected unit open');
    equal(await focused(),'LIVE_QUERY','refresh preserves focused search');
    expect(await page.eval(()=>document.activeElement.selectionStart===1&&document.activeElement.selectionEnd===2),'refresh preserves the search caret');
    expect(await page.eval(sel=>document.querySelector(sel).parentElement.open,gap),'refresh preserves the open explanation');
    for(const width of [1024,390,320]){
      await setViewport({width,height:844});
      expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'sampled service table fits at '+width);
      expect(await page.eval(()=>{
        const table=document.querySelector('.live-service-scroll');
        return table.scrollWidth===table.clientWidth;
      }),'service details need no horizontal scroll at '+width);
      if(width===390){
        await page.eval(()=>document.querySelector('.live-unit-detail').scrollIntoView({block:'end'}));
        await shot('controlled-service-inspection-mobile');
      }
    }
    await setViewport({width:1440,height:900});
    await page.eval(()=>window.scrollTo(0,0));
    await shot('controlled-service-inspection');
    readingUnavailable=true;
    await click('[data-action=LIVE_REFRESH]');
    await waitForRefresh();
    equal(await count('.live-unit-detail'),0,'unavailable sample removes old unit details');
    expect((await text('.live-condition h2')).includes('unavailable'),'unavailable sample explains data loss');
    // Complete a newer valid poll while the analyst holds a historical sample.
    readingUnavailable=false;
    await click('[data-action=LIVE_REFRESH]');
    await click('[data-action=OPEN_HISTORY]');
    equal(await text('.statusbar strong'),'Forensic inspection','forensic state is explicit');
    const pickSample=index=>page.eval(index=>{
      const picker=document.querySelector('[data-action=SAMPLE_PICK]');
      picker.value=String(index);
      picker.dispatchEvent(new Event('change',{bubbles:true}));
    },index);
    await pickSample(0);
    equal(await count('.live-service-table'),1,'old sampled reading is inspectable after collector failure');
    const archivedTime=await text('.sample-tools time');
    await click('[data-action=WORKSPACE][data-value=kernel]');
    equal(await text('.sensor-readings dd'),'Enabled','validated kernel module membership is visible at the selected time');
    expect((await text('.sensor-readings')).includes('Attached K-ARGUS hooksUnknown'),'absent hook readings remain unknown');
    expect((await text('.domain-units')).includes('kargus-obs.service'),'kernel workspace uses sampled observer rows');
    await delay(latency+300);
    equal(await text('.sample-tools time'),archivedTime,'background refresh and workspace navigation preserve forensic time');
    await click('[data-action=EXIT_HISTORY]');
    equal(await count('.domain-units'),1,'return to live restores the newest inventory');
    expect((await text('.domain-sheet footer')).includes('UTC'),'return to live shows collector time');
    await click('[data-action=WORKSPACE][data-value=services]');
    readingUnavailable=false;
    await page.eval(()=>{
      const now=Date.now;
      window.restoreInspectionTestClock=()=>{Date.now=now;delete window.restoreInspectionTestClock;};
      Date.now=()=>now()+29_300;
    });
    try {
      await click('[data-action=LIVE_REFRESH]');
      await waitForRefresh();
      equal(await count('.live-service-table'),1,'near-expiry reading initially shows its inventory');
      const expiryDeadline=Date.now()+2500;
      while(await count('.live-service-table') && Date.now()<expiryDeadline)await delay(50);
      equal(await text('.live-condition h2'),'Inspection sample expired','sample expires between polls');
      equal(await count('.live-unit-detail'),0,'expired snapshot loses all current service details');
    } finally {
      await page.eval(()=>window.restoreInspectionTestClock());
    }
    const previousTime=await page.eval(()=>document.querySelector('.live-topology time').dateTime);
    for(const alter of [value=>({...value,checkedAt:new Date(Date.now()+60_000).toISOString()}),
      value=>({...value,services:[]}),value=>({...value,lifecycle:'stopped'})]){
      alterReading=alter;
      await click('[data-action=LIVE_REFRESH]');
      await waitForRefresh();
      equal(await text('.live-condition h2'),'Collector snapshot rejected','invalid response cannot publish a verdict');
      equal(await count('.live-service-table'),0,'invalid envelope exposes no current service data');
      equal(await page.eval(()=>document.querySelector('.live-topology time').dateTime),previousTime,'last accepted reading retains its timestamp');
    }
    await page.send('Fetch.disable');
  }
  await click('.workbench-nav [data-value=cell]');
  equal(await text('h1'),'Cell 07 dashboard','explicit replay opens the topology dashboard');
  expect((await text('.dashboard-health')).includes('node-09 stale'),'health identifies the stale node');
  equal(await text('.dashboard-coverage strong'),'9/10','reporting count follows the fixture');
  expect((await text('.dashboard-health')).includes('2 unconfirmed peer links'),'health identifies missing peer authentication');
  await click('.workbench-nav [data-value=recorded]');
  expect((await text('.statusbar')).includes('Recorded native evidence'),'mode is labeled recorded native');
  expect((await text('.recorded-page')).includes('1 logical node · 1 Linux kernel'),'native scope is explicit');
  equal(await count('.timeline,.mesh-svg,.coverage-rail'),0,'synthetic cursor, topology, and coverage stay out of native results');
  expect((await text('.recorded-proof')).includes('100.820 ms'),'recorded refusal shows the observation window');
  expect((await text('.recorded-facts')).includes('Unknown · count unavailable'),'unknown event loss remains unknown');
  await shot('recorded-refusal');
  await click('.recorded-source summary');
  expect(await page.eval(()=>document.querySelector('.recorded-source').open),'source provenance can be opened');
  await click('.console-tabs [data-index="1"]');
  expect((await text('.recorded-proof')).includes('same-process recovery'),'normal case shows recovery');
  expect((await text('.recorded-page')).includes('107 → 122'),'normal case shows measured bystander heartbeats');
  expect(await page.eval(()=>document.querySelector('.recorded-source').open),'case switch preserves source disclosure');
  await shot('recorded-recovery');
  await click('.workbench-nav [data-value=cell]');
  expect((await text('.statusbar')).includes('Synthetic replay'),'return to dashboard restores explicit synthetic mode');
  equal(await text('.timeline-clock strong'),'16:24:14','recorded cases do not change synthetic time');
  await click('[data-action=OPEN_ISSUES]');
  equal(await text('h1'),'Operations console','health opens console in the same app');
  equal(await count('.console-records tbody tr'),3,'issue list matches dashboard count');
  await click('.console-record[data-id=node-09]');
  equal(await text('.inspector h2'),'node-09','issue opens its source inspector');
  await click('.inspector-dismiss');
  equal(await text('.inspector h2'),'Record inspector','closing clears the visible inspector');
  equal(await focused(),'NODE','close returns to issue control');
  await click('.console-record[data-id=node-09]');
  await click('.console-record[data-id=node-09]');
  equal(await text('.inspector h2'),'Record inspector','clicking an expanded record collapses it');
  equal(await focused(),'NODE','collapse preserves focus on the row');
  await click('.console-record[data-id=node-09]');
  await click('.console-record[data-id="node-07:node-09"]');
  await click('.inspector-dismiss');
  expect(await page.eval(()=>document.activeElement.dataset.id==='node-07:node-09'),'closing focuses the most recently inspected row');
  await click('.console-record[data-id=node-09]');
  await page.eval(()=>{
    const search=document.querySelector('[data-action=CONSOLE_QUERY]');
    search.focus();
    search.value='no matching fixture';
    search.setSelectionRange(0,2);
    search.dispatchEvent(new Event('input',{bubbles:true}));
  });
  equal(await count('.console-empty'),1,'search removes the selected row');
  equal(await text('.inspector h2'),'Record inspector','inspector does not show a filtered-out record');
  expect(await page.eval(()=>document.activeElement.dataset.action==='CONSOLE_QUERY'&&document.activeElement.selectionEnd===2),'filter closure keeps search focus and caret');
  await click('[data-action=CONSOLE_CLEAR]');
  await click('.console-tabs [data-value=endpoints]');
  equal(await count('.console-records tbody tr'),16,'paired endpoints match graph');
  expect((await text('.console-records')).includes('Workload session unconfirmed'),'fixture endpoint keeps session unknown');
  await page.eval(()=>{
    const picker=document.querySelector('[data-action=CONSOLE_SCOPE]');
    picker.value='node-09';
    picker.dispatchEvent(new Event('change',{bubbles:true}));
  });
  equal(await count('.console-records tbody tr'),2,'scope keeps only links touching the node');
  await page.eval(()=>{
    const search=document.querySelector('[data-action=CONSOLE_QUERY]');
    search.focus();
    search.value='node-10';
    search.dispatchEvent(new Event('input',{bubbles:true}));
  });
  equal(await count('.console-records tbody tr'),1,'search and node scope compose');
  equal(await focused(),'CONSOLE_QUERY','search preserves input focus');
  await page.eval(()=>{
    const search=document.querySelector('[data-action=CONSOLE_QUERY]');
    search.value='no matching fixture';
    search.dispatchEvent(new Event('input',{bubbles:true}));
  });
  equal(await count('.console-empty'),1,'search has a meaningful empty state');
  await click('[data-action=CONSOLE_CLEAR]');
  equal(await count('.console-records tbody tr'),16,'clear restores the full scoped list');
  await click('.console-tabs [data-value=resources]');
  expect((await text('.console-records')).includes('Measurement unavailable'),'resource evidence gap has no fake zero');
  await click('.console-tabs [data-value=evidence]');
  equal(await count('.console-records tbody tr'),4,'evidence has one observation and three evidence records');
  await click('.console-record[data-index="2"]');
  expect((await text('.inspector h2')).includes('Signed evidence relay'),'receipt opens exact selected record');
  equal(await text('.timeline-clock strong'),'16:24:14','receipt inspection does not change replay time');
  await click('[data-action=OPEN_TRACE_RECORD]');
  expect((await text('.trace-controls>.mono')).includes('STAGE 3/9'),'explicit pivot selects the exact stage');
  expect(await page.eval(()=>document.activeElement.matches('.step-chip[aria-current="step"]')),'receipt pivot focuses the selected stage');
  await click('[data-action=CLOSE_TRACE]');
  equal(await text('h1'),'Operations console','closing trace returns to origin workspace');
  expect(await page.eval(()=>document.activeElement.matches('.console-record[data-index="2"]')),'closing trace restores originating receipt focus');
  equal(await text('.timeline-clock strong'),'16:22:46','console follows the shared clock');
  equal(await count('.console-records tbody tr'),3,'console only shows history through selected stage');
  await click('.console-tabs [data-value=actions]');
  expect((await text('.console-empty')).includes('No action records'),'pre-authorization time has no future action');
  await click('.timeline-events [data-index="7"]');
  equal(await count('.console-records tbody tr'),4,'action ledger stops at commit before effect');
  await shot('console-actions');
  await page.eval(()=>{
    const picker=document.querySelector('[data-action=CONSOLE_SCOPE]');
    picker.value='node-09';
    picker.dispatchEvent(new Event('change',{bubbles:true}));
  });
  equal(await text('.console-outcome'),'No action case for the selected node.','unrelated node never inherits a global outcome');
  equal(await count('.console-records tbody tr'),0,'unrelated node has no action records');
  await click('[data-action=CONSOLE_CLEAR]');
  expect((await text('.console-outcome')).includes('node-03 · COMMITTED'),'clearing scope restores the actual case owner');

  await click('.console-tabs [data-value=paths]');
  equal(await count('.console-records tbody tr'),8,'paths lists each receipt through the commit');
  await click('.workbench-nav [data-value=cell]');
  await click('[data-action=RESET]');
  equal(await count('.mesh-page .mesh-node'),10,'complete neighborhood');
  equal(await count('.mesh-page .mesh-link'),16,'peer links');
  expect(await page.eval(()=>{
    const rect=sel=>document.querySelector(sel).getBoundingClientRect();
    const graph=rect('.graph-canvas'), aperture=rect('.hole-circle');
    const inside=[...document.querySelectorAll('.mesh-page .node-disc')].every(el=>{
      const dot=el.getBoundingClientRect();
      return dot.left>=graph.left&&dot.right<=graph.right&&dot.top>=graph.top&&dot.bottom<=graph.bottom;
    });
    return inside&&aperture.left>=graph.right;
  }),'aperture does not overlay graph nodes');
  expect(await page.eval(()=>{
    const rect=sel=>document.querySelector(sel).getBoundingClientRect();
    const clock=rect('.timeline-clock'), tracks=rect('.timeline-tracks'), events=rect('.timeline-events');
    return Math.abs(rect('.left-rail').right-clock.right)<1 && Math.abs(rect('.main-view').left-tracks.left)<1
      && tracks.right<=events.left && document.querySelector('.inspector').hidden;
  }),'timeline aligns with the workspace rail and the closed drawer consumes no column');
  expect(await page.eval(()=>{
    const left=parseFloat(getComputedStyle(document.querySelector('.track-cursor')).left);
    return Number.isFinite(left)&&left>100;
  }),'clock cursor is laid out under the active CSP');
  await shot('dashboard-light');
  await click('[data-action=THEME]');
  expect(await page.eval(()=>document.querySelector('.workbench').classList.contains('theme-dark')),'dark theme');
  equal(await focused(),'THEME','theme keeps focus');
  await shot('dashboard-dark');
  await click('[data-action=THEME]');
  await click('.focus-toggle');
  expect(await page.eval(()=>document.querySelector('.main-view').getBoundingClientRect().left<10),'focus expands canvas');
  await click('.focus-toggle');
  expect(await page.eval(()=>document.querySelector('.main-view').getBoundingClientRect().left>180),'focus control restores rail');

  await click('.mode-picker [data-value=section]');
  equal(await count('.hole-section .pipeline-stage'),5,'section cut exposes all five local trust stages');
  await click('.hole-section .pipeline-stage[data-value=O2]');
  equal(await count('.hole-section [data-value=O2].is-active'),1,'section stage selection is visible');
  await click('.mode-picker [data-value=seam]');
  expect((await text('.hole-seam')).includes('Select a peer link'),'connection seam needs an explicit edge');
  await click('.mesh-page .mesh-link[data-id="node-03:node-05"]');
  expect((await text('.hole-seam')).includes('node-03 — node-05'),'connection seam follows the selected edge');
  await click('.mode-picker [data-value=aperture]');
  await click('.mesh-page .mesh-node[data-id=node-03]');
  equal(await count('.hole-circle'),1,'aperture is restored by node selection');

  await click('[data-action=LENS][data-value=evidence]');
  equal(await count('.mesh-page .mesh-link'),2,'evidence shows only the two recorded links');
  await click('.mesh-page .mesh-link[data-id="node-05:node-07"]');
  expect((await text('.inspector-content')).includes('node-05 → node-07'),'relay details show signed direction');
  await click('.timeline-events [data-index="0"]');
  equal(await count('.mesh-page .mesh-link'),0,'evidence obeys historical cursor');
  equal(await count('.inspector.open'),0,'rewinding before the selected relay closes its details');
  await click('[data-action=LENS][data-value=workload]');
  equal(await count('.mesh-page .mesh-link'),0,'workload never shows peer traffic as a workload session');
  equal(await count('.mesh-page .local-event[data-id=node-03]'),1,'workload marks the source');
  await click('[data-action=LENS][data-value=authority]');
  equal(await count('.mesh-page .local-event'),0,'authority absent before proposal');
  await click('.timeline-events [data-index="5"]');
  equal(await count('.mesh-page .local-event[data-id=node-03]'),1,'authority marks the local path only');
  expect((await text('.graph-caption')).includes('target decision pending'),'issuance cannot report target admission');
  await click('[data-action=LENS][data-value=peering]');
  await click('.mesh-page .unknown-link');
  expect((await text('.inspector-content')).includes('Authentication status is unavailable'),'unknown peer status stays unknown');
  await click('.mesh-page .mesh-node[data-id=node-07]');
  equal(await text('.inspector h2'),'node-07','peer node inspector');
  await click('.inspector [data-value=deep]');
  expect((await text('.node-page')).includes('LOCAL ANCESTRY UNAVAILABLE'),'peer has no fabricated ancestry');
  await click('.mode-picker [data-value=aperture]');
  await click('.mesh-actions [data-value=fleet]');
  expect((await text('.fleet-page h1')).includes('5,000'),'fleet aggregate remains explicitly modeled');
  expect(await page.eval(()=>{
    const bar=document.querySelector('.bar-track [data-coverage]');
    return bar.getBoundingClientRect().width>0;
  }),'fleet coverage bar lays out under the active CSP');
  await click('.region-card[data-id=us-east]');
  expect((await text('.region-page')).includes('Inspectable neighborhood'),'region leads to the modeled cell');
  await click('.region-page [data-action=CELL]');
  await click('.left-rail [data-value=operations]');
  await click('.ops-page [data-id=crypto]');
  expect((await text('.ops-page')).includes('Node 03 · evidence signature'),'assurance tabs switch records');
  await click('.ops-page [data-value=cell]');
  await click('.mesh-actions [data-action=TRACE_START]');
  expect(await page.eval(()=>document.activeElement.matches('#main-content h1')),'new workspace heading receives focus');
  await jump(6);
  equal(await text('.result-state strong'),'ADMITTED','selected target decision says admitted');
  equal(await text('.rail-outcome'),'ADMITTED','left rail and trace agree');
  await jump(8);
  equal(await text('.result-state strong'),'EFFECT OBSERVED','effect uses its separate receipt');
  await click('[data-action=TRACE_PLAY]');
  expect((await text('.trace-controls>.mono')).includes('STAGE 1/9 · 16:22:41'),'playing at end restarts cursor');
  expect((await text('.timeline-clock strong'))==='16:22:41','restart also resets shared clock');
  equal(await text('.result-state strong'),'NOT ISSUED','restart clears the effect state');
  await click('[data-action=TRACE_PLAY]');
  await jump(2);
  equal(await count('.scene-mesh .flow-edge-marker.is-current[data-index="2"]'),1,'paused relay has a static marker');
  equal(await count('.scene-mesh animateMotion'),0,'paused relay does not animate');
  await shot('dashboard-trace');
  await jump(8);
  await click('[data-action=TRACE_PATH]');
  equal(await text('.result-state strong'),'LOCALLY VETOED','veto replaces effect');
  equal(await count('.trace-step-row .step-chip'),7,'veto cuts off commit and effect');
  equal(await text('.trace-step-title strong'),'Target-local veto','veto has a matching receipt title');
  expect((await text('.timeline-events')).includes('O6 veto'),'timeline offers the refusal jump');
  await shot('dashboard-veto');
  await click('.replay-nav [data-value=console]');
  await click('.console-tabs [data-value=actions]');
  expect((await text('.console-records')).includes('Locally vetoed'),'operations shows the same veto');
  equal(await count('.console-record[data-index="7"]'),0,'veto cannot show a commit receipt');
  equal(await count('.console-record[data-index="8"]'),0,'veto cannot show an effect receipt');
  await click('.replay-nav [data-value=trace]');
  await jump(5);
  await click('[data-action=TRACE_PLAY]');
  const stop=Date.now()+4000;
  while(await text('.result-state strong')!=='LOCALLY VETOED'&&Date.now()<stop)await delay(60);
  equal(await text('.result-state strong'),'LOCALLY VETOED','playback reaches the refusal');
  expect((await text('[data-action=TRACE_PLAY]')).includes('PLAY'),'autoplay stops on veto');
  equal(await focused(),'TRACE_PLAY','playback redraw retains keyboard focus on control');

  for(const [width,height] of [[1440,900],[1024,768],[768,900],[390,844],[320,760]]){
    await page.setViewport({width,height});
    await load();
    expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'document fits at '+width);
    expect(await page.eval(()=>{
      const region=document.querySelector('.main-view').getBoundingClientRect();
      const trigger=document.querySelector('.mesh-actions [data-action=TRACE_START]').getBoundingClientRect();
      return trigger.width>0&&trigger.bottom<=Math.min(region.bottom,innerHeight);
    }),'Run trace reachable at '+width);
    if(width<=980){
      await page.eval(()=>document.querySelector('.mesh-node[data-id=node-07]').focus({preventScroll:true}));
      await key('Enter','Enter',13);
      equal(await focused(),'INSPECTOR_CLOSE','drawer receives keyboard focus at '+width);
      equal(await text('.inspector h2'),'node-07','drawer shows selected node at '+width);
      await key('Escape','Escape',27);
      equal(await focused(),'NODE','Escape returns to SVG node at '+width);
    }
    if(width<=720){
      const pickNode=()=>page.eval(()=>{
        const picker=document.querySelector('[data-action=NODE_PICK]');
        if(picker.value==='node-07')return false;
        picker.focus();
        picker.value='node-07';
        picker.dispatchEvent(new Event('change',{bubbles:true}));
        return true;
      });
      expect(await pickNode(),'picker selects the already inspected node at '+width);
      equal(await text('.inspector h2'),'node-07','picker opens its node at '+width);
      await key('Escape','Escape',27);
      expect(await pickNode(),'picker can open the same node again at '+width);
      await key('Escape','Escape',27);
      await click('.workbench-nav [data-value=recorded]');
      await click('.console-tabs [data-index="1"]');
      expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'recorded results fit at '+width);
      expect((await text('.recorded-facts')).includes('Unknown · count unavailable'),'recorded loss remains readable at '+width);
      if(width===390)await shot('recorded-mobile');
      await click('.workbench-nav [data-value=cell]');
      await click('[data-action=OPEN_ISSUES]');
      equal(await count('.console-records tbody tr'),3,'phone opens the same issue list at '+width);
      expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'operations fits at '+width);
      expect(await page.eval(()=>{
        const row=document.querySelector('.console-records tbody tr:nth-child(2)');
        const status=row.querySelector('.console-status');
        return row.getBoundingClientRect().width>=status.getBoundingClientRect().width&&
          status.getBoundingClientRect().height<=26;
      }),'phone issue status stays readable at '+width);
      await click('.console-record[data-id=node-09]');
      equal(await focused(),'INSPECTOR_CLOSE','phone issue drawer receives focus');
      expect(await page.eval(()=>document.querySelector('#record-inspector').getAttribute('aria-modal')==='true'
        &&document.querySelector('.main-view').inert),'phone inspector owns focus while open');
      await page.eval(()=>{
        const drawer=document.querySelector('#record-inspector');
        const tabStops=[...drawer.querySelectorAll('button,[tabindex="0"]')]
          .filter(element=>!element.disabled && element.tabIndex>=0 && element.getClientRects().length);
        tabStops.at(-1).focus();
      });
      await key('Tab','Tab',9);
      expect(await page.eval(()=>document.activeElement.matches('#record-inspector a[href^="#/replay/inspect/"]')),
        'the exact replay link is the last phone inspector tab stop');
      await key('Tab','Tab',9);
      equal(await focused(),'INSPECTOR','Tab wraps inside the mobile inspector');
      await key('Escape','Escape',27);
      equal(await focused(),'NODE','phone issue drawer restores focus');
      if(width===390)await shot('console-mobile');
      await click('.console-tabs [data-value=evidence]');
      await click('.console-record[data-index="2"]');
      await click('[data-action=OPEN_TRACE_RECORD]');
      expect((await text('.trace-controls>.mono')).includes('STAGE 3/9'),'phone receipt opens the exact replay step');
      expect(await page.eval(()=>document.documentElement.scrollWidth<=innerWidth),'phone replay fits at '+width);
      await click('[data-action=CLOSE_TRACE]');
      expect(await page.eval(()=>document.querySelector('.console-tabs [aria-current]').dataset.value==='evidence'),'phone trace closes to the originating tab');
    }
    if(width===390){await load();await shot('dashboard-mobile');}
  }
  await page.setViewport({width:390,height:844});
  await load();
  await click('.mode-picker [data-value=section]');
  await click('.hole-section [data-value=deep]');
  await page.eval(()=>{
    const stage=document.querySelector('.node-page [data-action=STAGE][data-value=O6]');
    stage.scrollIntoView({block:'nearest',inline:'nearest'});
  });
  await click('.node-page [data-action=STAGE][data-value=O6]');
  expect(await page.eval(()=>{
    const p=document.querySelector('.node-page .pipeline');
    const b=p.querySelector('[aria-pressed=true]');
    return b.dataset.value==='O6' && b.getBoundingClientRect().right<=p.getBoundingClientRect().right+1;
  }),'last stage stays visible after redraw on a phone');
  await click('.mini-graph .mesh-node[data-id=node-07]');
  expect((await text('.inspector-record')).includes('REPORTING FEED FRESH'),'node inspector reports feed freshness separately');
  equal(await count('.inspector .status-good'),0,'unavailable local evidence cannot have a success badge');
  await click('.inspector [data-value=deep]');
  equal(await count('[aria-modal=true]'),0,'opening the current node dismisses its minimap drawer');
  expect(await page.eval(()=>document.activeElement===document.querySelector('.node-page h1')),'full node heading receives focus after drawer closes');
  await click('.node-page [data-value=cell]');
  equal(await count('.hole-section'),1,'Back to mesh restores the section cut');
  await click('.mesh-actions [data-value=fleet]');
  await click('.fleet-page [data-value=operations]');
  expect(await page.eval(()=>document.querySelector('[role=tab][aria-selected=true]').offsetWidth>0),'assurance is reachable with hidden rails');
  await click('.ops-page [data-id=coverage]');
  for(const [name,code,id] of [['End',35,'crypto'],['ArrowRight',39,'coverage'],['ArrowLeft',37,'crypto'],['Home',36,'coverage']]){
    await key(name,name,code);
    equal(await page.eval(()=>document.activeElement.dataset.id),id,'assurance keyboard focus '+name);
    equal(await page.eval(()=>document.querySelector('[role=tabpanel]').getAttribute('aria-labelledby')),'domain-'+id,'visible assurance panel '+name);
  }
  await click('.replay-nav [data-value=console]');
  await click('.console-tabs [data-value=evidence]');
  await click('.console-record[data-index="3"]');
  expect((await text('.inspector-record')).includes('Sending peer node-05'),'hop two identifies its actual sending peer');
  await click('[data-action=OPEN_TRACE_RECORD]');
  expect((await text('.scene-local .eyebrow')).includes('node-05 → node-07'),'trace identifies the selected hop');
  await click('.workbench-nav [data-value=cell]');
  await click('.mode-picker [data-value=section]');
  equal(await count('.hole-section'),1,'section cut recovers from a receipt selection');
  const headerGeometry=()=>page.eval(()=>[...document.querySelectorAll('.app-header button')].map(button=>{
    const {x,y,width,height}=button.getBoundingClientRect();
    return [button.textContent.trim(),x,y,width,height];
  }));
  for(const [width,height] of [[1280,720],[1366,768],[1440,900]]){
    await page.setViewport({width,height});
    await open();
    const baseline=await headerGeometry();
    for(const [nav,screen,source] of [['workbench-nav','recorded','Recorded evidence'],
      ['workbench-nav','cell','Synthetic replay'],['replay-nav','console','Synthetic replay'],
      ['replay-nav','trace','Synthetic replay'],['workbench-nav','live','Console']]){
      await click('.'+nav+' [data-value='+screen+']');
      equal(JSON.stringify(await headerGeometry()),JSON.stringify(baseline),'global header geometry stays fixed on '+screen+' at '+width);
      equal(await text('.workbench-nav [aria-current]'),source,'active source on '+screen+' at '+width);
      if(screen==='cell'){
        expect(await page.eval(()=>{
          const marks=[...document.querySelectorAll('.event-dot')];
          return marks.length>=7 && marks.every(mark=>{
            const r=mark.getBoundingClientRect();
            return r.width>=24 && r.height>=24 && [[1,1],[r.width-1,r.height-1],[r.width/2,r.height/2]].every(
              ([x,y])=>document.elementFromPoint(r.left+x,r.top+y)===mark);
          });
        }),'replay targets receive hits across their full area at '+width);
      }
      if(screen==='cell'){
        expect(await page.eval(()=>{
          const rect=selector=>document.querySelector(selector).getBoundingClientRect();
          return rect('.graph-legend').bottom<=rect('.main-view').bottom+1 &&
            rect('.timeline-axis').bottom<=innerHeight+1 && rect('.timeline').bottom<=innerHeight+1;
        }),'default topology legend and timeline fit within laptop height '+height);
      }
    }
  }
  expect(requests.length>0&&requests.every(request=>url.startsWith('file:')?request===url:request.startsWith(new URL(url).origin+'/')),'all requests stay local');
  assert.deepEqual(page.consoleErrors,[],'Chrome console errors');
  checks++;
  console.log('Chrome passed '+checks+' assertions against '+(url.startsWith('file:')?'standalone preview':'editable server')+'.');
}finally{
  await browser.close();
}
