import { workspaceGroups, workspaceMatches, finderResults } from './workspace-finder.js';
import { liveTelemetry } from './live-telemetry.js';
import { initialState, transition, validateFixture } from './state.js';
import { currentInspection, inspectionSourceBoundary, orderedInspection, readInspectionResponse } from './inspection-contract.js';
import { observedCollectorAnalytics } from './observed-analytics.js';
import { analyticMilestone } from './analytics.js';
import { dualTemporalBanner, inspectionCoverage, isLiveMode, render, sourceStatusBar } from './views.js';
import { enforceQueueCap, resetValidator } from './display-validator.js';
import { bindLiveSocket, collectorSummary, handleDisplayMessage, liveContent, liveServiceResults, viewedSample } from './live.js';
import { destinations, destinationResults, liveReceiptRows } from './destinations.js';
import { expireMeshReceipts } from './telemetry-contract.js';
import { endpointReadingRows, endpointReadingSummary } from './coverage-destination.js';
import { operatorRoute, readOperatorRoute, replayWorkspaceRoute } from './routes.js';
import { placeTimeline } from './timeline.js';
import { consoleResults, consoleSelectionVisible } from './console.js';
import { registerKargusComponents } from './helpers.js';
import { canUseLiveDemoApi, createDemoEventStream, fetchDemoRun, fetchDemoState, sendDemoCommand, uploadDemoWorkload } from './live-demo-api.js';

registerKargusComponents();

const root=document.querySelector('#app');
const problems=validateFixture();
if(problems.length) throw new Error(`Fixture truth-contract errors: ${problems.join('; ')}`);
const scrollRegions=['.main-view','.left-rail','.inspector','.timeline-events','.trace-step-row','.pipeline','.flow-table-wrap','.ld-table-wrap'];
const controlRegions=['.app-header','.kg-scrubber-slider-row','.kg-scrubber-track','.kg-milestone-buttons','.replay-nav','.console-tabs','.trace-detail-tabs','.policy-matrix-filters','.policy-matrix-scroll','.policy-sim-tabs','.enforce-funnel-toggle','.enforce-timeline-tracks','.collect-core-buttons','.collect-filter-bar','.dest-table','.dest-metrics','.component-flows','.flow-table','.node-checkpoints','.ld-subnav','.ld-telemetry-strip','.ld-presenter-bar','.ld-stage-strip','.ld-graph-wrap','.ld-table-wrap','.ld-lab-pillars','.ld-action-bar','.ld-context-bar','.main-view','.left-rail','.inspector','.timeline-tracks','.timeline-events'];
const desktopConsole=window.matchMedia('(min-width: 1100px)');
const canInspect=location.protocol==='http:'||location.protocol==='https:';
const THEME_STORAGE_KEY='kargus.theme';
const PALETTE_STORAGE_KEY='kargus.palette';
const REPLAY_STEP_ACTIONS=new Set(['TRACE_NEXT','TRACE_PREV','TRACE_JUMP','FORENSIC_PICK','TIME_PICK','TIME','INSPECT_TRANSFER']);
function readStoredAppearance(){
  try{
    const savedTheme=localStorage.getItem(THEME_STORAGE_KEY);
    const savedPalette=localStorage.getItem(PALETTE_STORAGE_KEY);
    return {
      ...(['light','dark','system'].includes(savedTheme)?{theme:savedTheme}:{}),
      ...(['mono','slate'].includes(savedPalette)?{palette:savedPalette}:{}),
    };
  }catch{
    return {};
  }
}
function syncStoredAppearance(theme,palette,clear=false){
  try{
    if(clear){
      localStorage.removeItem(THEME_STORAGE_KEY);
      localStorage.removeItem(PALETTE_STORAGE_KEY);
    }else{
      if(['light','dark','system'].includes(theme))localStorage.setItem(THEME_STORAGE_KEY,theme);
      if(['mono','slate'].includes(palette))localStorage.setItem(PALETTE_STORAGE_KEY,palette);
    }
  }catch{
    // Offline or restricted storage environments ignore persistence cleanly.
  }
}
function syncDocumentTheme(theme,palette='mono'){
  const rootEl=document.documentElement;
  if(!rootEl)return;
  rootEl.setAttribute('data-theme-mode',theme);
  rootEl.setAttribute('data-palette',palette);
  if(theme==='light'||theme==='dark')rootEl.setAttribute('data-theme',theme);
  else rootEl.removeAttribute('data-theme');
}
const storedAppearance=readStoredAppearance();
let state={...initialState(),...storedAppearance,screen:'live',...readOperatorRoute(location.hash),survey:{
  status:canInspect?'checking':'unavailable',reason:canInspect?'checking':'standalone'
},liveDemo:{
  snapshot:null,run:null,incident:null,interval:'all',sourceMode:'all',stageFilter:'all',
  filter:'',scenarioChoice:'incident',faultComponent:'obs',criticalCompare:false,
  offline:!canUseLiveDemoApi(),sseConnected:false,loading:false,notice:'',uploadStatus:'',error:''
}};
let inspectionRequest=null;
let inspectionTimer=null;
let expiryTimer=null;
let displayEventSource=null;
let displayRequest=null;
let displayQueue=[];
let liveDemoStream=null;
let liveDemoTimer=null;
let liveDemoDebounceTimer=null;
let liveDemoRequest=null;
let liveDemoPending=false;
let liveDemoSignature='';
let playback=null;
let inspectorOpener=null;
let traceReturnView=null;
let nativeOpener=null;
let nativePosition=null;
const queriesByDestination=new Map();
const openDisclosures=new Set();

const copyTimers = new WeakMap();
let lastCopyStatusMessage = '';
let lastLiveRefreshStatus = '';
let shortcutsOpener = null;

function legacyCopy(text) {
  const previousFocus = document.activeElement;
  const field = Object.assign(document.createElement('textarea'), { value: text });
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0;pointer-events:none';
  document.body.append(field);
  field.select();
  field.setSelectionRange(0, field.value.length);
  try {
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    field.remove();
    previousFocus?.focus?.({ preventScroll: true });
  }
}

function reportCopyOutcome(button, statusEl, ok, successMsg, failMsg) {
  if (button) {
    clearTimeout(copyTimers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', 'true');
  }
  const baseMessage = ok ? successMsg : failMsg;
  let message = baseMessage;
  if (message === lastCopyStatusMessage) message += '\u00A0';
  lastCopyStatusMessage = baseMessage;
  if (statusEl?.isConnected) {
    if (statusEl.textContent) {
      statusEl.textContent = '';
      requestAnimationFrame(() => {
        if (statusEl.isConnected) statusEl.textContent = message;
      });
    } else {
      statusEl.textContent = message;
    }
  }
  if (button) {
    copyTimers.set(button, setTimeout(() => {
      if (button.isConnected) {
        button.removeAttribute('data-copied');
        button.removeAttribute('data-failed');
      }
      if (statusEl?.isConnected) statusEl.textContent = '';
    }, 2000));
  }
}

async function copyWithFeedback(button, text, statusEl, { successMsg, failMsg, fallbackSelect } = {}) {
  if (!text) return;
  let copied = false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      copied = legacyCopy(text);
    }
  } else {
    copied = legacyCopy(text);
  }
  if (!copied && typeof fallbackSelect === 'function') fallbackSelect();
  reportCopyOutcome(button, statusEl, copied, successMsg, failMsg);
}

function updateRefreshStatusElement(text) {
  lastLiveRefreshStatus = text;
  const btn = root.querySelector('[data-action=LIVE_REFRESH]');
  let el = root.querySelector('#live-refresh-status, .live-refresh-status');
  const anchor = btn?.closest('.sample-tools') || btn;
  if (!el && anchor?.parentElement) {
    el = document.createElement('span');
    el.id = 'live-refresh-status';
    el.className = 'live-refresh-status fine-print';
    el.setAttribute('role', 'status');
    el.setAttribute('aria-live', 'polite');
    anchor.insertAdjacentElement('afterend', el);
  }
  if (el && el.textContent !== text) el.textContent = text;
}

function controlKey(element){
  if(!element?.hasAttribute('data-action'))return null;
  const scope=controlRegions.find(region=>element.closest(region));
  const {action,id,value,index}=element.dataset;
  return {scope,action,id,value,index};
}

function findControl(key){
  if(!key)return null;
  const parent=key.scope?root.querySelector(key.scope):root;
  return [...(parent?.querySelectorAll('[data-action]')||[])].find(element=>{
    const {action,id,value,index}=element.dataset;
    return action===key.action&&id===key.id&&value===key.value&&index===key.index
      &&!element.disabled&&element.getClientRects().length>0;
  });
}

function syncInspectorMode(){
  const inspector=root.querySelector('#record-inspector');
  if(!inspector)return;
  const modal=state.inspectorOpen && !(state.screen==='console' && desktopConsole.matches);
  root.querySelector('#kg-inspector-backdrop').hidden=!modal;
  for(const region of root.querySelectorAll('.skip-workspace,.app-header,.kg-banner,.kg-scrubber-bar,.statusbar,.left-rail,.main-view,.timeline'))region.inert=modal;
  if(modal){
    inspector.setAttribute('role','dialog');
    inspector.setAttribute('aria-modal','true');
    if(!inspector.contains(document.activeElement))inspector.querySelector('.inspector-dismiss')?.focus({preventScroll:true});
  }else{
    inspector.removeAttribute('role');
    inspector.removeAttribute('aria-modal');
  }
}

desktopConsole.addEventListener('change',syncInspectorMode);

function focusControl(element, caret){
  element?.focus({preventScroll:true});
  if(caret&&element?.type==='search')element.setSelectionRange(...caret);
}

function searchCaret(element){
  return element?.type==='search'?[element.selectionStart,element.selectionEnd]:null;
}

function paint({sameScreen=true,resetInspector=false,resetDisclosures=false}={}){
  const previousFocus=document.activeElement;
  const active=controlKey(previousFocus);
  const caret=searchCaret(previousFocus);
  const focusedDisclosure=previousFocus?.matches('summary')?previousFocus.parentElement.dataset.disclosure:null;
  const refreshing=sameScreen&&root.querySelector('.live-refresh[aria-disabled=true]');
  if(resetDisclosures)openDisclosures.clear();
  else for(const disclosure of root.querySelectorAll('[data-disclosure]')){
    if(disclosure.open)openDisclosures.add(disclosure.dataset.disclosure);
    else openDisclosures.delete(disclosure.dataset.disclosure);
  }
  syncDocumentTheme(state.theme,state.palette);
  const chosenUploadFile=sameScreen&&state.screen==='live-demo'?root.querySelector('#ld-workload-file'):null;
  const pageScrollY=sameScreen&&state.screen==='live-demo'?window.scrollY:null;
  const offsets=scrollRegions.map(region=>[region,root.querySelector(region)?.scrollTop||0,root.querySelector(region)?.scrollLeft||0]);
  root.innerHTML=render(state);
  if(chosenUploadFile?.files?.length){
    const freshUpload=root.querySelector('#ld-workload-file');
    if(freshUpload)freshUpload.replaceWith(chosenUploadFile);
  }
  if(refreshing)showInspectionRefresh(true);
  else if(lastLiveRefreshStatus && state.screen==='live' && root.querySelector('[data-action=LIVE_REFRESH]')){
    const el=root.querySelector('#live-refresh-status, .live-refresh-status');
    if(el)el.textContent=lastLiveRefreshStatus;
    else updateRefreshStatusElement(lastLiveRefreshStatus);
  }
  const historyInit=root.querySelector('[data-action=OPEN_HISTORY]');
  if(historyInit){
    historyInit.title=historyInit.disabled
      ? 'Refresh twice to record history'
      : 'Inspect up to 60 collector readings retained in this browser session';
  }
  updateLibraryFilter();
  for(const disclosure of root.querySelectorAll('[data-disclosure]')){
    disclosure.open=openDisclosures.has(disclosure.dataset.disclosure);
    if(sameScreen&&disclosure.dataset.disclosure===focusedDisclosure)focusControl(disclosure.querySelector('summary'));
  }
  syncInspectorMode();
  if(root.querySelector('.timeline'))placeTimeline(root,state.time,state.timelineScale);
  for(const bar of root.querySelectorAll('[data-coverage]'))bar.style.width=bar.dataset.coverage+'%';
  const title=['live','live-demo'].includes(state.screen)?root.querySelector('.live-title h1').textContent:state.screen==='recorded'?'Recorded evidence':`${state.screen.toUpperCase()} · Synthetic`;
  document.title='K-ARGUS · '+(state.demo ? 'Demo · ' : '')+title;
  for(const [region,top,left] of offsets){
    const element=root.querySelector(region);
    if(!element||!sameScreen&&['.main-view','.pipeline'].includes(region)||resetInspector&&region==='.inspector')continue;
    element.scrollTop=top;
    element.scrollLeft=left;
  }
  if(pageScrollY!==null)window.scrollTo(0,pageScrollY);
  if(sameScreen&&active){
    const atStageBoundary=['TRACE_NEXT','TRACE_PREV'].includes(active.action) &&
      root.querySelector(active.scope==='.kg-scrubber-slider-row'?'#kg-scrubber-slider':'.step-chip[aria-current="step"]');
    focusControl(findControl(active)||atStageBoundary||root.querySelector('#main-content'),caret);
  }
}

function stopTimer(){
  if(playback!==null){clearInterval(playback);playback=null;}
}

function setupTimer(){
  stopTimer();
  if(state.screen!=='trace'||!state.playing)return;
  playback=setInterval(()=>{
    state=transition(state,{type:'TRACE_NEXT'});
    if(state.replayInspection || state.replayWorkspace)syncRoute(true);
    paint();
    if(!state.playing)stopTimer();
  },Math.round(1800/state.speed));
}

function announceInspection(message){
  const announcement=root.querySelector('.live-announcement');
  if(announcement && announcement.textContent!==message)announcement.textContent=message;
}

function paintInspection(survey){
  clearTimeout(expiryTimer);
  if(survey.source==='lima-systemd' && survey.checkedAt && ['sampled','offline','unavailable'].includes(survey.status)){
    const deadline=Math.min(Date.parse(survey.checkedAt)+30_000,survey.observer?.expiresAt ?? Infinity,
      survey.meshReceipts?.expiresAt ?? Infinity,...(survey.meshReceipts?.rows.map(row=>row.expiresAt)??[]));
    expiryTimer=setTimeout(expireInspection,Math.max(0,deadline-Date.now()));
  }
  let readings=state.readings ?? [];
  const previous=readings.findLast(item=>item.hostCounters && item.checkedAt<survey.checkedAt);
  const boundary=inspectionSourceBoundary(previous,survey);
  if(boundary)survey={...survey,boundary};
  if(survey.source==='lima-systemd' && !readings.some(item=>item.checkedAt===survey.checkedAt)){
    readings=[...readings,survey].sort((a,b)=>a.checkedAt.localeCompare(b.checkedAt)).slice(-60);
  }
  const lastGoodInspectionAt=survey.source==='lima-systemd' && survey.status==='sampled'
    ? survey.checkedAt : state.lastGoodInspectionAt;
  const coverage=inspectionCoverage(survey);
  const sourceChanged=boundary && survey.checkedAt!==state.survey.checkedAt;
  const announceCoverage=sourceChanged || coverage!==inspectionCoverage(state.survey);
  state={...state,survey,readings,lastGoodInspectionAt};
  if(state.archive)return;
  const sourceContext=root.querySelector('.statusbar');
  if(sourceContext){
    const nextBarHtml=sourceStatusBar(state);
    if(sourceContext.outerHTML!==nextBarHtml){
      const template=document.createElement('template');
      template.innerHTML=nextBarHtml;
      const nextBar=template.content.firstElementChild;
      const oldDds=[...sourceContext.querySelectorAll('.source-context dd')];
      const nextDds=nextBar?[...nextBar.querySelectorAll('.source-context dd')]:[];
      const oldTitle=sourceContext.querySelector(':scope > strong');
      const nextTitle=nextBar?.querySelector(':scope > strong');
      if(nextBar && oldTitle && nextTitle && sourceContext.className===nextBar.className && oldDds.length===nextDds.length){
        if(oldTitle.textContent!==nextTitle.textContent)oldTitle.textContent=nextTitle.textContent;
        oldDds.forEach((dd,idx)=>{
          if(dd.textContent!==nextDds[idx].textContent)dd.textContent=nextDds[idx].textContent;
        });
      }else{
        sourceContext.outerHTML=nextBarHtml;
      }
    }
  }
  const coverageStatus=root.querySelector('#inspection-coverage-announcement');
  if(coverageStatus && announceCoverage)coverageStatus.textContent=sourceChanged ? `${boundary} · ${coverage}` : coverage;
  const receipts=root.querySelector('#live-receipts');
  if(receipts){
    const focused=receipts.contains(document.activeElement);
    receipts.innerHTML=liveReceiptRows(survey.meshReceipts);
    if(focused)focusControl(receipts.querySelector('a')??root.querySelector('[data-action=LIVE_REFRESH]'));
  }
  const banner=root.querySelector('#kg-mode-banner.live');
  if(banner && !banner.contains(document.activeElement))banner.outerHTML=dualTemporalBanner(state);
  else if(banner){
    const replacement=document.createElement('template');
    replacement.innerHTML=dualTemporalBanner(state);
    for (const selector of ['.kg-banner-left', 'time']) {
      const old=banner.querySelector(selector), next=replacement.content.querySelector(selector);
      if(old&&next)old.replaceWith(next);
      else if(old)old.remove();
      else if(next)banner.querySelector('.kg-banner-right').append(next);
    }
  }
  const historyButton=root.querySelector('[data-action=OPEN_HISTORY]');
  if(historyButton){
    historyButton.disabled=!readings.length;
    historyButton.title=readings.length
      ? 'Inspect up to 60 collector readings retained in this browser session'
      : 'Refresh twice to record history';
  }
  const historyHint=root.querySelector('[data-history-hint]');
  if(historyHint)historyHint.hidden=readings.length>0;
  const summary=root.querySelector('#collector-summary');
  if(summary)summary.innerHTML=collectorSummary(survey,false);
  const telemetry=root.querySelector('#live-telemetry');
  if(telemetry){
    const focused=telemetry.contains(document.activeElement) ? document.activeElement : null;
    telemetry.innerHTML=liveTelemetry(state,survey);
    if(focused?.id)focusControl(document.getElementById(focused.id));
    else if(focused?.hasAttribute('aria-label'))focusControl([...telemetry.querySelectorAll('[aria-label]')].find(el=>el.getAttribute('aria-label')===focused.getAttribute('aria-label')));
  }
  const endpoints=root.querySelector('#endpoint-readings');
  if(endpoints){
    endpoints.innerHTML=endpointReadingRows(survey);
    root.querySelector('#endpoint-reading-summary').innerHTML=endpointReadingSummary(survey,false);
  }
  const accounting=root.querySelector('#observed-collector-analytics');
  if(accounting)accounting.innerHTML=observedCollectorAnalytics(state,survey);
  const target=root.querySelector('#live-observations');
  if(!target)return;
  const previousFocus=document.activeElement;
  const activeControl=target.contains(previousFocus)?controlKey(previousFocus):null;
  const caret=searchCaret(previousFocus);
  const previousVerdict=target.querySelector('#live-verdict')?.textContent;
  target.innerHTML=liveContent(survey,state);
  if(activeControl)focusControl(findControl(activeControl)||root.querySelector('[data-action=LIVE_REFRESH]'),caret);
  const verdict=target.querySelector('#live-verdict')?.textContent;
  if(!announceCoverage && verdict && verdict!==previousVerdict)announceInspection(verdict);
}

function paintServiceResults(announceCount=true){
  const results=root.querySelector('#live-service-results');
  const active=results.contains(document.activeElement)?controlKey(document.activeElement):null;
  results.innerHTML=liveServiceResults(viewedSample(state).services,viewedSample(state).checkedAt,state);
  if(active)(findControl(active)||root.querySelector('[data-action=LIVE_QUERY]')).focus({preventScroll:true});
  if(announceCount)announceInspection(results.querySelector('#live-service-count').textContent);
}

function showInspectionRefresh(refreshing){
  const button=root.querySelector('[data-action=LIVE_REFRESH]');
  if(!button)return;
  button.textContent=refreshing?'Refreshing…':'Refresh';
  button.setAttribute('aria-busy',String(refreshing));
  button.setAttribute('aria-disabled',String(refreshing));
}

function stopInspection(){
  clearTimeout(inspectionTimer);
  inspectionRequest?.abort();
  inspectionRequest=null;
  displayRequest?.abort();
  displayRequest=null;
  stopDisplayEventStream();
  stopLiveDemoSync();
  showInspectionRefresh(false);
}

function stopLiveDemoSync(){
  clearTimeout(liveDemoTimer);
  liveDemoTimer=null;
  clearTimeout(liveDemoDebounceTimer);
  liveDemoDebounceTimer=null;
  liveDemoPending=false;
  liveDemoRequest?.abort();
  liveDemoRequest=null;
  if(liveDemoStream){
    liveDemoStream.abort();
    liveDemoStream=null;
  }
}

function scheduleLiveDemoRefresh(delayMs=100){
  if(state.screen!=='live-demo'||!canUseLiveDemoApi()||document.hidden)return;
  if(liveDemoRequest){
    liveDemoPending=true;
    return;
  }
  clearTimeout(liveDemoDebounceTimer);
  liveDemoDebounceTimer=setTimeout(()=>{
    liveDemoDebounceTimer=null;
    refreshLiveDemo(false);
  },delayMs);
}

function liveDemoStateSig(demo){
  const snap=demo?.snapshot;
  const run=demo?.run;
  const inc=demo?.incident;
  return JSON.stringify([
    demo?.offline,
    demo?.sseConnected,
    demo?.loading,
    demo?.notice,
    demo?.uploadStatus,
    demo?.error,
    demo?.interval,
    demo?.sourceMode,
    demo?.stageFilter,
    demo?.filter,
    demo?.scenarioChoice,
    demo?.faultComponent,
    demo?.criticalCompare,
    snap?.environment?.status,
    snap?.environment?.readiness,
    snap?.environment?.live_probes,
    snap?.environment?.bpf_link,
    snap?.environment?.services,
    snap?.active_job,
    snap?.jobs?.length,
    snap?.runs?.length,
    run?.id,
    run?.status,
    run?.events?.length,
    run?.events?.at(-1)?.id,
    run?.structured_observations?.length,
    run?.decisions?.length,
    run?.effect?.passed,
    run?.packet?.record_sha256,
    inc?.id,
    inc?.events?.length,
    state.liveDemoRun,
    state.liveDemoPid,
    state.liveDemoTab,
  ]);
}

async function refreshLiveDemo(manual=false){
  if(state.screen!=='live-demo'||!canUseLiveDemoApi()||document.hidden)return;
  if(liveDemoRequest){
    liveDemoPending=true;
    return;
  }
  clearTimeout(liveDemoDebounceTimer);
  liveDemoDebounceTimer=null;
  const req=new AbortController();
  liveDemoRequest=req;
  if(manual){
    state={...state,liveDemo:{...state.liveDemo,loading:true}};
    paint({sameScreen:true});
  }
  try{
    const snapshot=await fetchDemoState(req.signal);
    if(liveDemoRequest!==req)return;
    const selectedRunId=state.liveDemoRun||(snapshot.runs?.[0]?.id||'');
    let run=null;
    let incident=null;
    if(selectedRunId){
      try{
        run=await fetchDemoRun(selectedRunId,req.signal);
        if(run?.parent_run_id){
          incident=await fetchDemoRun(run.parent_run_id,req.signal);
        }
      }catch{
        run=state.liveDemo?.run??null;
      }
    }
    if(liveDemoRequest!==req)return;
    const nextDemo={
      ...state.liveDemo,
      snapshot,
      run,
      incident,
      offline:false,
      loading:false,
      error:'',
    };
    const nextSig=liveDemoStateSig(nextDemo);
    state={...state,liveDemo:nextDemo,...(!state.liveDemoRun&&selectedRunId?{liveDemoRun:selectedRunId}:{})};
    if(nextSig!==liveDemoSignature||manual){
      liveDemoSignature=nextSig;
      if(!['SELECT'].includes(document.activeElement?.tagName)){
        paint({sameScreen:true});
      }
    }
  }catch(err){
    if(liveDemoRequest!==req||err?.name==='AbortError')return;
    const nextDemo={
      ...state.liveDemo,
      offline:true,
      loading:false,
      error:err?.message||'Local demo controller unavailable',
    };
    state={...state,liveDemo:nextDemo};
    const nextSig=liveDemoStateSig(nextDemo);
    if(nextSig!==liveDemoSignature||manual){
      liveDemoSignature=nextSig;
      paint({sameScreen:true});
    }
  }finally{
    if(liveDemoRequest===req){
      liveDemoRequest=null;
      clearTimeout(liveDemoTimer);
      if(state.screen==='live-demo'&&canUseLiveDemoApi()&&!document.hidden){
        if(liveDemoPending){
          liveDemoPending=false;
          liveDemoTimer=setTimeout(()=>refreshLiveDemo(false),25);
        }else{
          liveDemoTimer=setTimeout(()=>refreshLiveDemo(false),3000);
        }
      }else{
        liveDemoPending=false;
      }
    }
  }
}

function syncLiveDemoView(){
  if(state.screen!=='live-demo'||!canUseLiveDemoApi()||document.hidden){
    stopLiveDemoSync();
    return;
  }
  if(!liveDemoStream){
    liveDemoStream=createDemoEventStream({
      onEvent:()=>{scheduleLiveDemoRefresh(100);},
      onGap:()=>{
        state={...state,liveDemo:{...state.liveDemo,notice:'Event cursor refreshed; syncing latest snapshot.'}};
        scheduleLiveDemoRefresh(0);
      },
      onStatus:(connected)=>{
        if(state.liveDemo?.sseConnected!==connected){
          state={...state,liveDemo:{...state.liveDemo,sseConnected:connected}};
          if(state.screen==='live-demo')paint({sameScreen:true});
        }
      },
    });
  }
  refreshLiveDemo(false);
}

async function runLiveDemoCommand(command,payload={}){
  if(!canUseLiveDemoApi())return;
  const runPayload=['compare','proof'].includes(command)&&state.liveDemoRun&&!payload.parent_run_id
    ? {...payload,parent_run_id:state.liveDemoRun}
    : payload;
  try{
    state={...state,liveDemo:{...state.liveDemo,loading:true,notice:`Submitting ${command}…`}};
    paint({sameScreen:true});
    const job=await sendDemoCommand(command,runPayload);
    if(job?.run_id){
      state={...state,liveDemoRun:job.run_id};
      syncRoute(true);
    }
    state={...state,liveDemo:{...state.liveDemo,loading:false,notice:`Started ${command}. Streaming updates…`}};
    await refreshLiveDemo(true);
  }catch(err){
    state={...state,liveDemo:{...state.liveDemo,loading:false,notice:err?.message||`Command ${command} failed`}};
    paint({sameScreen:true});
  }
}

async function handleLiveDemoUpload(){
  const input=root.querySelector('#ld-workload-file');
  const file=input?.files?.[0];
  if(!file){
    state={...state,liveDemo:{...state.liveDemo,uploadStatus:'Choose a .sh, .py, or Linux ELF64 file first.'}};
    paint({sameScreen:true});
    return;
  }
  if(file.size>10*1024*1024){
    state={...state,liveDemo:{...state.liveDemo,uploadStatus:'Workload exceeds the 10 MiB size limit.'}};
    paint({sameScreen:true});
    return;
  }
  try{
    state={...state,liveDemo:{...state.liveDemo,loading:true,uploadStatus:`Uploading ${file.name} (${file.size} bytes)…`}};
    paint({sameScreen:true});
    const bytes=new Uint8Array(await file.arrayBuffer());
    let text='';
    for(let i=0;i<bytes.length;i+=32768){
      text+=String.fromCharCode(...bytes.subarray(i,i+32768));
    }
    const job=await uploadDemoWorkload(file.name,btoa(text));
    if(job?.run_id){
      state={...state,liveDemoRun:job.run_id};
      syncRoute(true);
    }
    state={...state,liveDemo:{...state.liveDemo,loading:false,uploadStatus:`Uploaded ${file.name}; execution started.`,notice:`Uploaded ${file.name}.`}};
    await refreshLiveDemo(true);
  }catch(err){
    state={...state,liveDemo:{...state.liveDemo,loading:false,uploadStatus:err?.message||'Upload failed'}};
    paint({sameScreen:true});
  }
}

function stopDisplayEventStream(){
  if(displayEventSource){
    if(typeof displayEventSource.abort==='function')displayEventSource.abort();
    else if(typeof displayEventSource.close==='function')displayEventSource.close();
    displayEventSource=null;
  }
}

function displayReadModelPath(){
  if(state.actionScenario)return `/display/v1/actions/${state.actionScenario}`;
  if(state.destination==='evidence')return '/display/v1/evidence/ev-auth-001';
  if(state.destination==='mesh-cost')return '/display/v1/mesh/links';
  if(state.destination==='lineage')return '/display/v1/graphs/evidence';
  if(state.destination==='workloads')return '/display/v1/workloads';
  return '/display/v1/overview';
}

function applyDisplayNotice(notice){
  state={...state,displayNotice:notice};
  const node=root.querySelector('#display-read-model');
  if(node){
    const badge=document.createElement('span');
    badge.className='status-tag status-warn';
    badge.textContent=String(notice?.type ?? '');
    node.replaceChildren(badge, document.createTextNode(notice?.reason ? ` ${notice.reason}` : ''));
  }
}

async function startDisplayEventStream(){
  if(!canInspect||state.demo||state.screen!=='live'||document.hidden||typeof fetch!=='function')return;
  if(displayEventSource)return;
  const controller=new AbortController();
  displayEventSource=controller;
  const onStreamEvent=(dataStr)=>{
    displayQueue=enforceQueueCap([...displayQueue,dataStr]);
    handleDisplayMessage(dataStr,(payload,meta)=>{
      if(meta.sourceReset||payload?.type==='source_reset'||payload?.reason==='source_reset'||payload?.reason==='resync_required'){
        resetValidator();
        state={...state,displayIncomplete:true,displayNotice:{type:'resync-required',reason:payload?.reason??'source_reset'}};
        syncDisplayReadModel();
        return;
      }
      if(payload?.type==='gap'||payload?.quality==='export_lag'){
        state={...state,displayIncomplete:true,displayNotice:{type:'resource-limited',reason:`Export lag (${payload?.dropped_decimal??'incomplete'})`}};
      }
    },(notice)=>{
      applyDisplayNotice(notice);
    });
  };
  try{
    const response=await fetch('/display/v1/events',{mode:'same-origin',cache:'no-store',headers:{Accept:'text/event-stream'},signal:controller.signal});
    const ctype=response.headers.get('content-type')||'';
    if(!response.ok||!ctype.includes('text/event-stream')||!response.body?.getReader){
      await response.body?.cancel?.().catch(()=>{});
      if(displayEventSource===controller)displayEventSource=null;
      return;
    }
    const reader=response.body.getReader();
    const decoder=new TextDecoder('utf-8');
    let buffer='';
    for(;;){
      const {value,done}=await reader.read();
      if(displayEventSource!==controller||done)break;
      buffer+=decoder.decode(value,{stream:true}).replace(/\r\n/g,'\n');
      let sep;
      while((sep=buffer.indexOf('\n\n'))>=0){
        const block=buffer.slice(0,sep);
        buffer=buffer.slice(sep+2);
        const dataLines=[];
        for(const line of block.split('\n')){
          if(line.startsWith('data:'))dataLines.push(line.slice(5).trimStart());
        }
        if(dataLines.length)onStreamEvent(dataLines.join('\n'));
      }
    }
  }catch{
    if(displayEventSource===controller)displayEventSource=null;
  }
}

async function syncDisplayReadModel(){
  if(!canInspect||state.demo||document.hidden||!(state.screen==='live'||state.screen==='cell'||state.screen==='node'||state.actionScenario))return;
  displayRequest?.abort();
  const request=new AbortController();
  displayRequest=request;
  const path=displayReadModelPath();
  try{
    const response=await fetch(path,{mode:'same-origin',cache:'no-store',signal:request.signal});
    if(displayRequest!==request)return;
    if(response.status===401){
      resetValidator();
      state={...state,sessionExpired:true,displayFeed:null,displayMeshLinks:null,displayGraph:null,displayAction:null,
        displayNotice:{type:'session-expired',reason:'Session expired (401), protected display state cleared.'}};
      paint();
      return;
    }
    if(!response.ok)return;
    const raw=await response.text();
    if(displayRequest!==request)return;
    let parsed;
    try{parsed=JSON.parse(raw);}catch{return;}
    if(!parsed||typeof parsed!=='object')return;
    if(state.actionScenario){
      const nextAction={...parsed,_scenario:state.actionScenario};
      if(JSON.stringify(nextAction)!==JSON.stringify(state.displayAction??null)){
        state={...state,sessionExpired:false,displayAction:nextAction};
        paint({sameScreen:true});
      }
      return;
    }
    if(parsed.comparable_clock_domain===false||Array.isArray(parsed.clock_domains)){
      const nextFeed={...(state.displayFeed&&typeof state.displayFeed==='object'?state.displayFeed:{}),comparable_clock_domain:parsed.comparable_clock_domain,clock_domains:parsed.clock_domains};
      if(JSON.stringify(nextFeed)!==JSON.stringify(state.displayFeed??null)){
        state={...state,sessionExpired:false,displayFeed:nextFeed};
        if(state.screen==='cell'||state.screen==='node')paint({sameScreen:true});
      }
      if(!parsed.record_id)return;
    }
    const isCollection=Array.isArray(parsed.items)||Array.isArray(parsed.series)||Array.isArray(parsed.links)||Array.isArray(parsed.nodes);
    if(isCollection){
      const boundedLinks=Array.isArray(parsed.links)?parsed.links.slice(0,200):null;
      const boundedGraph=Array.isArray(parsed.nodes)?{
        nodes:parsed.nodes.slice(0,100),
        edges:Array.isArray(parsed.edges)?parsed.edges.slice(0,300):[],
        totalNodes:parsed.nodes.length,
        totalEdges:Array.isArray(parsed.edges)?parsed.edges.length:0,
        depth:parsed.depth??null,
        complete:parsed.complete!==false,
        quality:parsed.quality??'fresh',
        hidden_count_decimal:parsed.hidden_count_decimal??null,
      }:null;
      const prevLinks=JSON.stringify(state.displayMeshLinks??null);
      const prevGraph=JSON.stringify(state.displayGraph??null);
      state={...state,sessionExpired:false,
        ...(boundedLinks?{displayMeshLinks:boundedLinks}:{}),
        ...(boundedGraph?{displayGraph:boundedGraph}:{})};
      if((boundedLinks && JSON.stringify(boundedLinks)!==prevLinks && state.destination==='mesh-cost')||
         (boundedGraph && JSON.stringify(boundedGraph)!==prevGraph && state.destination==='lineage')){
        if(!['INPUT','TEXTAREA','SELECT'].includes(document.activeElement?.tagName))paint({sameScreen:true});
      }
      return;
    }
    handleDisplayMessage(raw,(payload,meta)=>{
      if(meta.sourceReset){
        resetValidator();
      }
      const prevFeed=JSON.stringify(state.displayFeed??null);
      const nextFeed=payload;
      const shouldRepaint=JSON.stringify(nextFeed)!==prevFeed && (
        nextFeed?.quality==='redacted' ||
        nextFeed?.complete===false ||
        Boolean(nextFeed?.correlation) ||
        (typeof nextFeed?.record_id==='string' && nextFeed.record_id!=='local:overview:001' && nextFeed.record_id!=='ev-auth-001')
      );
      state={...state,sessionExpired:false,displayFeed:nextFeed};
      if(shouldRepaint && !['INPUT','TEXTAREA','SELECT'].includes(document.activeElement?.tagName))paint({sameScreen:true});
    },(notice)=>{
      applyDisplayNotice(notice);
    });
  }catch{
    // Ignore transient network aborts on view switches
  }finally{
    if(displayRequest===request)displayRequest=null;
  }
}

function expireInspection(){
  const {checkedAt,status}=state.survey;
  const now=Date.now();
  if(checkedAt&&state.survey.source==='lima-systemd'&&status!=='stale'&&now-Date.parse(checkedAt)>=30_000){
    paintInspection({status:'stale',reason:'stale',checkedAt});
  }else if(state.survey.observer && now>=state.survey.observer.expiresAt){
    const {observer,...remaining}=state.survey;
    paintInspection(expireMeshReceipts(remaining,now));
  }else{
    const current=expireMeshReceipts(state.survey,now);
    if(current!==state.survey)paintInspection(current);
  }
}

function syncInspectionView(){
  syncLiveDemoView();
  if(canInspect && !state.demo && !document.hidden && (state.screen==='live'||state.screen==='cell'||state.screen==='node'||Boolean(state.actionScenario))){
    syncDisplayReadModel();
    if(state.screen==='live')startDisplayEventStream();
    else stopDisplayEventStream();
  }else{
    stopDisplayEventStream();
  }
  if(isLiveMode({...state,archive:null}))refreshInspection();
  else{
    clearTimeout(inspectionTimer);
    inspectionRequest?.abort();
    inspectionRequest=null;
    showInspectionRefresh(false);
  }
}

async function refreshInspection(manual=false){
  if(!canInspect||!isLiveMode({...state,archive:null})||document.hidden)return;
  if(inspectionRequest){
    if(manual)showInspectionRefresh(true);
    return;
  }
  clearTimeout(inspectionTimer);
  expireInspection();
  const request=new AbortController();
  inspectionRequest=request;
  if(manual)showInspectionRefresh(true);
  const timeout=setTimeout(()=>request.abort(),12_000);
  let failure='connection-unavailable';
  try{
    const response=await fetch('/api/v1/inspection',{mode:'same-origin',cache:'no-store',signal:request.signal});
    if(!response.ok)throw new Error('inspection unavailable');
    failure='invalid-snapshot';
    const survey=currentInspection(await readInspectionResponse(response),Date.now());
    const ordered=orderedInspection(survey,state.readings?.at(-1));
    if(ordered?.reason==='source_reset'||inspectionSourceBoundary(state.readings?.at(-1),ordered)){
      resetValidator();
    }
    if(inspectionRequest===request){
      paintInspection(ordered);
      if(manual){
        const n=state.readings?.length ?? 0;
        const stamp=ordered.checkedAt ? ordered.checkedAt.slice(11,19)+' UTC' : '';
        const summary=ordered.status==='sampled'
          ? `Updated · ${n} ${n===1?'reading':'readings'}${stamp?` · ${stamp}`:''}`
          : `Checked · ${ordered.status}${stamp?` · ${stamp}`:''}`;
        updateRefreshStatusElement(summary);
      }
    }
  }catch{
    if(inspectionRequest===request){
      paintInspection({status:'unavailable',reason:request.signal.aborted?'connection-unavailable':failure,checkedAt:state.survey.checkedAt});
      if(manual)updateRefreshStatusElement('Refresh failed · collector unavailable');
    }
  }finally{
    clearTimeout(timeout);
    if(inspectionRequest===request){
      inspectionRequest=null;
      showInspectionRefresh(false);
      inspectionTimer=setTimeout(refreshInspection,4_000);
    }
  }
}

document.addEventListener('visibilitychange',()=>{
  if(document.hidden)stopInspection();
  else syncInspectionView();
});

function syncRoute(replace=false){
  if(state.replayLinkError && !['live','recorded'].includes(state.screen))return;
  const next=operatorRoute(state);
  if(location.hash!==next){
    const from=replace?history.state?.operatorFrom:location.hash;
    history[replace?'replaceState':'pushState']({operatorFrom:from},'',next);
  }
}

function resetMainScroll(){
  const mainView=root.querySelector('.main-view');
  if(mainView)mainView.scrollTop=0;
  window.scrollTo(0,0);
}

function focusPageHeading({preventScroll=true}={}){
  const heading=root.querySelector('#main-content h1') || root.querySelector('#main-content h2') || root.querySelector('#main-content');
  if(heading){
    heading.tabIndex=-1;
    heading.classList.add('route-focus-target');
    heading.focus({preventScroll});
  }
}

function focusDataSection(id){
  const section=document.getElementById(id);
  if(!section)return;
  if(section instanceof HTMLDetailsElement)section.open=true;
  const heading=section.querySelector('h2,h3,summary') ?? section;
  section.scrollIntoView({block:'start'});
  heading.tabIndex=-1;
  heading.focus({preventScroll:true});
}

function returnToRecord(){
  if(!nativePosition)return false;
  root.querySelector('.main-view').scrollTop=nativePosition.scrollTop;
  window.scrollTo(0,nativePosition.pageTop);
  const opener=findControl(nativeOpener);
  focusControl(opener);
  nativeOpener=null;
  nativePosition=null;
  return Boolean(opener);
}

window.addEventListener('hashchange',()=>{
  const route=readOperatorRoute(location.hash);
  if(!route || (!state.replayLinkError && operatorRoute(state)===location.hash))return;
  const switchingLens=state.screen==='live' && !state.demo && !route.demo && state.destination==='analytics' && route.destination==='analytics';
  const changingDemoView=(state.demo || route.demo) && (state.demo!==Boolean(route.demo) || state.destination!==route.destination);
  const returning=state.screen==='recorded' && route.screen==='live' && nativePosition?.route===location.hash;
  stopInspection();
  stopTimer();
  const fromList=route.screen==='recorded' && ((state.screen==='live' && Boolean(nativePosition)) ||
    (state.nativeOrigin && state.evidencePath && state.evidencePath===route.evidencePath));
  const returnAccess=history.state?.directAccess;
  const captureScope=returnAccess ? {fleetRun:returnAccess.fleetRun,fleetNode:returnAccess.fleetNode} : {};
  state={...state,demo:false,demoSelection:null,recordedIndex:false,deliverySection:undefined,custodyStage:undefined,playing:false,inspectorOpen:false,
    replayInspection:false,replayWorkspace:false,replayLinkError:false,...captureScope,...route,nativeOrigin:fromList};
  if(!route.demo || route.demoSelection)state.demoWorkloadQuery='';
  if(returning)state.fleetRun=nativePosition.fleetRun;
  state.destinationQuery=route.workloadsMode==='example'||route.overviewMode==='example'||route.evidenceMode==='example'||route.decisionsMode==='example' ? '' : queriesByDestination.get(state.destination) ?? '';
  const milestonePicker=root.querySelector('.kg-milestone-picker');
  if(milestonePicker)milestonePicker.open=false;
  openDisclosures.delete('forensic-checkpoints');
  paint({sameScreen:false});
  const directAccessOrigin=[...root.querySelectorAll('a[data-direct-access]')].find(link=>link.dataset.directAccess===returnAccess?.key);
  if(directAccessOrigin)directAccessOrigin.focus();
  else if(route.deliverySection==='transfers')focusDataSection('recorded-node-transfers');
  else if(route.custodyStage)focusDataSection('evidence-stage-proof');
  else {
    if(!returning)resetMainScroll();
    if(route.inspectorOpen)root.querySelector('.inspector-dismiss')?.focus();
    else if(route.demoSelection)root.querySelector('#demo-selection-heading')?.focus();
    else if(changingDemoView)focusPageHeading({preventScroll:false});
    else if(switchingLens)root.querySelector('#ana-lens-title')?.focus();
    else if(!returning || !returnToRecord())focusPageHeading();
  }
  syncInspectionView();
});

function updateLibraryFilter(){
  const field=root.querySelector('#library-query');
  if(!field)return;
  const words=field.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const cards=[...root.querySelectorAll('.evidence-library-card')];
  for(const card of cards)card.hidden=!words.every(word=>card.textContent.toLowerCase().includes(word));
  const count=cards.filter(card=>!card.hidden).length;
  root.querySelector('#library-count').textContent=count+' of '+cards.length+' evidence groups';
  root.querySelector('#library-empty').hidden=count>0;
}

function updateFinder(){
  const groups=workspaceGroups(state);
  const query=root.querySelector('#finder-query').value;
  const results=workspaceMatches(groups,query);
  const matched=results.reduce((count,[,items])=>count+items.length,0);
  root.querySelector('#finder-results').innerHTML=finderResults(results);
  root.querySelector('#finder-count').textContent=matched+' matching '+(matched===1?'view':'views');
}

function setNavDrawerOpen(open){
  const nav=root.querySelector('.destination-nav');
  const toggle=root.querySelector('.nav-drawer-toggle, [data-action="TOGGLE_NAV_DRAWER"]');
  const backdrop=root.querySelector('.nav-drawer-backdrop');
  if(nav){
    nav.classList.toggle('open',open);
    nav.setAttribute('data-open',String(open));
  }
  if(toggle)toggle.setAttribute('aria-expanded',String(open));
  if(backdrop)backdrop.hidden=!open;
  if(!open && toggle && nav?.contains(document.activeElement))toggle.focus({preventScroll:true});
}

function setPivotsOpen(open){
  const popover=root.querySelector('.source-pivots-popover, .pivots-popover');
  const toggle=root.querySelector('[data-action="TOGGLE_PIVOTS"]');
  if(popover){
    if('open' in popover && popover.tagName==='DETAILS')popover.open=open;
    else{
      popover.hidden=!open;
      popover.classList.toggle('open',open);
      popover.setAttribute('data-open',String(open));
    }
  }
  if(toggle)toggle.setAttribute('aria-expanded',String(open));
  if(!open && toggle && popover?.contains(document.activeElement))toggle.focus({preventScroll:true});
}

function ensureShortcutsDialog(){
  let dialog=root.querySelector('#keyboard-shortcuts-dialog') || document.getElementById('keyboard-shortcuts-dialog');
  if(!dialog){
    dialog=document.createElement('dialog');
    dialog.id='keyboard-shortcuts-dialog';
    dialog.className='kg-shortcuts-dialog';
    dialog.setAttribute('aria-labelledby','shortcuts-dialog-title');
    dialog.innerHTML=`<header><h2 id="shortcuts-dialog-title">Keyboard shortcuts</h2><button type="button" class="outline-button" data-action="CLOSE_SHORTCUTS" aria-label="Close shortcuts">Close</button></header>
      <dl class="shortcuts-list">
        <div><dt><kbd>Ctrl</kbd> / <kbd>⌘</kbd> + <kbd>K</kbd></dt><dd>Open view finder</dd></div>
        <div><dt><kbd>?</kbd></dt><dd>Show keyboard shortcuts</dd></div>
        <div><dt><kbd>↑</kbd> / <kbd>↓</kbd> &amp; <kbd>Enter</kbd></dt><dd>Navigate and open Finder matches</dd></div>
        <div><dt><kbd>←</kbd> / <kbd>→</kbd></dt><dd>Switch tabs or step replay checkpoints</dd></div>
        <div><dt><kbd>Esc</kbd></dt><dd>Close open dialog, drawer, or trace theater</dd></div>
      </dl>`;
    dialog.addEventListener('click',event=>{
      if(event.target===dialog || event.target.closest('[data-action="CLOSE_SHORTCUTS"]'))dialog.close();
    });
    dialog.addEventListener('close',()=>{
      shortcutsOpener?.focus?.({preventScroll:true});
      shortcutsOpener=null;
    });
    document.body.append(dialog);
  }
  return dialog;
}

function openShortcutsDialog(opener){
  const dialog=ensureShortcutsDialog();
  if(dialog.open)return;
  shortcutsOpener=opener || document.activeElement;
  dialog.showModal();
  dialog.querySelector('[data-action="CLOSE_SHORTCUTS"]')?.focus({preventScroll:true});
}

function openFinder(){
  if(state.inspectorOpen || root.querySelector('#workspace-finder').open)return;
  if(state.playing)dispatch({type:'TRACE_PAUSE'});
  const dialog=root.querySelector('#workspace-finder');
  root.querySelector('#finder-query').value='';
  updateFinder();
  dialog.showModal();
  root.querySelector('#finder-query').focus();
}

function dispatch(action,origin){
  if(action.type==='OPEN_FINDER'){openFinder();return;}
  if(action.type==='CLOSE_FINDER'){root.querySelector('#workspace-finder').close();return;}
  if(action.type==='LIVE_DEMO_REFRESH'){refreshLiveDemo(true);return;}
  if(action.type==='LIVE_DEMO_CMD'){
    const cmd=origin?.dataset.command;
    if(!cmd)return;
    const val=action.value??origin?.dataset.value;
    const payload=cmd==='scenario'?{scenario:val}:cmd==='challenge'?{challenge:val}:cmd==='challenge_pillar'?{pillar:val}:{};
    runLiveDemoCommand(cmd,payload);
    return;
  }
  if(action.type==='LIVE_DEMO_RUN_SCENARIO'){
    runLiveDemoCommand('scenario',{scenario:state.liveDemo?.scenarioChoice||'incident'});
    return;
  }
  if(action.type==='LIVE_DEMO_UPLOAD'){handleLiveDemoUpload();return;}
  if(action.type==='LIVE_DEMO_SELECT_PID'){
    const pid=origin?.dataset.pid??action.id??action.value;
    if(!pid)return;
    state={...state,liveDemoPid:String(pid)};
    syncRoute(true);
    paint({sameScreen:true});
    return;
  }
  if(action.type==='LIVE_DEMO_STAGE'){
    const stage=action.value??origin?.dataset.value??'all';
    const nextStage=state.liveDemo?.stageFilter===stage?'all':stage;
    state={...state,liveDemo:{...state.liveDemo,stageFilter:nextStage}};
    paint({sameScreen:true});
    return;
  }
  if(action.type==='LIVE_DEMO_COMPARE'){
    const critical=origin?.dataset.critical==='true';
    const ps=state.liveDemo?.run?.processes?.length?state.liveDemo.run.processes:(state.liveDemo?.snapshot?.environment?.processes||[]);
    const pid=state.liveDemoPid||ps.find(p=>p.label==='worker')?.pid||ps[0]?.pid;
    if(!pid)return;
    state={...state,liveDemo:{...state.liveDemo,criticalCompare:critical}};
    runLiveDemoCommand('compare',{pid:Number(pid),critical});
    return;
  }
  if(action.type==='LIVE_DEMO_PROOF'){
    const mode=origin?.dataset.mode||'normal';
    runLiveDemoCommand('proof',{mode});
    return;
  }
  if(action.type==='LIVE_DEMO_FAULT'){
    const op=origin?.dataset.op;
    const component=root.querySelector('#ld-fault-component')?.value||state.liveDemo?.faultComponent||'obs';
    if(op)runLiveDemoCommand('fault',{component,operation:op});
    return;
  }
  if(action.type==='LIVE_DEMO_SELECT_RUN'){
    const rid=action.value??origin?.dataset.value;
    if(!rid)return;
    state={...state,liveDemoRun:rid,liveDemo:{...state.liveDemo,run:null}};
    syncRoute(true);
    refreshLiveDemo(true);
    return;
  }
  if(action.type==='FINDER_QUICK'){
    const query=root.querySelector('#finder-query');
    if(!query)return;
    query.value=action.value ?? '';
    updateFinder();
    query.focus({preventScroll:true});
    return;
  }
  if(action.type==='OPEN_SHORTCUTS'){
    const finder=root.querySelector('#workspace-finder');
    if(finder?.open)finder.close();
    openShortcutsDialog(origin);
    return;
  }
  if(action.type==='CLOSE_SHORTCUTS'){
    ensureShortcutsDialog().close();
    return;
  }
  if(action.type==='TOGGLE_NAV_DRAWER'){
    const nav=root.querySelector('.destination-nav');
    const isOpen=Boolean(nav && (nav.classList.contains('open') || nav.getAttribute('data-open')==='true'));
    setNavDrawerOpen(!isOpen);
    return;
  }
  if(action.type==='CLOSE_NAV_DRAWER'){setNavDrawerOpen(false);return;}
  if(action.type==='TOGGLE_PIVOTS'){
    const popover=root.querySelector('.source-pivots-popover, .pivots-popover');
    const isOpen=Boolean(popover && (popover.open || (!popover.hidden && (popover.classList.contains('open') || popover.getAttribute('data-open')==='true'))));
    setPivotsOpen(!isOpen);
    return;
  }
  if(action.type==='CLOSE_PIVOTS'){setPivotsOpen(false);return;}
  if(action.type==='FORENSIC_PICK'||action.type==='SCRUBBER_NOTCH'){
    const rawIndex=action.index!==undefined?Number(action.index):Number(action.value??origin?.dataset.step)-1;
    if(Number.isInteger(rawIndex))dispatch({type:'TRACE_JUMP',index:rawIndex},origin);
    return;
  }
  if(action.type==='CLEAR_LIBRARY_FILTER'){
    const field=root.querySelector('#library-query');
    field.value='';
    state={...state,libraryQuery:''};
    const historyInit=root.querySelector('[data-action=OPEN_HISTORY]');
  if(historyInit){
    historyInit.title=historyInit.disabled
      ? 'Refresh twice to record history'
      : 'Inspect up to 60 collector readings retained in this browser session';
  }
  updateLibraryFilter();
    field.focus();
    return;
  }
  if(action.type==='DEMO_NODE_CLEAR' && state.demo && state.destination==='workloads'){
    state={...state,demoWorkloadQuery:''};
    paint();
    focusControl(root.querySelector('#demo-node-query'));
    announceInspection('10 demo nodes');
    return;
  }
  if(action.type==='OPEN_DATA_SECTION' && (['recorded','node'].includes(state.screen) ||
    (state.screen==='live' && state.destination==='decisions' && state.decisionsMode==='authorization'))){
    focusDataSection(action.id);
    return;
  }
  if(action.type==='VIEW_MESH_DELIVERIES' && state.screen==='cell'){
    const heading=root.querySelector('#mesh-deliveries-title');
    heading.scrollIntoView({block:'nearest'});
    heading.focus({preventScroll:true});
    return;
  }
  if(action.type==='SKIP_TO_WORKSPACE'){
    focusPageHeading({preventScroll:false});
    return;
  }
  if(action.type==='SCREEN' && action.value==='live' && state.screen==='live' && state.demo){
    location.hash='#/overview';
    return;
  }
  if(action.type==='SCREEN' && action.value==='live' && state.screen==='live'){
    const {destination,overviewMode,evidenceMode,decisionsMode}=state;
    if((destination==='overview'&&overviewMode==='example') || (destination==='evidence'&&['example','receipts'].includes(evidenceMode)) || (destination==='decisions'&&['example','authorization'].includes(decisionsMode))){
      action={type:'DESTINATION',value:destination};
    }
  }
  if(action.type==='RECONCILE_DRIFT'){
    if(state.destination!=='coverage'||state.workspace!=='policy')return;
    state={...state,policyPreview:!state.policyPreview};
    paint();
    return;
  }
  if(action.type==='POLICY_STATUS_FILTER'){
    if(!['all','enforced','audit','drifted','unconfirmed'].includes(action.value))return;
    const key=controlKey(origin);
    state={...state,policyStatusFilter:action.value};
    paint({sameScreen:true});
    if(key)focusControl(findControl(key));
    return;
  }
  if(action.type==='POLICY_CELL'){
    if(typeof action.id!=='string'||!action.id)return;
    const key=controlKey(origin);
    state={...state,policyCell:action.id};
    paint({sameScreen:true});
    if(key)focusControl(findControl(key));
    return;
  }
  if(action.type==='POLICY_SIM_MODE'){
    if(!['observe','dry-run','enforce'].includes(action.value))return;
    const key=controlKey(origin);
    state={...state,policySimMode:action.value};
    paint({sameScreen:true});
    if(key)focusControl(findControl(key));
    return;
  }
  if(action.type==='ENFORCE_OUTCOME'){
    if(!['admitted','veto'].includes(action.value))return;
    const key=controlKey(origin);
    state={...state,enforceOutcome:action.value};
    paint({sameScreen:true});
    if(key)focusControl(findControl(key));
    return;
  }
  if(action.type==='ENFORCE_TRACK'){
    if(typeof action.id!=='string'||!action.id)return;
    const key=controlKey(origin);
    state={...state,enforceTrack:action.id};
    paint({sameScreen:true});
    if(key)focusControl(findControl(key));
    return;
  }
  if(action.type==='COLLECT_CORE'){
    if(typeof action.id!=='string'||!action.id)return;
    const key=controlKey(origin);
    state={...state,collectCore:action.id};
    paint({sameScreen:true});
    if(key)focusControl(findControl(key));
    return;
  }
  if(action.type==='SYSCALL_FILTER'){
    if(!['all','blocked','allow','freeze'].includes(action.value))return;
    const key=controlKey(origin);
    state={...state,syscallFilter:action.value};
    paint({sameScreen:true});
    if(key)focusControl(findControl(key));
    return;
  }
  if(action.type==='COPY_INSPECTOR_JSON'){
    const json=origin?.dataset.json;
    const panel=origin?.closest('[role=tabpanel]');
    if(!json||!panel)return;
    const selectJson=()=>{
      if(!panel.isConnected)return;
      const range=document.createRange();
      range.selectNodeContents(panel.querySelector('.raw-json-block'));
      const selection=window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    };
    copyWithFeedback(origin,json,panel.querySelector('.raw-json-status'),{
      successMsg:'JSON copied.',
      failMsg:'JSON selected. Use the system copy command.',
      fallbackSelect:selectJson,
    });
    return;
  }
  if(action.type==='COPY_SHA'||action.type==='COPY_TEXT'){
    const text=origin?.dataset.copyValue ?? origin?.dataset.sha ?? origin?.dataset.text;
    if(!text)return;
    const statusId=origin?.dataset.statusId;
    const statusEl=(statusId && document.getElementById(statusId)) || (origin?.nextElementSibling?.matches?.('[role="status"]') ? origin.nextElementSibling : null) || root.querySelector('.live-announcement');
    copyWithFeedback(origin,text,statusEl,{
      successMsg:action.type==='COPY_SHA'?'Digest copied.':'Copied.',
      failMsg:'Copy failed.',
    });
    return;
  }
  if(action.type==='COPY_INSPECTOR_LINK'){
    const rawLink=origin?.dataset.link;
    const footer=origin?.closest('.kg-drawer-footer');
    const status=footer?.querySelector('.kg-drawer-link-status');
    if(!rawLink||!status)return;
    let fullLink=rawLink;
    try{fullLink=new URL(rawLink,location.href).href;}catch{}
    copyWithFeedback(origin,fullLink,status,{
      successMsg:'Selection link copied.',
      failMsg:'Copy failed. Use Link to this selection instead.',
    });
    return;
  }
  if(action.type==='INSPECTOR_TAB'){
    if(!['details','attributes','provenance','raw'].includes(action.value))return;
    state={...state,inspectorSection:action.value};
    paint();
    return;
  }
  if(action.type==='ANALYTICS_NODE' && state.destination==='analytics'){
    const select=root.querySelector('#ana-node-filter');
    if(select && [...select.options].some(opt=>opt.value===action.id)){
      state={...state,analyticsNode:action.id};
      paint();
      const next=origin?.id==='ana-node-filter' ? root.querySelector('#ana-node-filter') :
        [...root.querySelectorAll('.ana-mesh-diagram [role=button]')].find(node=>node.dataset.id===action.id);
      focusControl(next);
    }
    return;
  }
  if(action.type==='ANALYTICS_EVENT' && state.destination==='analytics'){
    const index=Number(action.index);
    const detail=Number.isInteger(index) && analyticMilestone(index);
    if(detail){
      state={...state,analyticsMilestone:index};
      root.querySelector('#ana-event-detail').innerHTML=detail;
      root.querySelector('#ana-milestone').value=String(index);
      for(const marker of root.querySelectorAll('.ana-markers button'))marker.setAttribute('aria-pressed',String(Number(marker.dataset.index)===index));
    }
    return;
  }
  if(action.type==='DESTINATION_SORT'){
    const column=Number(action.id);
    const hasTable=Boolean(root.querySelector('#destination-results')||root.querySelector('.dest-table'));
    if(!Number.isInteger(column)||!hasTable||column<0)return;
    const previous=state.destinationSort?.[state.destination];
    state={...state,destinationSort:{...state.destinationSort,[state.destination]:{column,descending:previous?.column===column&&!previous.descending}}};
    paint();
    return;
  }
  if(action.type==='COMPARE_MODE'){
    if(!['all','fleet','paths','cases','contradictions'].includes(action.value))return;
    state={...state,compareMode:action.value};
    paint({sameScreen:true});
    return;
  }
  if(action.type==='LINEAGE_HOPS'){
    const hops=Number(action.value);
    if(![1,2,3].includes(hops))return;
    state={...state,lineageHops:hops};
    paint({sameScreen:true});
    return;
  }
  if(action.type==='LINEAGE_PLANE'){
    if(!['all','observed_process_parent','evidence_lifecycle','service_dependency'].includes(action.value))return;
    state={...state,lineagePlane:action.value};
    paint({sameScreen:true});
    return;
  }
  if(action.type==='HANDOFF_TAMPER_SIM'){
    state={...state,handoffTamper:!state.handoffTamper};
    paint({sameScreen:true});
    return;
  }
  if(action.type==='HANDOFF_COPY_CSV'){
    const field=root.querySelector('#handoff-csv-preview');
    const status=root.querySelector('#handoff-csv-status');
    if(!field||!status)return;
    const selectCsv=()=>{if(field.isConnected){field.focus();field.select();}};
    copyWithFeedback(origin,field.value,status,{
      successMsg:'CSV copied.',
      failMsg:'CSV selected. Use the system copy command.',
      fallbackSelect:selectCsv,
    });
    return;
  }
  if(action.type==='COPY_HANDOFF'){
    const field=root.querySelector('#case-handoff-text');
    const status=root.querySelector('#handoff-result');
    if(!field||!status)return;
    const selectText=()=>{if(field.isConnected){field.focus();field.select();}};
    copyWithFeedback(origin,field.value,status,{
      successMsg:'Summary copied.',
      failMsg:'Summary selected. Use the system copy command.',
      fallbackSelect:selectText,
    });
    return;
  }
  if(action.type==='DESTINATION'||action.type==='DESTINATION_RUN'){
    if(state.screen!=='live'&&state.screen!=='live-demo')return;
    const leavingDemo=state.screen==='live-demo';
    if(action.type==='DESTINATION'){
      const validBacklog=['compare','drift','lineage','mesh-cost','handoff'].includes(action.value);
      if(!destinations.some(([id])=>id===action.value) && !validBacklog)return;
      state={...state,screen:'live',demoSelection:null,destination:action.value,...(action.value==='analytics'?{analyticsLens:'live'}:{}),
        ...(action.value==='coverage'?{workspace:'services'}:{}),...(action.value==='workloads'?{workloadsMode:'observed'}:{}),...(action.value==='overview'?{overviewMode:'observed'}:{}),...(action.value==='evidence'?{evidenceMode:'observed'}:{}),
        ...(action.value==='decisions'?{decisionsMode:'observed'}:{}),
        destinationQuery:queriesByDestination.get(action.value) ?? ''};
    }else{
      if(state.destination!=='workloads'||!['nominal','burst'].includes(action.value))return;
      state={...state,fleetRun:action.value};
    }
    if(action.type==='DESTINATION'){
      const milestonePicker=root.querySelector('.kg-milestone-picker');
      if(milestonePicker)milestonePicker.open=false;
      openDisclosures.delete('forensic-checkpoints');
    }
    paint({sameScreen:!leavingDemo&&action.type==='DESTINATION_RUN'});
    if(action.type==='DESTINATION'){
      resetMainScroll();
      focusPageHeading();
      syncRoute();
      syncInspectionView();
    }
    return;
  }
  if(action.type==='WORKLOADS_GAP_FILTER'||action.type==='TOGGLE_GAPS_ONLY'){
    state={...state,workloadsGapsOnly:!state.workloadsGapsOnly};
    paint({sameScreen:true});
    const pill=root.querySelector('[data-action="WORKLOADS_GAP_FILTER"], [data-action="TOGGLE_GAPS_ONLY"]');
    focusControl(pill);
    const countEl=root.querySelector('.dest-count');
    if(countEl)announceInspection(countEl.textContent);
    return;
  }
  if(action.type==='CLEAR_DESTINATION_QUERY'){
    queriesByDestination.set(state.destination,'');
    state={...state,destinationQuery:'',workloadsGapsOnly:false};
    for(const pill of root.querySelectorAll('[data-action="WORKLOADS_GAP_FILTER"], [data-action="TOGGLE_GAPS_ONLY"]')){
      pill.setAttribute('aria-pressed','false');
    }
    const results=root.querySelector('#destination-results');
    if(results){
      results.innerHTML=destinationResults(state.destination,state);
      const countEl=results.querySelector('.dest-count');
      if(countEl)announceInspection(countEl.textContent);
    }else{
      paint({sameScreen:true});
      const countEl=root.querySelector('.analyst-triage .dest-count');
      if(countEl)announceInspection(countEl.textContent);
    }
    const input=root.querySelector('[data-action=DESTINATION_QUERY]');
    if(input){input.value='';input.focus();}
    return;
  }
  if(action.type==='LIVE_COVERAGE'){
    root.querySelector('.live-coverage summary')?.focus();
    return;
  }
  if(action.type==='SHOW_ACTUATION'){
    root.querySelector('#ana-actuation-title')?.focus();
    return;
  }
  if(action.type==='SHOW_SERVICES'){
    const heading=root.querySelector('#live-services-heading');
    if(heading){heading.tabIndex=-1;heading.focus();}
    return;
  }
  if(action.type==='LIVE_REFRESH'){syncDisplayReadModel();refreshInspection(true);return;}
  if(action.type==='WORKSPACE'||action.type==='OPEN_HISTORY'||action.type==='EXIT_HISTORY'||action.type==='SAMPLE_PICK'){
    if(state.screen!=='live')return;
    if(action.type==='WORKSPACE'){
      if(!readOperatorRoute('#/coverage/'+action.value))return;
      state={...state,destination:'coverage',workspace:action.value,destinationQuery:''};
      const milestonePicker=root.querySelector('.kg-milestone-picker');
      if(milestonePicker)milestonePicker.open=false;
      openDisclosures.delete('forensic-checkpoints');
      syncRoute();
    }
    if(action.type==='OPEN_HISTORY'){
      if(!state.readings?.length)return;
      state={...state,archive:state.readings,sampleIndex:state.readings.length-1};
    }
    if(action.type==='SAMPLE_PICK'){
      const index=Number(action.value);
      if(!Number.isInteger(index)||!state.archive?.[index])return;
      state={...state,sampleIndex:index};
    }
    if(action.type==='EXIT_HISTORY')state={...state,archive:null};
    paint();
    if(action.type==='WORKSPACE'){
      resetMainScroll();
      syncInspectionView();
      const heading=root.querySelector('.inspection-category') || root.querySelector('#coverage-dest-heading, #policy-dest-heading, #phi-admit-heading, #main-content h2, #main-content h1');
      if(heading){
        heading.tabIndex=-1;
        heading.classList.add('route-focus-target');
        heading.focus({preventScroll:true});
      }
    }
    if(action.type==='OPEN_HISTORY')focusControl(root.querySelector('[data-action=EXIT_HISTORY]'));
    if(action.type==='EXIT_HISTORY')focusControl(root.querySelector('[data-action=OPEN_HISTORY]'));
    return;
  }
  if(state.screen==='live'&&viewedSample(state).status==='sampled'){
    if(action.type==='LIVE_UNIT'&&viewedSample(state).services.some(service=>service.id===action.id)){
      state={...state,liveUnit:state.liveUnit===action.id?undefined:action.id};
      paintServiceResults(false);
      return;
    }
    const review=action.type==='LIVE_REVIEW_ISSUES';
    const clear=action.type==='LIVE_CLEAR_SEARCH';
    if(action.type==='LIVE_FILTER'||clear||review){
      const filter=review?'issues':action.value||'all';
      if(!['all','issues','other','active'].includes(filter))return;
      state={...state,liveFilter:filter};
      const search=root.querySelector('[data-action=LIVE_QUERY]');
      if(clear||review){
        state={...state,liveQuery:''};
        search.value='';
      }
      if(clear)search.focus({preventScroll:true});
      for(const button of root.querySelectorAll('[data-action=LIVE_FILTER]')){
        button.setAttribute('aria-pressed',String(button.dataset.value===filter));
        if(review&&button.dataset.value===filter)button.focus();
      }
      paintServiceResults();
      return;
    }
  }
  if(action.type==='TRACE_PATH' && action.value && action.value===state.path)return;
  const previous=state;
  state=transition(state,action);
  if(state===previous)return;
  if(state.replayLinkError && ['live','recorded'].includes(state.screen))state.replayLinkError=false;
  const sameScreen=previous.screen===state.screen;
  const selectionChanged=previous.selection.id!==state.selection.id||previous.selection.type!==state.selection.type;
  if(!sameScreen&&state.screen==='recorded'&&state.nativeOrigin){
    nativeOpener=controlKey(origin);
    nativePosition={route:operatorRoute(previous),fleetRun:previous.fleetRun,scrollTop:root.querySelector('.main-view').scrollTop,pageTop:window.scrollY};
  }
  if(origin?.classList.contains('native-return') && nativePosition)state.fleetRun=nativePosition.fleetRun;
  if(action.type==='THEME'||action.type==='THEME_MODE'||action.type==='PALETTE')syncStoredAppearance(state.theme,state.palette);
  if(action.type==='RESET'){
    queriesByDestination.clear();
    syncStoredAppearance(state.theme,state.palette,true);
    state={...state,liveDemo:{...(state.liveDemo??{}),interval:'all',sourceMode:'all',stageFilter:'all',filter:'',notice:'',uploadStatus:''}};
  }
  if(origin?.classList.contains('native-return') && nativePosition && history.state?.operatorFrom===nativePosition.route){
    history.back();
  }else syncRoute(sameScreen);
  if(!sameScreen&&state.screen==='trace'){
    traceReturnView={
      opener:action.type==='OPEN_TRACE_RECORD'?inspectorOpener:controlKey(origin),
      scrollTop:root.querySelector('.main-view').scrollTop,
      pageTop:window.scrollY,
    };
  }
  if(selectionChanged)state.inspectorSection='details';
  if(state.inspectorOpen&&(!previous.inspectorOpen||selectionChanged))inspectorOpener=controlKey(origin||document.activeElement);
  const commitViewUpdate=()=>{
    if(!sameScreen||action.type==='RESET'){
      const milestonePicker=root.querySelector('.kg-milestone-picker');
      if(milestonePicker)milestonePicker.open=false;
      openDisclosures.delete('forensic-checkpoints');
    }
    paint({sameScreen,resetInspector:selectionChanged,resetDisclosures:action.type==='RESET'});
    if(action.type==='OPEN_TRACE_RECORD'){
      root.querySelector('.step-chip[aria-current="step"]')?.focus();
      inspectorOpener=null;
    }else if(action.type==='TRACE_JUMP'&&origin?.closest('.component-flows, .flow-edge-marker')){
      const row=root.querySelector('.replay-flows .flow-record-button[aria-current="step"]');
      row?.scrollIntoView({block:'nearest',inline:'nearest'});
      focusControl(row);
    }else if(!sameScreen||action.type==='RESET'){
      inspectorOpener=null;
      const returning=action.type==='CLOSE_TRACE'?traceReturnView:null;
      if(returning){
        root.querySelector('.main-view').scrollTop=returning.scrollTop;
        window.scrollTo(0,returning.pageTop);
      }else{
        resetMainScroll();
      }
      const title=root.querySelector('#main-content h1');
      if(title){
        title.tabIndex=-1;
        title.classList.add('route-focus-target');
      }
      const nativeReturn=origin?.classList.contains('native-return')&&returnToRecord();
      if(!nativeReturn)focusControl(findControl(returning?.opener)||title);
      if(state.screen!=='recorded')nativeOpener=null;
    }else if(action.type==='EXPANSION'&&action.value==='deep'&&previous.inspectorOpen){
      resetMainScroll();
      const heading=root.querySelector('#main-content h1');
      if(heading){
        heading.tabIndex=-1;
        heading.classList.add('route-focus-target');
        heading.focus({preventScroll:true});
      }
      inspectorOpener=null;
    }else if(state.inspectorOpen&&!previous.inspectorOpen){
      root.querySelector('.inspector-dismiss').focus();
    }else if(action.type==='INSPECTOR_CLOSE'){
      focusControl(findControl(controlKey(origin?.classList.contains('console-record')?origin:null))||findControl(inspectorOpener)||root.querySelector('#main-content'));
      inspectorOpener=null;
    }
  };
  const reducedMotion=window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const shouldUseViewTransition=sameScreen&&state.screen!=='live'&&REPLAY_STEP_ACTIONS.has(action.type)&&!reducedMotion&&!document.hidden&&document.hasFocus()&&typeof document.startViewTransition==='function';
  if(shouldUseViewTransition)document.startViewTransition(commitViewUpdate);
  else commitViewUpdate();
  if(state.screen!=='trace')traceReturnView=null;
  setupTimer();
  if(!sameScreen || action.type==='RESET')syncInspectionView();
}

root.addEventListener('click',event=>{
  const finder=root.querySelector('#workspace-finder');
  if(finder?.open && event.target===finder){finder.close();return;}
  if(event.target.closest('.finder-results a'))finder?.close();
  const shortcuts=root.querySelector('#keyboard-shortcuts-dialog');
  if(shortcuts?.open && event.target===shortcuts){shortcuts.close();return;}
  if(!event.target.closest('.source-pivots-popover, .pivots-popover, [data-action="TOGGLE_PIVOTS"]'))setPivotsOpen(false);
  if(event.target.closest('.destination-nav a, .destination-nav [data-action="DESTINATION"], .nav-drawer-backdrop'))setNavDrawerOpen(false);
  const access=event.target.closest('a[data-direct-access]');
  if(access && event.button===0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey){
    const href=access.getAttribute('href');
    if(href!==location.hash){
      const {fleetRun,fleetNode}=state;
      history.replaceState({...history.state,directAccess:{key:access.dataset.directAccess,fleetRun,fleetNode}},'');
    }
    else if(state.deliverySection==='transfers')focusDataSection('recorded-node-transfers');
  }
  const custody=event.target.closest('a[data-custody-stage]');
  if(custody?.getAttribute('href')===location.hash)focusDataSection('evidence-stage-proof');
  const element=event.target.closest('[data-action]');
  if(!element){
    const track=event.target.closest('.kg-scrubber-track');
    if(track){
      const slider=root.querySelector('#kg-scrubber-slider');
      const total=Math.max(2,Number(slider?.max||track.querySelectorAll('[data-step],[data-index]').length||9));
      const rect=track.getBoundingClientRect();
      if(rect.width>0){
        const ratio=Math.max(0,Math.min(1,(event.clientX-rect.left)/rect.width));
        dispatch({type:'TRACE_JUMP',index:Math.round(ratio*(total-1))},track);
      }
    }
    return;
  }
  if(['SELECT','INPUT'].includes(element.tagName))return;
  if(element.getAttribute('aria-disabled')==='true' && element.dataset.action!=='LIVE_REFRESH')return;
  if(element.classList.contains('console-record')&&element.getAttribute('aria-expanded')==='true'){
    dispatch({type:'INSPECTOR_CLOSE'},element);
    return;
  }
  const {action,id,value,index,step}=element.dataset;
  const resolvedIndex=index!==undefined?index:(step!==undefined?String(Number(step)-1):undefined);
  dispatch({type:action==='TIME_EVENT'?'TRACE_JUMP':action,id,value,index:resolvedIndex},element);
});
document.addEventListener('keydown',event=>{
  if((event.metaKey||event.ctrlKey)&&event.key.toLowerCase()==='k'&&!event.altKey&&!event.repeat){
    if(state.inspectorOpen)return;
    event.preventDefault();
    openFinder();
    return;
  }
  if(event.key==='?'&&!event.ctrlKey&&!event.metaKey&&!event.altKey&&!event.repeat){
    const target=event.target;
    const isField=target instanceof HTMLElement && (['INPUT','TEXTAREA','SELECT'].includes(target.tagName)||target.isContentEditable);
    const anyModalOpen=Boolean(document.querySelector('dialog[open]')||root.querySelector('#record-inspector.open[aria-modal="true"]'));
    if(!isField && !anyModalOpen){
      event.preventDefault();
      openShortcutsDialog(document.activeElement);
    }
  }
});

root.addEventListener('keydown',event=>{
  if(event.target.closest('#workspace-finder')){
    const query=root.querySelector('#finder-query');
    const links=[...root.querySelectorAll('#finder-results a')];
    if(event.key==='Escape'){
      event.preventDefault();
      event.stopPropagation();
      root.querySelector('#workspace-finder').close();
    }else if(event.target===query&&event.key==='Enter'&&links.length){
      event.preventDefault();
      links[0].click();
    }else if(['ArrowDown','ArrowUp'].includes(event.key)&&links.length){
      event.preventDefault();
      const index=links.indexOf(event.target);
      const next=event.key==='ArrowDown'?links[index+1]:links[index-1];
      (next??(event.target===query&&event.key==='ArrowUp'?links.at(-1):query)).focus();
    }else if(['Home','End'].includes(event.key)&&links.length&&event.target!==query){
      event.preventDefault();
      (event.key==='Home'?links[0]:links.at(-1)).focus();
    }
    return;
  }
  if(['INSPECTOR_TAB','INSPECTOR','LENS','WORKSPACE','CASE_PERSPECTIVE','RECORDED_CASE','OPEN_FLEET_CAPTURE','TRACE_DETAIL_TAB'].includes(event.target.dataset.action) && ['ArrowRight','ArrowLeft','Home','End'].includes(event.key)){
    const tablist=event.target.closest('[role=tablist]');
    const tabs=tablist?[...tablist.querySelectorAll('[role=tab]')]:[];
    if(!tabs.length)return;
    const current=tabs.indexOf(event.target);
    const next={ArrowRight:(current+1)%tabs.length,ArrowLeft:(current+tabs.length-1)%tabs.length,Home:0,End:tabs.length-1}[event.key];
    event.preventDefault();
    const targetTab=tabs[next];
    const actionName=targetTab.dataset.action;
    const {value,index}=targetTab.dataset;
    dispatch({type:actionName,value,index},targetTab);
    const sel=index!==undefined?`[data-action="${actionName}"][data-index="${index}"]`:value!==undefined?`[data-action="${actionName}"][data-value="${value}"]`:`[data-action="${actionName}"]`;
    focusControl(root.querySelector(sel));
    return;
  }
  if(event.target.closest('.kg-scrubber-track') && ['ArrowRight','ArrowLeft','Home','End'].includes(event.key)){
    const track=event.target.closest('.kg-scrubber-track');
    const notches=[...track.querySelectorAll('button,[role="tab"],[data-action]')];
    if(!notches.length)return;
    const current=notches.indexOf(event.target);
    if(current<0)return;
    const next={ArrowRight:Math.min(notches.length-1,current+1),ArrowLeft:Math.max(0,current-1),Home:0,End:notches.length-1}[event.key];
    event.preventDefault();
    const targetNotch=notches[next];
    const idx=targetNotch.dataset.index!==undefined?Number(targetNotch.dataset.index):Number(targetNotch.dataset.step??targetNotch.dataset.value)-1;
    if(Number.isInteger(idx)){
      dispatch({type:'TRACE_JUMP',index:idx},targetNotch);
      const updated=root.querySelectorAll('.kg-scrubber-track button, .kg-scrubber-track [role="tab"], .kg-scrubber-track [data-action]')[next];
      focusControl(updated);
    }
    return;
  }
  if(event.target.dataset.action==='ANALYTICS_NODE' && ['Enter',' '].includes(event.key)){
    event.preventDefault();
    dispatch({type:'ANALYTICS_NODE',id:event.target.dataset.id},event.target);
  }
});
root.addEventListener('change',event=>{
  const element=event.target;
  if(element.id==='ana-node-filter')dispatch({type:'ANALYTICS_NODE',id:element.value},element);
  if(element.id==='ana-milestone')dispatch({type:'ANALYTICS_EVENT',index:element.value},element);
  if(element.dataset.action==='DESTINATION_PICK'){
    if(element.value==='live-demo')location.hash='#/live-demo';
    else dispatch({type:'DESTINATION',value:element.value},element);
  }
  if(element.dataset.action==='LIVE_DEMO_RUN_PICK'){
    state={...state,liveDemoRun:element.value,liveDemo:{...state.liveDemo,run:null}};
    syncRoute(true);
    refreshLiveDemo(true);
    return;
  }
  if(element.dataset.action==='LIVE_DEMO_INTERVAL'){
    state={...state,liveDemo:{...state.liveDemo,interval:element.value}};
    paint({sameScreen:true});
    return;
  }
  if(element.dataset.action==='LIVE_DEMO_SOURCE'){
    state={...state,liveDemo:{...state.liveDemo,sourceMode:element.value}};
    paint({sameScreen:true});
    return;
  }
  if(element.dataset.action==='LIVE_DEMO_SCENARIO_PICK'){
    state={...state,liveDemo:{...state.liveDemo,scenarioChoice:element.value}};
    paint({sameScreen:true});
    return;
  }
  if(element.dataset.action==='LIVE_DEMO_FAULT_PICK'){
    state={...state,liveDemo:{...state.liveDemo,faultComponent:element.value}};
    return;
  }
  if(element.dataset.action==='SAMPLE_PICK')dispatch({type:'SAMPLE_PICK',value:element.value},element);
  if(element.dataset.action==='FORENSIC_PICK')dispatch({type:'TRACE_JUMP',index:Number(element.value)-1},element);
  if(element.dataset.action==='TIME_PICK')dispatch({type:'TRACE_JUMP',index:Number(element.value)},element);
  if(element.dataset.action==='TRACE_SPEED')dispatch({type:'TRACE_SPEED',value:element.value},element);
  if(element.dataset.action==='NODE_DETAIL_PICK')location.hash=replayWorkspaceRoute(state,'node',element.value);
  if(element.dataset.action==='NODE_PICK')dispatch({type:'NODE',id:element.value},element);
  if(element.dataset.action==='THEME_MODE')dispatch({type:'THEME_MODE',value:element.value},element);
  if(element.dataset.action==='CONSOLE_SCOPE')dispatch({type:'CONSOLE_SCOPE',value:element.value},element);
});
root.addEventListener('input',event=>{
  if(event.target.id==='finder-query'){updateFinder();return;}
  if(event.target.id==='library-query'){
    state={...state,libraryQuery:event.target.value.slice(0,96)};
    const historyInit=root.querySelector('[data-action=OPEN_HISTORY]');
  if(historyInit){
    historyInit.title=historyInit.disabled
      ? 'Refresh twice to record history'
      : 'Inspect up to 60 collector readings retained in this browser session';
  }
  updateLibraryFilter();
    return;
  }
  if(event.target.dataset.action==='DEMO_NODE_QUERY' && state.demo && state.destination==='workloads'){
    state={...state,demoWorkloadQuery:event.target.value.slice(0,64),demoSelection:null};
    syncRoute(true);
    paint();
    announceInspection(root.querySelector('.demo-workspace .dest-count').textContent);
    return;
  }
  if(event.target.dataset.action==='DESTINATION_QUERY'){
    const query=event.target.value.slice(0,128);
    queriesByDestination.set(state.destination,query);
    state={...state,destinationQuery:query};
    const results=root.querySelector('#destination-results');
    if(results){
      results.innerHTML=destinationResults(state.destination,state);
      const countEl=results.querySelector('.dest-count');
      if(countEl)announceInspection(countEl.textContent);
    }else{
      paint({sameScreen:true});
      announceInspection(root.querySelector('.analyst-triage .dest-count')?.textContent ?? 'Results updated');
    }
    return;
  }
  if(event.target.dataset.action==='HANDOFF_NOTE'){
    state={...state,handoffNote:event.target.value.slice(0,512)};
    return;
  }
  if(event.target.dataset.action==='LIVE_QUERY'){
    state={...state,liveQuery:event.target.value.slice(0,128)};
    paintServiceResults();
    return;
  }
  if(event.target.dataset.action==='LIVE_DEMO_FILTER'){
    state={...state,liveDemo:{...state.liveDemo,filter:event.target.value.slice(0,120)}};
    paint({sameScreen:true});
    return;
  }
  if(event.target.dataset.action!=='CONSOLE_QUERY')return;
  state=transition(state,{type:'CONSOLE_QUERY',value:event.target.value});
  if(state.inspectorOpen&&!consoleSelectionVisible(state)){
    state=transition(state,{type:'INSPECTOR_CLOSE'});
    inspectorOpener=null;
    paint();
  }else{
    root.querySelector('#console-results').innerHTML=consoleResults(state);
  }
});
root.addEventListener('keydown',event=>{
  const element=event.target;
  if(element.dataset.action==='OPERATIONS_TAB' && ['ArrowRight','ArrowLeft','Home','End'].includes(event.key)){
    event.preventDefault();
    const tabs=[...element.parentElement.querySelectorAll('[role=tab]')];
    const index=tabs.indexOf(element);
    const next={ArrowRight:(index+1)%tabs.length,ArrowLeft:(index+tabs.length-1)%tabs.length,Home:0,End:tabs.length-1}[event.key];
    const destination=tabs[next];
    dispatch({type:'OPERATIONS_TAB',id:destination.dataset.id},element);
    root.querySelector('#'+destination.id).focus();
    return;
  }
  if((event.key==='Enter'||event.key===' ')&&element.tagName.toLowerCase()==='g'){
    event.preventDefault();
    dispatch({type:element.dataset.action,id:element.dataset.id,index:element.dataset.index},element);
  }
});
document.addEventListener('keydown',event=>{
  const inspector=root.querySelector('#record-inspector.open');
  if(event.key==='Tab'&&inspector?.getAttribute('aria-modal')==='true'){
    const controls=[...inspector.querySelectorAll('button:not([disabled]),a[href],[tabindex="0"]')].filter(el=>el.tabIndex>=0&&el.getClientRects().length);
    const first=controls[0];
    const last=controls.at(-1);
    if(event.shiftKey&&document.activeElement===first||!event.shiftKey&&document.activeElement===last){
      event.preventDefault();
      (event.shiftKey?last:first).focus();
    }
  }else if(event.key==='Escape'&&inspector){
    event.preventDefault();
    dispatch({type:'INSPECTOR_CLOSE'});
  }else if(event.key==='Escape'&&root.querySelector('.source-pivots-popover.open, .pivots-popover.open, .source-pivots-popover[open], .pivots-popover[open]')){
    event.preventDefault();
    setPivotsOpen(false);
  }else if(event.key==='Escape'&&root.querySelector('.destination-nav.open, .destination-nav[data-open="true"]')){
    event.preventDefault();
    setNavDrawerOpen(false);
  }else if(event.key==='Escape'&&state.screen==='trace'){
    event.preventDefault();
    dispatch({type:'CLOSE_TRACE'});
  }else if(state.screen==='trace'&&event.target.closest('.trace-page')&&event.target.tagName!=='SELECT'){
    if(event.key==='ArrowRight'||event.key==='ArrowLeft'){
      event.preventDefault();
      dispatch({type:event.key==='ArrowRight'?'TRACE_NEXT':'TRACE_PREV'});
    }
  }
});
syncRoute(true);
paint();
window.matchMedia?.('(prefers-color-scheme: dark)')?.addEventListener?.('change', () => {
  if (state.theme === 'system') paint({ sameScreen: true });
});
if(state.deliverySection==='transfers')focusDataSection('recorded-node-transfers');
else if(state.custodyStage)focusDataSection('evidence-stage-proof');
else if(state.inspectorOpen)root.querySelector('.inspector-dismiss')?.focus();
refreshInspection();
syncDisplayReadModel();
startDisplayEventStream();
syncLiveDemoView();
