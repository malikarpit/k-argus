import { FIXTURE, LINKS, NODES, REGIONS, TRACE, OPS, nodeDetail, relayAt } from './fixtures.js';
import { RECORDED_EVIDENCE, EVIDENCE_PATH_CAPTURE } from './recorded-evidence.js';
export const CONSOLE_TABS=[['issues','Issues'],['paths','Data paths'],['evidence','Evidence'],['actions','Actions'],['endpoints','Endpoints'],['resources','Resources']];
export const INITIAL = Object.freeze({
  destination:'overview', destinationQuery:'',
  screen:'cell', theme:'light', palette:'mono', expansion:'aperture', lens:'peering',
  selectedNode:'node-03', selection:{type:'node',id:'node-03'},
  selectedRegion:'us-east', selectedCell:'cell-07', inspectorTab:'investigate',
  operationsTab:'coverage', selectedRecord:'sensor-01',
  traceStep:TRACE.findIndex(event=>event.time===FIXTURE.at), path:'admitted', playing:false, speed:1, timelineScale:'sequence',
  time:FIXTURE.at, attentionOnly:false,
  focus:false, inspectorOpen:false, inspectorDismissed:false, stage:'O5',
  consoleTab:'issues', consoleScope:'all', consoleQuery:'', traceReturn:'cell', traceDetailTab:'internals', recordedCase:0, casePerspective:'overview', fleetCapture:false, fleetRun:'burst', fleetNode:1,
  policyStatusFilter:'all', policyCell:null, policySimMode:'observe', enforceOutcome:'admitted', enforceTrack:null, collectCore:'0', syscallFilter:'all'
});
export const initialState=()=>structuredClone(INITIAL);
export const validTraceLast = path => path==='veto'?6:TRACE.length-1;

export function transition(state, action) {
  let s={...state};
  switch(action.type) {
    case 'RESET': return {...initialState(),survey:state.survey,readings:state.readings,
      lastGoodInspectionAt:state.lastGoodInspectionAt,demo:Boolean(state.demo),
      screen:['live','recorded'].includes(state.screen)?state.screen:'cell'};
    case 'THEME': s.theme=state.theme==='light'?'dark':'light'; break;
    case 'THEME_MODE':
      if(['light','dark','system'].includes(action.value))s.theme=action.value;
      else if(action.value==='light-slate'){s.theme='light';s.palette='slate';}
      else if(action.value==='dark-slate'){s.theme='dark';s.palette='slate';}
      if(action.value==='light'||action.value==='dark')s.palette='mono';
      break;
    case 'PALETTE':
      if(['mono','slate'].includes(action.value))s.palette=action.value;
      break;
    case 'TIMELINE_SCALE': s.timelineScale=['sequence','elapsed'].includes(action.value)?action.value:state.timelineScale==='elapsed'?'sequence':'elapsed'; break;
    case 'SCREEN':
      if(['cell','fleet','region','operations','trace','node','console','recorded','live'].includes(action.value))s.screen=action.value;
      s.nativeOrigin=false;
      if (['live','recorded'].includes(s.screen)) s.inspectorOpen=false;
      if(s.screen!=='live')s.demo=false;
      s.recordedIndex=false;
      if(s.screen==='trace'&&state.screen!=='trace')s.traceReturn=state.screen;
      s.playing=false;
      break;
    case 'CONSOLE_TAB':
      if(CONSOLE_TABS.some(([key])=>key===action.value)){s.screen='console';s.consoleTab=action.value;s.inspectorOpen=false;s.playing=false;}
      break;
    case 'OPEN_ISSUES':
      s.screen='console';s.consoleTab='issues';s.consoleScope='all';s.consoleQuery='';s.playing=false;
      break;
    case 'OPEN_EVIDENCE_PATH':
      if(s.screen==='live' && Object.hasOwn(EVIDENCE_PATH_CAPTURE.paths,action.value)){
        s.nativeOrigin=true;
        s.evidencePath=action.value;
        s.custodyStage=undefined;
        s.screen='recorded';
        s.inspectorOpen=false;
      }
      break;
    case 'OPEN_NATIVE_CASE': {
      const index=Number(action.index);
      if(s.screen==='live' && Number.isInteger(index) && RECORDED_EVIDENCE.cases[index]){
        s.nativeOrigin=true;
        s.recordedCase=index;
        s.evidencePath=null;
        s.fleetCapture=false;
        s.casePerspective=['decision','impact','audit'].includes(action.value)?action.value:'overview';
        s.screen='recorded';
        s.inspectorOpen=false;
      }
      break;
    }
    case 'RECORDED_CASE': {
      const index=Number(action.index);
      if(s.screen==='recorded'&&Number.isInteger(index)&&RECORDED_EVIDENCE.cases[index]){
        s.recordedCase=index;
        s.evidencePath=null;
        s.fleetCapture=false;
      }
      break;
    }
    case 'CASE_PERSPECTIVE':
      if(s.screen==='recorded'&&!s.fleetCapture&&['overview','decision','impact','audit'].includes(action.value))s.casePerspective=action.value;
      break;
    case 'OPEN_FLEET_CAPTURE':
      if(s.screen==='live'||s.screen==='recorded'){
        if(s.screen==='live')s.nativeOrigin=true;
        if (['nominal','burst'].includes(action.value)) s.fleetRun=action.value;
        if (action.id !== undefined && Number.isInteger(Number(action.id)) && Number(action.id)>=1 && Number(action.id)<=10) s.fleetNode=Number(action.id);
        s.screen='recorded';
        s.inspectorOpen=false;
        s.fleetCapture=true;
        s.evidencePath=null;
      }
      break;
    case 'FLEET_RUN':
      if(s.fleetCapture&&['nominal','burst'].includes(action.value))s.fleetRun=action.value;
      break;
    case 'FLEET_CAPTURE_NODE': {
      const id=Number(action.id);
      if(s.fleetCapture&&Number.isInteger(id)&&id>=1&&id<=10)s.fleetNode=id;
      break;
    }
    case 'CONSOLE_SCOPE':
      if(action.value==='all'||NODES.some(node=>node.id===action.value)){s.consoleScope=action.value;s.inspectorOpen=false;}
      break;
    case 'CONSOLE_QUERY': s.consoleQuery=action.value.slice(0,80);break;
    case 'CONSOLE_CLEAR': s.consoleScope='all';s.consoleQuery='';s.inspectorOpen=false;break;
    case 'EXPANSION':
      if(!['aperture','section','deep','seam'].includes(action.value))return state;
      s.screen=action.value==='deep'?'node':'cell';
      if(s.screen==='cell')s.expansion=action.value;
      if(action.value!=='seam'){
        s.selection={type:'node',id:s.selectedNode};
        s.inspectorTab='investigate';
      }
      s.inspectorOpen=false;
      s.playing=false;
      break;
    case 'LENS': s.lens=['peering','evidence','workload','authority'].includes(action.value)?action.value:state.lens; break;
    case 'NODE': if (NODES.some(n=>n.id===action.id)) {s.selectedNode=action.id;s.selection={type:'node',id:action.id};s.inspectorTab='investigate';s.inspectorOpen=true; if(s.screen==='trace')s.playing=false;} break;
    case 'EDGE': if(LINKS.some(link=>link.id===action.id)){s.selection={type:'edge',id:action.id};s.inspectorTab='investigate';s.inspectorOpen=true;s.playing=false;} break;
    case 'RECEIPT':
    case 'INSPECT_TRANSFER': {
      const index=Number(action.index);
      if(Number.isInteger(index)&&index>=0&&index<=Math.min(s.traceStep,validTraceLast(s.path))){
        if(action.type==='INSPECT_TRANSFER')s.traceStep=index;
        s.selection={type:'receipt',id:index};
        s.inspectorTab='investigate';
        s.inspectorOpen=true;
        s.playing=false;
      }
      break;
    }
    case 'OPEN_TRACE_RECORD': {
      const index=Number(action.index);
      if(Number.isInteger(index)&&index>=0&&index<=s.traceStep){
        if(state.screen!=='trace')s.traceReturn=state.screen;
        s.screen='trace';
        s.traceStep=index;
        s.playing=false;
        s.inspectorOpen=false;
      }
      break;
    }
    case 'STAGE': s.stage=action.value;break;
    case 'INSPECTOR': s.inspectorTab=action.value==='audit'?'audit':'investigate';s.inspectorOpen=true;s.playing=false;break;
    case 'INSPECTOR_CLOSE': s.inspectorOpen=false;s.inspectorDismissed=true;break;
    case 'REGION': if(REGIONS.some(r=>r.id===action.id)){s.selectedRegion=action.id;s.screen='region';s.playing=false;}break;
    case 'CELL': s.selectedCell='cell-07';s.screen='cell';s.playing=false;break;
    case 'ATTENTION': s.attentionOnly=!state.attentionOnly;break;
    case 'OPERATIONS_TAB': if(OPS[action.id]){s.operationsTab=action.id;s.selectedRecord=OPS[action.id][0]?.id;}break;
    case 'RECORD': s.selectedRecord=action.id;break;
    case 'TRACE_START':
      if(state.screen!=='trace')s.traceReturn=state.screen;
      s.screen='trace';s.traceStep=0;s.playing=true;s.selectedNode=FIXTURE.originNode;s.selection={type:'node',id:FIXTURE.originNode};s.inspectorTab='investigate';break;
    case 'CLOSE_TRACE': s.screen=state.traceReturn;s.playing=false;break;
    case 'TRACE_PLAY':
      s.screen='trace';
      s.playing=!s.playing;
      if(s.playing&&s.traceStep===validTraceLast(s.path))s.traceStep=0;
      break;
    case 'TRACE_PAUSE': s.playing=false;break;
    case 'TRACE_NEXT': s.traceStep++;break;
    case 'TRACE_PREV': s.traceStep--;s.playing=false;break;
    case 'TRACE_JUMP': if(Number.isInteger(Number(action.index)))s.traceStep=Number(action.index);s.playing=false;break;
    case 'TRACE_PATH': s.path=s.path==='admitted'?'veto':'admitted';s.playing=false;break;
    case 'TRACE_SPEED': s.speed=[0.5,1,1.5,2].includes(Number(action.value))?Number(action.value):1;break;
    case 'TRACE_DETAIL_TAB': if(['internals','nodes','sequence'].includes(action.value))s.traceDetailTab=action.value;break;
    case 'TIME': {
      const index=TRACE.findIndex(event=>event.time===action.value);
      if(index>=0)s.traceStep=index;
      s.playing=false;
      break;
    }
    case 'FOCUS': s.focus=!s.focus;break;
    default: return state;
  }
  if(['OPEN_EVIDENCE_PATH','OPEN_NATIVE_CASE','RECORDED_CASE','OPEN_FLEET_CAPTURE'].includes(action.type))s.recordedIndex=false;
  const last=validTraceLast(s.path);
  s.traceStep=Math.max(0,Math.min(last,s.traceStep));
  s.time=TRACE[s.traceStep].time;
  if(s.traceStep===last)s.playing=false;
  if(s.inspectorOpen && s.selection.type==='receipt' && s.traceStep!==state.traceStep){
    s.selection={type:'receipt',id:s.traceStep};
  }
  if(s.selection.type==='receipt'&&s.selection.id>s.traceStep){
    s.selection={type:'node',id:s.selectedNode};
    s.inspectorOpen=false;
  }
  if(s.screen==='cell' && s.selection.type==='edge' && s.lens!=='peering'){
    const edge=LINKS.find(link=>link.id===s.selection.id);
    if(s.lens!=='evidence' || !edge || !relayAt(edge,s.traceStep)){
      s.selection={type:'node',id:s.selectedNode};
      s.inspectorOpen=false;
      s.inspectorDismissed=true;
    }
  }
  if(s.screen!==state.screen)s.inspectorOpen=false;
  if(s.inspectorOpen)s.inspectorDismissed=false;
  return s;
}

export function validateFixture() {
  const problems=[];
  const ids=new Set(NODES.map(n=>n.id));
  if(ids.size!==NODES.length) problems.push('duplicate node id');
  if(nodeDetail('node-07')?.lineage!==null) problems.push('remote node incorrectly inherits ancestry');
  if(nodeDetail('node-09')?.confidence!=='STALE / UNKNOWN') problems.push('stale host marked confident');
  if(TRACE.some(x=>x.transport && !x.text.toLowerCase().includes('evidence'))) problems.push('transport without evidence-only semantics');
  if(Date.parse(TRACE[7].time)-Date.parse(TRACE[5].time)>30_000) problems.push('synthetic TTL exceeded');
  if(TRACE[6].receipt!=='O6') problems.push('PEP record mismatch');
  if(REGIONS.reduce((a,r)=>a+r.expected,0)!==5000) problems.push('fleet total mismatch');
  for(const r of REGIONS) if(r.fresh+r.stale+r.maintenance!==r.expected) problems.push(`${r.id} population mismatch`);
  return problems;
}
