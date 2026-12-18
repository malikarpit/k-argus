import { analyticsLenses } from './analytics.js';
import { destinations } from './destinations.js';
import { FIXTURE, LINKS, NODES, TRACE } from './fixtures.js';
import { validTraceLast } from './state.js';
import { DEMO_EVIDENCE, DEMO_NODES } from './demo-data.js';
import { RECORDED_EVIDENCE, FLEET_CAPTURE, EVIDENCE_PATH_CAPTURE } from './recorded-evidence.js';

const replayScreens = ['cell','node','console','trace','fleet','region','operations'];
const replayLenses = ['peering','evidence','workload','authority'];
export const liveDemoTabs = [
  'presentation',
  'workloads',
  'investigation',
  'consequences',
  'authority',
  'lab',
  'runs',
  'environment',
];
export const backlogDestinations = [
  ['compare', 'Scope comparison'],
  ['drift', 'Quality & drift'],
  ['lineage', 'Lineage & blast'],
  ['mesh-cost', 'Mesh cost'],
  ['handoff', 'Handoff & export'],
];
const backlogScopes = new Set(['all', 'd07', 'd12', 'd17', 'd25', 'd26', 'arm64', 'contradiction', 'replay']);
const backlogRuns = new Set(['nominal', 'burst']);

function parseLiveDemoQuery(query) {
  if (!query || query.includes('?')) return null;
  const params = new URLSearchParams(query);
  const allowed = {};
  for (const [key, val] of params.entries()) {
    if (key in allowed) return null;
    if (key === 'run') {
      if (!/^[A-Za-z0-9-]{1,80}$/.test(val)) return null;
      allowed.run = val;
    } else if (key === 'pid') {
      if (!/^\d{1,12}$/.test(val)) return null;
      allowed.pid = val;
    } else {
      return null;
    }
  }
  return allowed;
}

function parseBacklogQuery(query) {
  if (!query || query.includes('?')) return null;
  const params = new URLSearchParams(query);
  const allowed = {};
  for (const [key, val] of params.entries()) {
    if (key in allowed) return null;
    if (key === 'scope') {
      if (!backlogScopes.has(val) && !NODES.some(n => n.id === val)) return null;
      allowed.scope = val;
    } else if (key === 'node') {
      if (!NODES.some(n => n.id === val) && !/^([1-9]|10)$/.test(val)) return null;
      allowed.node = val;
    } else if (key === 'step') {
      const n = Number(val);
      if (!/^\d+$/.test(val) || n < 0 || n >= TRACE.length) return null;
      allowed.step = n;
    } else if (key === 'run') {
      if (!backlogRuns.has(val)) return null;
      allowed.run = val;
    } else {
      return null;
    }
  }
  return allowed;
}

function replayRoute(state, screen, selectedNode, kind, target) {
  const lens = replayLenses.includes(state.lens) ? state.lens : 'peering';
  const suffix = lens !== 'peering' ? `?lens=${lens}` : '';
  return `#/replay/inspect/v1/${FIXTURE.id}/${state.path}/${TRACE[state.traceStep].id}/${screen}/${selectedNode}/${kind}/${target}${suffix}`;
}

export function replayInspectionRoute(state) {
  const {screen, selectedNode, selection} = state;
  const target = selection.type === 'receipt' ? TRACE[selection.id].id : selection.id;
  return replayRoute(state,screen,selectedNode,selection.type,target);
}

export function replayWorkspaceRoute(state, screen = state.screen, selectedNode = state.selectedNode) {
  return replayRoute(state,screen,selectedNode,'workspace',selectedNode);
}

function readReplayInspection(parts, query = '', hasQuery = false) {
  const [, , version, fixture, path, step, screen, selectedNode, kind, target] = parts;
  const traceStep = TRACE.findIndex(event => event.id === step);
  const validNode = id => NODES.some(node => node.id === id);
  const scopeValid = parts.length === 10 && version === 'v1' && fixture === FIXTURE.id &&
    ['admitted','veto'].includes(path) && traceStep >= 0 && traceStep <= validTraceLast(path) &&
    replayScreens.includes(screen) && validNode(selectedNode);

  let queryLens;
  let queryError = false;
  if (hasQuery) {
    if (!query || query.includes('?')) {
      queryError = true;
    } else {
      const params = new URLSearchParams(query);
      const keys = [...params.keys()];
      const val = params.get('lens');
      if (keys.length !== 1 || keys[0] !== 'lens' || !replayLenses.includes(val) || query !== `lens=${val}`) {
        queryError = true;
      } else {
        queryLens = val;
      }
    }
  }

  let selection;
  const workspace = kind === 'workspace';
  if ((kind === 'node' || workspace) && target === selectedNode) selection = {type:'node',id:target};
  if (kind === 'edge' && LINKS.some(edge => edge.id === target)) selection = {type:'edge',id:target};
  if (kind === 'receipt') {
    const index = TRACE.findIndex(event => event.id === target);
    if (index >= 0 && index <= traceStep) selection = {type:'receipt',id:index};
  }
  if (!scopeValid || !selection || queryError) {
    return {screen:'cell', path:'admitted', traceStep:0, time:TRACE[0].time,
      selectedNode:FIXTURE.originNode, selection:{type:'node',id:FIXTURE.originNode}, replayLinkError:true};
  }
  return {screen,path,traceStep,time:TRACE[traceStep].time,selectedNode,selection,
    ...(queryLens ? {lens:queryLens} : workspace ? {} : {lens:'peering'}),
    replayInspection:!workspace,replayWorkspace:workspace,inspectorOpen:!workspace,
    inspectorTab:'investigate',inspectorSection:'details'};
}

export function operatorRoute(state) {
  if (state.screen === 'live-demo') {
    const tab = liveDemoTabs.includes(state.liveDemoTab) ? state.liveDemoTab : 'presentation';
    const q = new URLSearchParams();
    if (state.liveDemoRun) q.set('run', String(state.liveDemoRun));
    if (state.liveDemoPid) q.set('pid', String(state.liveDemoPid));
    const qs = q.toString();
    const base = tab === 'presentation' && !qs ? '#/live-demo' : `#/live-demo/${tab}`;
    return `${base}${qs ? '?' + qs : ''}`;
  }
  if (state.screen === 'live') {
    const name = state.destination ?? 'overview';
    if (state.demo) return `#/demo/${name}${state.demoSelection ? '/' + state.demoSelection : ''}`;
    if (name === 'workloads' && state.workloadsMode === 'example') return '#/workloads/example';
    if (name === 'overview' && state.overviewMode === 'example') return '#/overview/example';
    if (name === 'evidence' && ['example','receipts'].includes(state.evidenceMode)) return '#/evidence/'+state.evidenceMode;
    if (name === 'decisions' && ['example','authorization'].includes(state.decisionsMode)) return `#/decisions/${state.decisionsMode}`;
    if (name === 'analytics') return `#/analytics/${state.analyticsLens ?? 'live'}`;
    if (backlogDestinations.some(([id]) => id === name)) {
      const q = new URLSearchParams();
      if (state.backlogScope && backlogScopes.has(state.backlogScope)) q.set('scope', state.backlogScope);
      if (state.backlogNode) q.set('node', String(state.backlogNode));
      if (state.backlogRun && backlogRuns.has(state.backlogRun)) q.set('run', state.backlogRun);
      const qs = q.toString();
      return `#/${name}${qs ? '?' + qs : ''}`;
    }
    return name === 'coverage' && state.workspace && state.workspace !== 'services' ? `#/coverage/${state.workspace}` : `#/${name}`;
  }
  if (state.screen === 'recorded') {
    if (state.recordedIndex) return '#/recorded';
    if (state.evidencePath) return `#/evidence/path/${state.evidencePath}${state.custodyStage ? '/'+state.custodyStage : ''}`;
    if (state.fleetCapture) return `#/delivery/${state.fleetRun}/${state.fleetNode}${state.deliverySection === 'transfers' ? '/transfers' : ''}`;
    if (state.actionScenario) return `#/case/${state.actionScenario}/${state.casePerspective}`;
    return `#/case/${RECORDED_EVIDENCE.cases[state.recordedCase].scenario}/${state.casePerspective}`;
  }
  if (state.replayInspection) return replayInspectionRoute(state);
  if (state.replayWorkspace) return replayWorkspaceRoute(state);
  return state.screen === 'node' ? '#/replay/node/' + state.selectedNode : '#/replay';
}

export function readOperatorRoute(hash) {
  if (!hash) return {screen:'live', destination:'overview'};
  if (!hash.startsWith('#/')) return null;
  const raw = hash.slice(2);
  const qIndex = raw.indexOf('?');
  const hasQuery = qIndex >= 0;
  const pathOnly = hasQuery ? raw.slice(0, qIndex) : raw;
  const query = hasQuery ? raw.slice(qIndex + 1) : '';
  const parts = pathOnly.split('/');
  const [page, item, detail] = parts;
  const backlogPage = backlogDestinations.some(([id]) => id === page);
  if (hasQuery && !(page === 'replay' && item === 'inspect') && !backlogPage && page !== 'live-demo') return null;
  if (page === 'live-demo') {
    if (parts.length > 2) return null;
    const tab = parts.length === 1 ? 'presentation' : item;
    if (!liveDemoTabs.includes(tab)) return null;
    let parsed = {};
    if (hasQuery) {
      parsed = parseLiveDemoQuery(query);
      if (!parsed) return null;
    }
    return {
      screen: 'live-demo',
      liveDemoTab: tab,
      ...(parsed.run ? { liveDemoRun: parsed.run } : {}),
      ...(parsed.pid ? { liveDemoPid: parsed.pid } : {}),
    };
  }
  if (backlogPage) {
    if (parts.length !== 1) return null;
    let parsed = {};
    if (hasQuery) {
      parsed = parseBacklogQuery(query);
      if (!parsed) return null;
    }
    return {
      screen: 'live',
      destination: page,
      backlogScope: parsed.scope ?? null,
      backlogNode: parsed.node ?? null,
      backlogRun: parsed.run ?? null,
      ...(parsed.step !== undefined ? { traceStep: parsed.step, time: TRACE[parsed.step].time } : {}),
    };
  }
  if (page === 'demo') {
    if (parts.length === 2 && destinations.some(([id]) => id === item)) {
      return {screen:'live',destination:item,demo:true,demoSelection:null};
    }
    const records = item === 'workloads' ? DEMO_NODES : item === 'evidence' ? DEMO_EVIDENCE : [];
    if (parts.length === 3 && records.some(record => record.id === detail)) {
      return {screen:'live',destination:item,demo:true,demoSelection:detail};
    }
    return null;
  }
  if (destinations.some(([id]) => id === page)) {
    if (page === 'analytics') {
      const lens = item ?? 'live';
      return parts.length <= 2 && (lens==='live' || analyticsLenses.some(([id]) => id === lens)) ? {screen:'live',destination:page,analyticsLens:lens} : null;
    }
    if (page === 'workloads' && parts.length === 2 && item === 'example') return {screen:'live',destination:page,workloadsMode:'example'};
    if (page === 'overview' && parts.length === 2 && item === 'example') return {screen:'live',destination:page,overviewMode:'example'};
    if (page === 'evidence' && parts.length === 2 && ['example','receipts'].includes(item)) return {screen:'live',destination:page,evidenceMode:item};
    if (page === 'evidence' && item === 'path' && Object.hasOwn(EVIDENCE_PATH_CAPTURE.paths,detail)) {
      const path=EVIDENCE_PATH_CAPTURE.paths[detail], custodyStage=parts[3];
      const valid=parts.length===3 || (parts.length===4 && (['observation','ack','custody','assessor'].includes(custodyStage) ||
        (custodyStage==='projection' && path.revisionTimeNs!=null)));
      return valid ? {screen:'recorded',fleetCapture:false,evidencePath:detail,custodyStage} : null;
    }
    if (page === 'decisions' && parts.length === 2 && ['example','authorization'].includes(item)) return {screen:'live',destination:page,decisionsMode:item};
    if (parts.length === 1) return {screen:'live',destination:page,workspace:'services',...(page === 'workloads' ? {workloadsMode:'observed'} : {}),...(page === 'overview' ? {overviewMode:'observed'} : {}),...(page === 'evidence' ? {evidenceMode:'observed'} : {}),...(page === 'decisions' ? {decisionsMode:'observed'} : {})};
    if (page === 'coverage' && parts.length === 2 && ['services','infrastructure','endpoints','fleet','incidents','kernel','kernel-example','policy','enforcement','evidence'].includes(item)) {
      return {screen:'live',destination:page,workspace:item};
    }
  }
  if (page === 'recorded' && parts.length === 1) {
    return {screen:'recorded',recordedIndex:true,evidencePath:null,fleetCapture:false};
  }
  if (page === 'case' && parts.length === 3) {
    const index = RECORDED_EVIDENCE.cases.findIndex(record => record.scenario === item);
    if (index >= 0 && ['overview','decision','impact','audit'].includes(detail)) {
      return {screen:'recorded',evidencePath:null,fleetCapture:false,actionScenario:null,recordedCase:index,casePerspective:detail};
    }
    if (['commit-unknown-effect','changed-incarnation'].includes(item) && ['overview','decision','impact','audit'].includes(detail)) {
      return {screen:'recorded',evidencePath:null,fleetCapture:false,actionScenario:item,recordedCase:1,casePerspective:detail};
    }
  }
  if (page === 'delivery' && (parts.length === 3 || (parts.length === 4 && parts[3] === 'transfers')) && Object.hasOwn(FLEET_CAPTURE.runs,item)) {
    const node = Number(detail);
    if (String(node) === detail && FLEET_CAPTURE.runs[item].kernels.some(k => k.nodes.some(n => n.id === node))) {
      return {screen:'recorded',evidencePath:null,fleetCapture:true,fleetRun:item,fleetNode:node,deliverySection:parts[3]};
    }
  }
  if (page === 'replay' && item === 'node' && parts.length === 3 && NODES.some(node=>node.id===detail)) {
    return {screen:'node',selectedNode:detail,selection:{type:'node',id:detail}};
  }
  if (page === 'replay' && item === 'inspect') return readReplayInspection(parts, query, hasQuery);
  return page === 'replay' && parts.length === 1 ? {screen:'cell'} : null;
}
