import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { destinationRecords, destinationResults } from '../src/destinations.js';
import { operatorRoute, readOperatorRoute, replayInspectionRoute, replayWorkspaceRoute } from '../src/routes.js';
import { RECORDED_EVIDENCE, FLEET_CAPTURE, EVIDENCE_PATH_CAPTURE } from '../src/recorded-evidence.js';
import { overviewDestinationView } from '../src/overview-destination.js';
import { recordedView } from '../src/recorded.js';
import { collectorSummary, liveContent } from '../src/live.js';
import { initialState, transition } from '../src/state.js';
import { coverageDestinationView, decisionsDestinationView, policyDestinationView } from '../src/coverage-destination.js';
import { TRACE } from '../src/fixtures.js';
import { render, sourceStatusBar } from '../src/views.js';

test('filtered node inventory reconciles with the selected capture and opens that exact node', () => {
  for (const [mode,run] of Object.entries(FLEET_CAPTURE.runs)) {
    for (const kernel of run.kernels) {
      for (const node of kernel.nodes) {
        const state={...initialState(),screen:'live',destination:'workloads',fleetRun:mode,destinationQuery:`node ${node.id}`};
        const markup=destinationResults('workloads',state);
        const target=`data-value="${mode}" data-id="${node.id}"`;
        assert.ok(markup.includes(target));
        assert.ok(markup.includes(`<td>Kernel ${kernel.id.toUpperCase()}</td><td>${node.signed}</td><td>${node.admitted}</td><td>${node.gaps}</td>`));
        const detail=transition(state,{type:'OPEN_FLEET_CAPTURE',value:mode,id:String(node.id)});
        assert.match(recordedView(detail),new RegExp(`Node ${node.id} · Kernel ${kernel.id.toUpperCase()}`));
        assert.equal(detail.fleetRun,mode);
      }
    }
  }
});

test('source index searches safe run references and separates no results from a missing feed', () => {
  for (const entry of RECORDED_EVIDENCE.cases) {
    const markup=destinationResults('evidence',{destinationQuery:entry.runId});
    assert.match(markup,/1 of 7 records/);
    assert.ok(markup.includes(entry.runId));
  }
  const input='<img src=x>';
  const empty=destinationRecords('evidence',{destinationQuery:input});
  assert.doesNotMatch(empty,/<img/);
  assert.match(empty,/No matching records in this source/);
  assert.match(empty,/Live evidence feed unavailable/);
  assert.match(destinationRecords('assessments',{}),/Synthetic replay\. No live assessment feed is connected/);
});

test('case handoff keeps the independent measurement scoped to its own run', () => {
  for(const [index,entry] of RECORDED_EVIDENCE.cases.entries()){
    const view=recordedView({...initialState(),recordedCase:index});
    const handoff=view.match(/<textarea[^>]*>([^<]*)<\/textarea>/)?.[1];
    assert.ok(handoff?.includes(entry.runId));
    assert.ok(handoff.includes(entry.outcome));
    assert.ok(handoff.includes(entry.observation.kind));
    assert.ok(handoff.includes(RECORDED_EVIDENCE.packetSha256));
    assert.ok(!handoff.includes(RECORDED_EVIDENCE.cases[1-index].runId));
    assert.match(handoff,/Event loss: UNKNOWN/);
    assert.match(handoff,/kernel receipt: unavailable/);
  }
});

test('read-only links round-trip and reject unsupported values', () => {
  const routes=['#/overview','#/overview/example','#/workloads','#/workloads/example','#/assessments','#/decisions','#/decisions/authorization','#/decisions/example','#/coverage','#/coverage/infrastructure','#/coverage/endpoints','#/coverage/kernel','#/coverage/kernel-example','#/evidence','#/evidence/example','#/evidence/path/a-to-b','#/evidence/path/b-to-a','#/case/missing-proof/audit','#/delivery/burst/10','#/replay'];
  for(const hash of routes) assert.equal(operatorRoute({...initialState(),...readOperatorRoute(hash)}),hash);
  for(const hash of ['#/overview/live','#/decisions/apply','#/decisions/authorization/execute','#/delivery/constructor/1','#/delivery/nominal/11','#/case/normal/execute','#/coverage/foo','#/evidence/private','#/evidence/path/constructor','#/evidence/path/a-to-b/extra','#/replay/untrusted']) {
    assert.equal(readOperatorRoute(hash),null);
  }
});


test('analyst overview reconciles the retained burst and preserves source separation', () => {
  const view=overviewDestinationView();
  assert.match(view,/3 of 3 findings/);
  assert.match(view,/86[.]1%/);
  assert.match(view,/1,308 admitted \/ 1,520 signed/);
  assert.match(view,/212 of 1,520 signed records lack an assessor admission receipt/);
  assert.match(view,/Nodes with receipt gaps<\/dt><dd>8 \/ 10/);
  assert.match(view,/Target actuation sample<\/dt><dd>3[.]79 ms/);
  assert.match(view,/3[.]793232 ms/);
  assert.doesNotMatch(view,/5,120/);
  assert.match(view,/href="#\/overview\/example"/);

  const example=overviewDestinationView({overviewMode:'example'});
  assert.match(example,/SYNTHETIC SCENARIO/);
  assert.match(example,/5,120/);
  assert.doesNotMatch(example,/Local Collector:/);
  assert.doesNotMatch(example,/analyst-triage/);
});

test('analyst queue searches the source run ID and escapes the search field', () => {
  for(const [index,record] of RECORDED_EVIDENCE.cases.entries()){
    const view=overviewDestinationView({destinationQuery:record.runId.toUpperCase()});
    const queue=view.split('<section class="dest-section analyst-triage"')[1].split('</section>')[0];
    assert.match(queue,/1 of 3 findings/);
    assert.ok(queue.includes(`data-index="${index}"`));
    assert.ok(!queue.includes(`data-index="${1-index}"`));
  }
  const empty=overviewDestinationView({destinationQuery:'"><img src=x>'});
  assert.match(empty,/0 of 3 findings/);
  assert.match(empty,/No retained findings match this filter/);
  assert.doesNotMatch(empty,/<img src=x>/);
});


test('collector summary distinguishes a failed check from a successful sample', () => {
  const checkedAt='2026-11-21T04:55:26Z';
  const offline=collectorSummary({status:'offline',checkedAt},false);
  assert.match(offline,/Active service units<\/span><strong>Unknown/);
  assert.match(offline,/Last collector check/);
  assert.doesNotMatch(offline,/Collector sample time/);
  assert.match(collectorSummary({status:'sampled',checkedAt},false),/Collector sample time/);
});


test('evidence index locates each exact trace and keeps the synthetic ledger separate', () => {
  const index=destinationRecords('evidence',{});
  assert.match(index,/7 of 7 records/);
  assert.match(index,/Live evidence feed unavailable/);
  assert.doesNotMatch(index,/SYNTHETIC EVIDENCE|1,482,910/);
  assert.match(destinationRecords('evidence',{evidenceMode:'example'}),/SYNTHETIC EVIDENCE/);
  for(const [direction,path] of Object.entries(EVIDENCE_PATH_CAPTURE.paths)){
    for(const ref of [path.eventReference,path.workId]){
      const rows=destinationResults('evidence',{destinationQuery:ref});
      assert.match(rows,/1 of 7 records/);
      assert.ok(rows.includes(`data-value="${direction}"`));
    }
    const state={...initialState(),screen:'live',destination:'evidence'};
    const recorded=transition(state,{type:'OPEN_EVIDENCE_PATH',value:direction});
    assert.equal(operatorRoute(recorded),`#/evidence/path/${direction}`);
    assert.match(recordedView(recorded),/Assessment, authority and effect<\/dt><dd>Unavailable/);
    assert.equal(transition(recorded,{type:'OPEN_FLEET_CAPTURE',value:'burst'}).evidencePath,null);
    assert.equal(operatorRoute(transition(state,{type:'OPEN_EVIDENCE_PATH',value:'constructor'})),'#/evidence');
  }
});


test('retained decisions show target verdict, physical observation and recovery as distinct facts', () => {
  const view=destinationRecords('decisions',{});
  assert.match(view,/2 of 2 records/);
  assert.match(view,/Live target receipts unavailable/);
  assert.doesNotMatch(view,/phi-admit-section|Active Containment Record|Example Bystander Heartbeats/);
  assert.match(destinationRecords('decisions',{decisionsMode:'example'}),/Synthetic example/);
  assert.doesNotMatch(destinationRecords('coverage',{workspace:'enforcement'}),/phi-admit-section/);

  for(const [index,entry] of RECORDED_EVIDENCE.cases.entries()){
    const row=destinationResults('decisions',{destinationQuery:entry.runId});
    assert.match(row,/1 of 2 records/);
    assert.ok(row.includes(`data-index="${index}" data-value="decision"`));
    const selected=recordedView({...initialState(),recordedCase:index,casePerspective:'decision'});
    assert.match(selected,/Grant receipt unavailable/);
    assert.match(selected,/Separate recovery grant unavailable/);
    assert.match(selected,/Event loss: UNKNOWN/);
    assert.doesNotMatch(selected,/data-action="(?:EXECUTE|APPROVE|THAW|FREEZE)"/);
  }
  assert.match(destinationResults('decisions',{destinationQuery:'presenter mismatch'}),/Target sampled unfrozen/);
  assert.doesNotMatch(destinationResults('decisions',{destinationQuery:'presenter mismatch'}),/Same process resumed/);
  assert.match(destinationResults('decisions',{destinationQuery:'same process resumed'}),/Freeze and same-process recovery observed/);
});

test('direct source links round-trip and reject unknown or overlong routes',()=>{
  const routes=['#/recorded','#/delivery/burst/10','#/replay/node/node-03','#/evidence/receipts'];
  for(const route of routes)assert.equal(operatorRoute({...initialState(),...readOperatorRoute(route)}),route);
  for(const route of ['#/recorded/extra','#/replay/node/node-11','#/replay/node/node-03/extra','#/evidence/receipts/extra']){
    assert.equal(readOperatorRoute(route),null);
  }
});

test('exact replay links preserve each branch, checkpoint and supported selection', () => {
  for (const path of ['admitted','veto']) {
    for (const [traceStep,event] of TRACE.entries()) {
      if (event.admittedOnly && path === 'veto') continue;
      for (const selection of [{type:'node',id:'node-07'}, {type:'edge',id:'node-05:node-07'}, {type:'receipt',id:traceStep}]) {
        const state = {...initialState(), screen:'console', selectedNode:'node-07', path, traceStep, selection};
        const hash = replayInspectionRoute(state);
        const decoded = readOperatorRoute(hash);
        assert.equal(decoded.path,path);
        assert.equal(decoded.traceStep,traceStep);
        assert.equal(decoded.time,event.time);
        assert.equal(decoded.screen,state.screen);
        assert.equal(decoded.selectedNode,state.selectedNode);
        assert.equal(decoded.inspectorOpen,true);
        assert.deepEqual(decoded.selection,selection);
        assert.equal(operatorRoute(decoded),hash);
      }
    }
  }
});

test('invalid inspection links render an explanation without a replay result', () => {
  const prefix = '#/replay/inspect/v1/INC-2048/veto/admission/cell/node-03';
  const valid = `${prefix}/receipt/admission`;
  const badLinks = [
    valid.replace('/v1/','/v2/'), valid.replace('INC-2048','INC-UNKNOWN'), valid.replace('/veto/','/invalid/'),
    valid.replace('/veto/admission/','/veto/commit/'), valid.replace(/admission$/,'effect'),
    valid.replace('/cell/','/live/'), valid.replace('node-03','node-11'), valid + '/extra',
    `${prefix}/edge/node-03:node-09`, `${prefix}/node/node-07`, `${prefix}/receipt/%3Cscript%3E`,
    `${prefix}/workspace/node-07`, valid.replace('/veto/admission/','/veto/commit/').replace('/receipt/admission','/workspace/node-03'),
  ];
  for (const link of badLinks) {
    const route = readOperatorRoute(link);
    assert.equal(route.replayLinkError,true,link);
    const markup = render({...initialState(),...route});
    assert.match(markup,/Replay inspection link unavailable/);
    assert.doesNotMatch(markup,/EFFECT OBSERVED|kg-scrubber-slider|%3Cscript%3E/);
  }
});

test('bounded replay workspace links change node or mesh while preserving scope', () => {
  for (const path of ['admitted','veto']) {
    for (const [traceStep,event] of TRACE.entries()) {
      if (event.admittedOnly && path === 'veto') continue;
      const state = {...initialState(), path, traceStep};
      for (const [screen,selectedNode] of [['cell','node-03'], ['node','node-05']]) {
        const hash = replayWorkspaceRoute(state, screen, selectedNode);
        const fresh = {...initialState(), ...readOperatorRoute(hash)};
        assert.equal(fresh.path,path);
        assert.equal(fresh.traceStep,traceStep);
        assert.equal(fresh.time,event.time);
        assert.equal(fresh.screen,screen);
        assert.equal(fresh.selectedNode,selectedNode);
        assert.deepEqual(fresh.selection,{type:'node',id:selectedNode});
        assert.equal(fresh.inspectorOpen,false);
        assert.equal(operatorRoute(fresh),hash);
        assert.equal({...state,lens:'evidence',...readOperatorRoute(hash)}.lens,'evidence');
      }
    }
  }
});

test('Console and Recorded evidence expose direct source-specific investigation destinations', () => {
  for (const state of [
    {...initialState(),screen:'live',fleetNode:10,fleetRun:'nominal'},
    {...initialState(),screen:'recorded',recordedIndex:true,fleetNode:10,fleetRun:'nominal'},
  ]) {
    const markup = render(state);
    for (const [key,href] of [['node','#/delivery/nominal/10'], ['transfers','#/delivery/nominal/10/transfers'],
      ['path','#/evidence/path/a-to-b'], ['decisions','#/decisions'], ['coverage','#/coverage/kernel']]) {
      assert.ok(markup.includes(`data-direct-access="${key}" href="${href}"`),key);
      assert.ok(readOperatorRoute(href),href);
    }
  }
  const href = '#/delivery/nominal/10/transfers';
  const state = {...initialState(),...readOperatorRoute(href)};
  assert.equal(operatorRoute(state),href);
  assert.equal(state.deliverySection,'transfers');
  assert.match(render(state),/id="recorded-node-transfers"><h3>Node 10 · Kernel B/);
  assert.equal(readOperatorRoute('#/delivery/nominal/10/private'),null);
});

test('source context labels local sample quality, retained completeness and modeled scope independently', () => {
  const base = {...initialState(),screen:'live'};
  const checkedAt = '2026-11-25T05:00:00.000Z';
  const sampled = {status:'sampled',checkedAt,services:[]};
  assert.match(sourceStatusBar({...base,survey:sampled}), /0 service readings · event coverage unknown/);
  assert.match(sourceStatusBar({...base,survey:{status:'stale',checkedAt}}), /Sample expired · current coverage unknown/);
  const disconnected = sourceStatusBar({...base,survey:{status:'unavailable',reason:'connection-unavailable'},readings:[sampled]});
  assert.match(disconnected,/05:00:00 UTC · last good sample/);
  assert.match(disconnected,/Collector sample unavailable/);
  assert.doesNotMatch(disconnected,/0 service readings/);
  assert.match(sourceStatusBar({...base,archive:[sampled],sampleIndex:0}), /Forensic inspection/);
  const captured = sourceStatusBar({...base,...readOperatorRoute('#/delivery/burst/10')});
  assert.match(captured,/Recorded native evidence/);
  assert.match(captured,/127\/152 assessor receipts · 25 gaps/);
  assert.doesNotMatch(captured,/service readings/);
  assert.match(sourceStatusBar({...base,...readOperatorRoute('#/evidence/path/arm64-a-to-b')}), /One record · projection unverified/);
  const modeled = sourceStatusBar({...base,...readOperatorRoute('#/replay')});
  assert.match(modeled,/INC-2048 · admitted branch · node-03/);
  assert.match(modeled,/9\/10 reporting in fixture/);
});

test('a session last good timestamp remains visible after its reading is evicted', () => {
  const lastGoodInspectionAt='2026-11-25T05:00:00.000Z';
  const outage={status:'offline',reason:'guest-stopped',checkedAt:'2026-11-25T05:10:20.000Z'};
  const state={...initialState(),screen:'live',survey:outage,readings:[outage],lastGoodInspectionAt};
  assert.match(sourceStatusBar(state),/05:00:00 UTC · last good sample/);
  assert.match(sourceStatusBar(state),/Guest offline · coverage unknown/);
  assert.match(sourceStatusBar(transition(state,{type:'RESET'})),/05:00:00 UTC · last good sample/);
  const expired={status:'stale',reason:'stale',checkedAt:'2026-11-25T05:10:21.000Z'};
  const gap=sourceStatusBar({...state,survey:expired});
  assert.match(gap,/05:00:00 UTC · last good sample/);
  assert.match(gap,/Sample expired · current coverage unknown/);
  const archive=sourceStatusBar({...state,archive:[outage],sampleIndex:0});
  assert.match(archive,/05:10:20 UTC · collector check/);
  assert.doesNotMatch(archive,/last good sample/);
});

test('replay inspection links preserve non-default lenses and reject invalid query strings', () => {
  for (const lens of ['peering', 'evidence', 'workload', 'authority']) {
    const state = { ...initialState(), screen: 'console', selectedNode: 'node-07', path: 'admitted', traceStep: 4, lens, selection: { type: 'node', id: 'node-07' } };
    const hash = replayInspectionRoute(state);
    if (lens === 'peering') assert.equal(hash.includes('?lens='), false);
    else assert.ok(hash.endsWith(`?lens=${lens}`), hash);
    const decoded = readOperatorRoute(hash);
    assert.equal(decoded.lens, lens);
    assert.equal(decoded.replayLinkError, undefined);
    assert.equal(operatorRoute(decoded), hash);

    const wsHash = replayWorkspaceRoute(state, 'node', 'node-05');
    const wsDecoded = readOperatorRoute(wsHash);
    if (lens !== 'peering') assert.equal(wsDecoded.lens, lens);
    assert.equal(operatorRoute({ ...state, ...wsDecoded }), wsHash);
  }

  const base = '#/replay/inspect/v1/INC-2048/admitted/relay-2/cell/node-03/node/node-03';
  for (const bad of [`${base}?lens=bogus`, `${base}?lens=peering&extra=1`, `${base}?`, `${base}??lens=evidence`, `${base}/extra?lens=evidence`]) {
    assert.equal(readOperatorRoute(bad).replayLinkError, true, bad);
  }
  assert.equal(readOperatorRoute('#/overview?lens=evidence'), null);
});

test('example views declare modeled framing without misleading live or verified claims', () => {
  const examples = [
    render({ ...initialState(), screen: 'live', destination: 'overview', overviewMode: 'example' }),
    render({ ...initialState(), screen: 'live', destination: 'evidence', evidenceMode: 'example' }),
    render({ ...initialState(), screen: 'live', destination: 'workloads', workloadsMode: 'example' }),
    render({ ...initialState(), screen: 'live', destination: 'coverage', workspace: 'kernel-example' }),
    render({ ...initialState(), screen: 'live', destination: 'coverage', workspace: 'policy' }),
    render({ ...initialState(), screen: 'live', destination: 'decisions', decisionsMode: 'example' }),
  ];
  for (const view of examples) {
    assert.doesNotMatch(view, /Live Security Operations Feed|DSSE SEAL VALID|Live Kernel Reality|Live Kernel State|VERIFIED_PASS/);
  }
});

test('graph.css removes dead keyframes while preserving reduced-motion safeguards', async () => {
  const css = await readFile(new URL('../styles/graph.css', import.meta.url), 'utf8');
  assert.doesNotMatch(css, /@keyframes|\binfinite\b/);
  assert.match(css, /@media\(prefers-reduced-motion:reduce\)/);
});

test('layout.css removes kg-pulse, keeps [tabindex="-1"]:focus-visible visible, and tokens.css defines neutral light-first tokens', async () => {
  const layoutCss = await readFile(new URL('../styles/layout.css', import.meta.url), 'utf8');
  const tokensCss = await readFile(new URL('../styles/tokens.css', import.meta.url), 'utf8');
  assert.doesNotMatch(layoutCss, /@keyframes|\binfinite\b|kg-pulse/);
  assert.doesNotMatch(layoutCss, /\[tabindex="-1"\]:focus-visible\s*\{[^}]*outline:\s*none/i);
  assert.match(layoutCss, /\[tabindex="-1"\]:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--focus\)/);
  assert.match(tokensCss, /--surface:\s*#eaeaea;/);
  assert.match(tokensCss, /--focus:\s*#090909;/);
  assert.match(tokensCss, /\.workbench\.palette-slate\{[\s\S]*--surface:#f7f8fa;[\s\S]*--focus:#2D5BE3;/);
});

test('sourceStatusBar renders Scope, Time, Coverage, and Connection consistently across all three workbench tabs', () => {
  const liveBar = sourceStatusBar({ ...initialState(), screen: 'live', survey: { status: 'sampled', checkedAt: '2026-11-25T05:00:00Z', services: [] } });
  const recBar = sourceStatusBar({ ...initialState(), screen: 'recorded', fleetCapture: true, fleetRun: 'burst', fleetNode: 1 });
  const replayBar = sourceStatusBar({ ...initialState(), screen: 'cell' });
  for (const bar of [liveBar, recBar, replayBar]) {
    for (const term of ['Scope', 'Time', 'Coverage', 'Connection']) {
      assert.ok(bar.includes(`<dt>${term}</dt>`), `missing ${term} in context strip`);
    }
  }
});

test('backlog routes (#/compare, #/drift, #/lineage, #/mesh-cost, #/handoff) round-trip and fail closed on bad params', () => {
  for (const hash of ['#/compare', '#/drift', '#/lineage', '#/mesh-cost', '#/handoff', '#/compare?scope=d07', '#/lineage?node=node-03', '#/mesh-cost?run=burst']) {
    const parsed = readOperatorRoute(hash);
    assert.ok(parsed, hash);
    assert.equal(parsed.screen, 'live');
    assert.equal(operatorRoute({ ...initialState(), ...parsed }), hash);
    const rendered = render({ ...initialState(), ...parsed });
    assert.match(rendered, /class="backlog-nav"/);
    assert.match(rendered, /aria-current="page"/);
  }
  for (const bad of ['#/compare/extra', '#/compare?scope=evil', '#/lineage?node=node-99', '#/mesh-cost?step=999', '#/handoff?unknown=1', '#/drift?']) {
    assert.equal(readOperatorRoute(bad), null, `expected null for ${bad}`);
  }
});

test('nodeView Panel 2 reports both omitted nodes and omitted peer links', () => {
  const html = render({ ...initialState(), screen: 'node', selectedNode: 'node-03', traceStep: 8 });
  assert.match(html, /non-adjacent fixture nodes omitted \(\d+ non-adjacent peer links omitted/);
});

test('2 light and 2 dark appearance modes', () => {
  const def = initialState();
  assert.equal(def.theme, 'light');
  assert.equal(def.palette, 'mono');

  const darkMono = transition(def, { type: 'THEME_MODE', value: 'dark' });
  assert.equal(darkMono.theme, 'dark');
  assert.equal(darkMono.palette, 'mono');

  const lightSlate = transition(darkMono, { type: 'THEME_MODE', value: 'light-slate' });
  assert.equal(lightSlate.theme, 'light');
  assert.equal(lightSlate.palette, 'slate');

  const darkSlate = transition(lightSlate, { type: 'THEME_MODE', value: 'dark-slate' });
  assert.equal(darkSlate.theme, 'dark');
  assert.equal(darkSlate.palette, 'slate');

  const htmlLightSlate = render(lightSlate);
  assert.match(htmlLightSlate, /palette-slate/);
  assert.match(htmlLightSlate, /theme-light/);
});

test('modern web guidance compliance: aria-live completeness banners, checking skeleton, content-visibility, View Transitions, and DOM hygiene', async () => {
  for (const state of [
    { ...initialState(), screen: 'live', survey: { status: 'sampled', checkedAt: '2026-11-25T05:00:00Z', services: [] } },
    { ...initialState(), screen: 'recorded', fleetCapture: true, fleetRun: 'burst', fleetNode: 1 },
    { ...initialState(), screen: 'cell' },
  ]) {
    const bar = sourceStatusBar(state);
    assert.match(bar, /class="statusbar-completeness"[^>]*aria-live="polite"/);
  }

  const pendingHtml = liveContent({ status: 'checking', reason: 'checking', services: [] });
  assert.match(pendingHtml, /aria-busy="true"/);
  assert.match(pendingHtml, /skeleton-screen/);

  const [tokensCss, layoutCss, replayCss, mainJs] = await Promise.all([
    readFile(new URL('../styles/tokens.css', import.meta.url), 'utf8'),
    readFile(new URL('../styles/layout.css', import.meta.url), 'utf8'),
    readFile(new URL('../styles/replay.css', import.meta.url), 'utf8'),
    readFile(new URL('../src/main.js', import.meta.url), 'utf8'),
  ]);
  assert.match(tokensCss, /\.workbench\.theme-dark:not\(\.palette-slate\)/);
  assert.match(tokensCss, /@media\(prefers-color-scheme:\s*dark\)/);
  assert.match(tokensCss, /\.workbench\.palette-slate\.theme-dark/);
  assert.match(layoutCss, /content-visibility:\s*auto/);
  assert.match(layoutCss, /contain-intrinsic-size:\s*auto 44px/);
  assert.match(replayCss, /::view-transition-group\(\*\)/);
  assert.match(mainJs, /document\.startViewTransition/);
  assert.doesNotMatch(mainJs, /node\.innerHTML\s*=\s*`[^`]*\$\{notice/);
});

test('coverage, policy, and decision workspaces wire new visuals while preserving test contracts', () => {
  const base = initialState();

  const enforcementHtml = coverageDestinationView({ ...base, screen: 'live', destination: 'coverage', workspace: 'enforcement', enforceOutcome: 'veto' });
  assert.match(enforcementHtml, /id="coverage-enforcement-title"/);
  assert.match(enforcementHtml, /Live target admission and physical-effect receipts are unavailable\./);
  assert.doesNotMatch(enforcementHtml, /phi-admit-section/);
  assert.match(enforcementHtml, /Phi_5 RejectedClockUncertain/);
  assert.doesNotMatch(enforcementHtml, /undefined|NaN/);

  const kernelHtml = coverageDestinationView({ ...base, screen: 'live', destination: 'coverage', workspace: 'kernel-example', collectCore: '1', syscallFilter: 'allow' });
  assert.match(kernelHtml, /Selected Core 1 telemetry/);
  assert.match(kernelHtml, /collect-waterfall-wrap/);
  assert.doesNotMatch(kernelHtml, /undefined|NaN/);

  const policyHtml = policyDestinationView({ ...base, screen: 'live', destination: 'coverage', workspace: 'policy', policyStatusFilter: 'drifted', policyCell: 'cgroup-freeze:node-03', policySimMode: 'enforce' });
  assert.match(policyHtml, /id="policy-dest-heading"/);
  assert.match(policyHtml, /3 active controls enforced/);
  assert.match(policyHtml, /data-action="RECONCILE_DRIFT"/);
  assert.match(policyHtml, /yaml-code/);
  assert.doesNotMatch(policyHtml, /undefined|NaN/);

  const decisionsHtml = decisionsDestinationView({ ...base, screen: 'live', destination: 'decisions', workspace: 'example', enforceOutcome: 'veto', enforceTrack: 'redis-cache' });
  assert.match(decisionsHtml, /id="phi-admit-heading"/);
  assert.match(decisionsHtml, /id="containment-bystanders-heading"/);
  assert.match(decisionsHtml, /id="thaw-heading"/);
  assert.match(decisionsHtml, /data-selected-track="redis-cache"/);
  assert.doesNotMatch(decisionsHtml, /undefined|NaN/);
});
