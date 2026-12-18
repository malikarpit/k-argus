import { html } from './helpers.js';
import { NODES } from './fixtures.js';
import { FLEET_CAPTURE, EVIDENCE_PATH_CAPTURE } from './recorded-evidence.js';
import { destinations } from './destinations.js';

export function workspaceGroups(state) {
  const mode = state.fleetRun ?? 'burst';
  const nodes = FLEET_CAPTURE.runs[mode].kernels.flatMap(kernel=>kernel.nodes);
  return [
    ['Console', [
      ...destinations.map(([id,label])=>[id==='analytics'?'#/analytics/live':'#/'+id,label,
        {overview:'Collector and retained investigations · D07/M3 · D26/M1', analytics:'Local telemetry and resources · O0-O6', workloads:'Retained logical nodes · D07/M3',
          evidence:'Retained DSSE and custody index · D12/M2', assessments:'Synthetic reasoning example · O0-O6', decisions:'Retained target verdicts and recovery · D25/M1 · D26/M1',
          coverage:'Local service readings · O0-O6'}[id],
        {overview:'D07/M3 D26/M1', analytics:'O0 O1 O2 O3 O4 O5 O6 O0-O6', workloads:'D07/M3',
          evidence:'D12/M2', assessments:'O0 O1 O2 O3 O4 O5 O6 O0-O6', decisions:'D25/M1 D26/M1',
          coverage:'O0 O1 O2 O3 O4 O5 O6 O0-O6'}[id]]),
      ['#/coverage/kernel','Kernel sensors','Local collector · O0-O6','O0 O1 O2 O3 O4 O5 O6 O0-O6'],
      ['#/coverage/endpoints','Endpoints and paths','Local endpoint inventory','sockets'],
      ['#/evidence/receipts','Local mesh receipts','Collector evidence feed','BLAKE3'],
      ['#/compare','Scope comparison','Cross-run & contradiction comparison (R-01/R-03 · D07/M3 · D26/M1)','R-01 R-03 D07/M3 D12/M2 D26/M1 ADR-0019'],
      ['#/drift','Quality & drift','Configured vs observed drift & staleness (P2-02)','P2-02'],
      ['#/lineage','Lineage & blast','Bounded-hop process & dependency traversal (R-10/P3-03 · O0-O6)','R-10 P3-03 O0 O1 O2 O3 O4 O5 O6 O0-O6'],
      ['#/mesh-cost','Mesh cost','Directional per-hop mesh forwarding cost (P3-04/P3-05 · D07/M3)','P3-04 P3-05 D07/M3 D12/M2'],
      ['#/handoff','Handoff & export','Sanitized packet verifier & formula-safe CSV export (P2-04/R-04)','P2-04 R-04 SHA-256 CSV'],
      ['#/live-demo','Live demo · Presentation','Isolated kargus-demo VM incident walkthrough, BPF LSM & causal graph','kargus-demo VM BPF DSSE incident'],
      ['#/live-demo/workloads','Live demo · Workloads','6 built-in recipes & confined workload upload (<=10 MiB)','kargus-demo recipes upload ELF'],
      ['#/live-demo/investigation','Live demo · Investigation','5-tuple ProcessAnchor inspector & observation/assessor correlation','kargus-demo ProcessAnchor VERIFIED_INGEST'],
      ['#/live-demo/consequences','Live demo · Consequences','C++ CounterfactualEvaluator scores & Safety Gates 1-2','kargus-demo CounterfactualEvaluator veto'],
      ['#/live-demo/authority','Live demo · Authority & Effect','kargus-auth refusal vs scoped freeze/thaw & 5 physical oracles','kargus-demo freeze thaw lease crash'],
      ['#/live-demo/lab','Live demo · Challenge Lab','15 component proofs across 4 pillars & bounded guest faults','kargus-demo challenge lab pillar fault'],
      ['#/live-demo/runs','Live demo · Runs & Evidence','Run history, staleness guard, capability register & P13 .zip export','kargus-demo P13 zip export'],
      ['#/live-demo/environment','Live demo · Environment','kargus-demo guest lifecycle, MemoryCurrent & systemd PIDs','kargus-demo systemd MemoryCurrent'],
    ]],
    ['Recorded evidence', [
      ['#/recorded','Recorded evidence library','Verified Linux captures · D06/M3 · D07/M3 · D17/M1 · D26/M1','D06/M3 D07/M3 D17/M1 D26/M1'],
      ['#/case/missing-proof/decision','Target refusal','D26/M1 · target decision','D26/M1 D25/M1'],
      ['#/case/normal/impact','Containment and recovery','D26/M1 · independent workload effect','D26/M1'],
      ['#/decisions/authorization','Authorization and effect','D17/M1 · freeze and thaw trace','D17/M1'],
      ...Object.entries(EVIDENCE_PATH_CAPTURE.paths).map(([id,item])=>
        ['#/evidence/path/'+id,item.title??`Kernel ${item.from} → ${item.to}`,'Recorded evidence custody · '+(item.scope??EVIDENCE_PATH_CAPTURE.scope),'D12/M2 ARM64']),
      ...nodes.map(node=>[`#/delivery/${mode}/${node.id}`,`Recorded node ${node.id}`,'D06/M3 hook records · D07/M3 '+mode+' delivery','D06/M3 D07/M3']),
    ]],
    ['Synthetic replay', [
      ['#/replay','Cell 07 dashboard','INC-2048 synthetic incident · O0-O6','INC-2048 O0 O1 O2 O3 O4 O5 O6 O0-O6 node-03'],
      ...NODES.map(node=>['#/replay/node/'+node.id,node.id+' · '+node.name,'Synthetic component data and checkpoints'+(node.id==='node-03'?' · O0-O6':''),node.id==='node-03'?'O0 O1 O2 O3 O4 O5 O6 O0-O6':'']),
    ]],
  ];
}

export function workspaceMatches(groups, query) {
  const words=query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return groups.map(([group,items])=>[group,items.filter(([,label,hint,keywords=''])=>{
    const text=(group+' '+label+' '+hint+' '+keywords).toLowerCase();
    return words.every(word=>text.includes(word));
  })]).filter(([,items])=>items.length);
}

export function finderResults(matches) {
  return matches.length ? matches.map(([group,items])=>`<section class="finder-group" aria-label="${html(group)}"><h3>${html(group)}</h3>
    <ul>${items.map(([url,label,hint])=>`<li><a href="${html(url)}"><strong>${html(label)}</strong><small>${html(hint)}</small><span aria-hidden="true">↗</span></a></li>`).join('')}</ul></section>`).join('') :
    '<div class="display-empty"><strong>No views match this search</strong><p>Try a node number (node-03), capture (D17/M1, D07/M3, D26/M1), invariant (O0-O6, R-01, P2-04), or workspace name.</p></div>';
}

const QUICK_FINDER_FILTERS = ['D17/M1', 'D07/M3', 'D26/M1', 'O0-O6', 'P2-04', 'R-01', 'node-03'];

export function finderDialog() {
  return `<dialog class="workspace-finder" id="workspace-finder" aria-labelledby="finder-title">
    <header><h2 id="finder-title">Find a view</h2><button type="button" class="outline-button" data-action="CLOSE_FINDER">Close</button></header>
    <label for="finder-query">Workspace, capture, run ID, or node</label>
    <input id="finder-query" type="search" autocomplete="off" maxlength="96" placeholder="Search views, D17/M1, D07/M3, O0-O6, node-03…">
    <div class="finder-quick-bar" role="group" aria-label="Quick index filters">
      <span class="finder-quick-label">Quick jump:</span>
      ${QUICK_FINDER_FILTERS.map(term => `<button type="button" class="finder-chip" data-action="FINDER_QUICK" data-value="${html(term)}">${html(term)}</button>`).join('')}
    </div>
    <p class="finder-count" role="status" id="finder-count"></p>
    <div class="finder-results" id="finder-results"></div>
    <footer class="finder-footer" aria-label="Keyboard shortcuts">
      <span><kbd>↑</kbd><kbd>↓</kbd> Navigate</span>
      <span><kbd>Enter</kbd> Open</span>
      <span><kbd>Esc</kbd> Close</span>
    </footer>
  </dialog>`;
}
