import { replayRecord } from './replay-flow.js';
import { FIXTURE, LINKS, NODES, TRACE, nodeDetail, relayAt } from './fixtures.js';
import { html, clock, stateBadge } from './helpers.js';
import { lifecycleAt, availableAudits, receiptTitle } from './lifecycle.js';
import { replayInspectionRoute } from './routes.js';
import { evaluateRecordJoin, hasSyntheticProposalPrefix } from './join-guard.js';
import { copyButtonContent, uiIcon } from './recorded.js';

const unavailable = 'Unavailable in fixture';

function inspectJoinBanner(candidate) {
  if (!candidate || typeof candidate !== 'object') return '';
  const hasNativeJoinMetadata = candidate.proposalId !== undefined || candidate.proposal_id !== undefined ||
    candidate.target_anchor_sha256 !== undefined || candidate.targetReference !== undefined ||
    candidate.processAnchor !== undefined || candidate.process_anchor !== undefined;
  if (!hasNativeJoinMetadata && !hasSyntheticProposalPrefix(candidate.id)) return '';
  const base = candidate.joinBase ?? {
    runId: candidate.expectedRunId ?? candidate.runId ?? candidate.run,
    targetReference: candidate.expectedTargetReference ?? candidate.targetReference ?? candidate.target_anchor_sha256,
    processAnchor: candidate.expectedProcessAnchor ?? candidate.processAnchor ?? candidate.process_anchor,
  };
  const check = evaluateRecordJoin(base, candidate);
  if (check.joined) return '';
  return `<div class="truth-note" role="status"><span class="status-tag status-warn">${html(check.label)}</span> <small>${html(check.reason)}</small></div>`;
}

function renderEntitySections(title, subtitle, eyebrow, detailsHtml, attributes, provenance, rawJson, activeTab = 'details') {
  return `<div class="inspector-content">
    <div class="kg-drawer-header">
      <div>
        ${eyebrow ? `<div class="meta-kicker">${eyebrow}</div>` : ''}
        <h2>${title}</h2>
        ${subtitle ? `<p class="mono muted">${subtitle}</p>` : ''}
      </div>
    </div>

    <div class="inspector-tabs kg-tabs kg-inspector-tabs kg-drawer-section-nav" role="tablist" aria-label="Inspector entity sections">
      <button type="button" role="tab" class="kg-tab kg-section-tab ${activeTab === 'details' ? 'selected active' : ''}" aria-selected="${activeTab === 'details' ? 'true' : 'false'}" data-action="INSPECTOR_TAB" data-value="details" data-tab="details" id="inspector-tab-details" tabindex="${activeTab === 'details' ? '0' : '-1'}" aria-controls="tab-details">Details</button>
      <button type="button" role="tab" class="kg-tab kg-section-tab ${activeTab === 'attributes' ? 'selected active' : ''}" aria-selected="${activeTab === 'attributes' ? 'true' : 'false'}" data-action="INSPECTOR_TAB" data-value="attributes" data-tab="attributes" id="inspector-tab-attributes" tabindex="${activeTab === 'attributes' ? '0' : '-1'}" aria-controls="tab-attributes">Attributes</button>
      <button type="button" role="tab" class="kg-tab kg-section-tab ${activeTab === 'provenance' ? 'selected active' : ''}" aria-selected="${activeTab === 'provenance' ? 'true' : 'false'}" data-action="INSPECTOR_TAB" data-value="provenance" data-tab="provenance" id="inspector-tab-provenance" tabindex="${activeTab === 'provenance' ? '0' : '-1'}" aria-controls="tab-provenance">Provenance</button>
      <button type="button" role="tab" class="kg-tab kg-section-tab ${activeTab === 'raw' ? 'selected active' : ''}" aria-selected="${activeTab === 'raw' ? 'true' : 'false'}" data-action="INSPECTOR_TAB" data-value="raw" data-tab="raw" id="inspector-tab-raw" tabindex="${activeTab === 'raw' ? '0' : '-1'}" aria-controls="tab-raw">Raw JSON</button>
    </div>

    <div class="kg-drawer-panels">
      <div id="tab-details" class="kg-tab-panel kg-panel-details" role="tabpanel" aria-labelledby="inspector-tab-details" ${activeTab === 'details' ? '' : 'hidden'}>
        ${detailsHtml}
      </div>

      <div id="tab-attributes" class="kg-tab-panel kg-panel-attributes" role="tabpanel" aria-labelledby="inspector-tab-attributes" ${activeTab === 'attributes' ? '' : 'hidden'}>
        <h3 class="kg-panel-title">Scoped attributes &amp; 5-tuple anchor</h3>
        <p class="fine-print">Synthetic fixture · ${html(attributes.scope)}</p>
        <dl class="inspector-dl attributes-dl">
          <div><dt>Process Identity</dt><dd class="mono">${html(attributes.processId ?? unavailable)}</dd></div>
          <div><dt>Host Boot UUID</dt><dd class="mono">${unavailable}</dd></div>
          <div><dt>Cgroup UUID</dt><dd class="mono">${unavailable}</dd></div>
          <div><dt>Pidfd Birth (ns)</dt><dd class="mono">${unavailable}</dd></div>
          <div><dt>Host PID</dt><dd class="mono">${html(attributes.hostPid ?? unavailable)}</dd></div>
          <div><dt>Mount Namespace</dt><dd class="mono">${unavailable}</dd></div>
          <div><dt>Kernel Environment</dt><dd>${unavailable}</dd></div>
        </dl>
        <details class="why-unavailable" data-disclosure="inspector-why-attributes"><summary>Why unavailable?</summary>
          <p>Offline synthetic fixtures omit full five-tuple kernel process anchors (boot UUID, cgroup UUID, pidfd birth ns, mount namespace) and verified workload identifiers so modeled lineage is never mistaken for live kernel state.</p>
        </details>
      </div>

      <div id="tab-provenance" class="kg-tab-panel kg-panel-provenance" role="tabpanel" aria-labelledby="inspector-tab-provenance" ${activeTab === 'provenance' ? '' : 'hidden'}>
        <h3 class="kg-panel-title">Evidence provenance</h3>
        <p class="fine-print">Synthetic fixture · ${html(FIXTURE.id)}</p>
        <dl class="inspector-dl provenance-dl">
          <div><dt>Evidence envelope</dt><dd class="mono">${provenance.envelope ? `${html(provenance.envelope)} · modeled DSSE` : 'No envelope reference for this selection'}</dd></div>
          ${provenance.envelope ? `<div><dt>Original observer</dt><dd>${html(FIXTURE.originNode)}</dd></div>` : ''}
          ${provenance.transport ? `<div><dt>Sending peer</dt><dd>${html(provenance.transport[0])}</dd></div><div><dt>Receiving peer</dt><dd>${html(provenance.transport[1])}</dd></div><div><dt>Transport peer identity</dt><dd>${unavailable}</dd></div>` : ''}
          <div><dt>Availability</dt><dd>${provenance.envelope ? 'Envelope metadata modeled in fixture; raw payload absent' : 'Raw cryptographic material unavailable in fixture'}</dd></div>
          <div><dt>BLAKE3 Payload Digest</dt><dd class="mono">${unavailable}</dd></div>
          <div><dt>Ed25519 Signer Key</dt><dd class="mono">${unavailable}</dd></div>
          <div><dt>SPIFFE SVID Validity</dt><dd>${unavailable}</dd></div>
          <div><dt>Cryptographic verification</dt><dd>No verifier result in fixture</dd></div>
        </dl>
        <details class="why-unavailable" data-disclosure="inspector-why-provenance"><summary>Why unavailable?</summary>
          <p>Fixture replays carry no real signing keys or raw DSSE payloads. Availability denotes only fixture presence; cryptographic verification requires retained captures in Recorded evidence.</p>
        </details>
      </div>

      <div id="tab-raw" class="kg-tab-panel kg-panel-raw kg-panel-json" role="tabpanel" aria-labelledby="inspector-tab-raw" ${activeTab === 'raw' ? '' : 'hidden'}>
        <div class="raw-json-header">
          <h3 class="kg-panel-title">Raw JSON Representation</h3>
          <button class="outline-button raw-json-copy kg-copy-btn" type="button" data-action="COPY_INSPECTOR_JSON" data-json="${html(JSON.stringify(rawJson))}">${copyButtonContent('Copy JSON', 'Copied')}</button>
        </div>
        <p class="fine-print">Synthetic fixture record · ${html(FIXTURE.id)}</p>
        <p class="raw-json-status" role="status" aria-live="polite"></p>
        <pre class="raw-json-block" tabindex="0"><code class="mono">${html(JSON.stringify(rawJson, null, 2))}</code></pre>
      </div>
    </div>
  </div>`;
}

export function inspector(state) {
  const showSelection = state.inspectorOpen || (state.screen === 'cell' && !state.inspectorDismissed);
  const detail = state.selection.type === 'node' ? nodeDetail(state.selection.id) : null;
  const edge = state.selection.type === 'edge' ? LINKS.find(x => x.id === state.selection.id) : null;
  const replay = state.selection.type === 'receipt' && state.selection.id <= state.traceStep
    ? replayRecord(state.selection.id, state.path) : null;
  const record = replay?.event;
  let content = '';

  if (!showSelection) {
    content = '<div class="inspector-content"><h2>Record inspector</h2><p class="muted">Select a node, link, or receipt to view its source details.</p></div>';
  } else if (state.inspectorTab === 'audit') {
    const lifecycle = lifecycleAt(state.path, state.time);
    const available = availableAudits(state.path, state.time);
    content = `<div class="inspector-content"><div class="meta-kicker">Synthetic action ledger</div><h2>Action decision</h2><p class="fine-print">INC-2048 · Target node-03</p><span class="status-tag">${html(lifecycle.label)}</span><p class="fine-print">${html(lifecycle.description)}. Cursor: ${clock(state.time)} UTC</p>${available.length ? available.map(e => `<div class="audit-line"><span>${html(e.receipt)} / ${html(e.id.toUpperCase())}</span><strong>${clock(e.time)}</strong><small>${html(receiptTitle(e, state.path))}</small></div>`).join('') : '<p>No linked action records exist at this cursor in this synthetic sequence.</p>'}<p class="fine-print">No local agent, admission socket, secret key, or kernel map is accessible from this browser.</p></div>`;
  } else if (record) {
    const veto = record.id === 'admission' && state.path === 'veto';
    const title = html(receiptTitle(record, state.path));
    const eyebrow = `${html(record.receipt)} · Synthetic receipt`;
    const parent = replayRecord(replay.parent,state.path);

    const detailsHtml = `
      ${inspectJoinBanner(record)}
      <dl class="inspector-dl">
        <div><dt>Receipt Code</dt><dd><b>${html(record.receipt)} (${html(record.id)})</b></dd></div>
        <div><dt>Replay Phase</dt><dd>${html(record.phase)} · ${html(replay.relation)}</dd></div>
        <div><dt>Record reference</dt><dd><code>${html(replay.key)}</code></dd></div>
        <div><dt>Quantity</dt><dd>${replay.count} modeled ${record.transport?'delivery':'record'}</dd></div>
        <div><dt>Payload</dt><dd>${html(replay.fields)}</dd></div>
        ${parent?`<div><dt>Related checkpoint</dt><dd>${html(parent.relation)} · <code>${html(parent.key)}</code></dd></div>`:''}
      </dl>
      <div class="inspector-record">${record.transport ? `<div>Original observer <b>${html(FIXTURE.originNode)}</b></div><div>Sending peer <b>${html(record.transport[0])}</b></div><div>Receiving peer <b>${html(record.transport[1])}</b></div>` : `<div>Source <b>${html(record.node)}</b></div>`}<div>Time <b>${clock(record.time)} UTC</b></div></div>
      <p>${veto ? 'The target refused the request. Commit and effect are absent.' : html(record.text)}</p>
      <button class="outline-button" data-action="OPEN_TRACE_RECORD" data-index="${state.selection.id}">Go to replay stage</button>
    `;

    const attributes = {scope: `${record.receipt} · ${record.phase} checkpoint`};
    const provenance = {envelope: replay.envelope, transport: record.transport};
    content = renderEntitySections(title, '', eyebrow, detailsHtml, attributes, provenance, record, state.inspectorSection);
  } else if (edge) {
    const relay = state.screen === 'cell' && ['peering','evidence'].includes(state.lens) && relayAt(edge, state.traceStep);
    const delivery = relay ? replayRecord(TRACE.indexOf(relay),state.path) : null;
    const relayInfo = delivery ? `<div class="inspector-record">
      <div>SIGNED EVIDENCE <b>${html(delivery.from)} → ${html(delivery.to)}</b></div>
      <div>MODELED QUANTITY <b>${delivery.count} delivery · ${html(delivery.envelope)}</b></div>
      <div>REPLAY TIME <b>${clock(relay.time)} UTC</b></div>
      <button type="button" class="outline-button" data-action="OPEN_TRACE_RECORD" data-index="${delivery.index}">Open relay checkpoint ${uiIcon('arrow-up-right')}</button>
    </div>` : '';
    const a = NODES.find(x => x.id === edge.a), b = NODES.find(x => x.id === edge.b);
    const title = `${html(edge.a)} ↔ ${html(edge.b)}`;
    const eyebrow = relay ? 'Signed evidence relay' : 'Selected peer link';

    const detailsHtml = `
      ${inspectJoinBanner(edge)}
      <p>${edge.status === 'unknown' ? 'Authentication status is unavailable for this logical peer link' : 'Authenticated peer relationship in the fixture'} between ${html(a.service)} and ${html(b.service)}.</p>
      <dl class="inspector-dl">
        <div><dt>Peer Link</dt><dd><b>${html(edge.a)} ↔ ${html(edge.b)}</b></dd></div>
        <div><dt>Services</dt><dd>${html(a.service)} ↔ ${html(b.service)}</dd></div>
      </dl>
      <div class="inspector-record"><div>LINK STATUS <b>${html(edge.status)}</b></div><div>TRANSPORT AUTHENTICATION <b>${edge.status === 'unknown' ? 'UNVERIFIED' : 'MODELED IN FIXTURE'}</b></div><div>WORKLOAD SESSION <b>UNCONFIRMED</b></div><div>DELIVERED BYTES <b>UNAVAILABLE</b></div></div>${relayInfo}
      <div class="truth-note">An authenticated peer link is not proof of process traffic, authority, or execution.</div>
    `;

    const attributes = {scope: `Logical peer link · ${edge.status}`};
    const provenance = {envelope: delivery?.envelope, transport: delivery?.event.transport};
    content = renderEntitySections(title, '', eyebrow, detailsHtml, attributes, provenance, edge, state.inspectorSection);
  } else if (detail) {
    const title = html(detail.id);
    const subtitle = `Synthetic node · ${html(FIXTURE.id)}`;
    const eyebrow = 'Selected node';

    const detailsHtml = `
      ${inspectJoinBanner(detail)}
      <span class="${stateBadge(detail.lineage && detail.status === 'fresh' ? 'observed' : 'unknown')}">${html(detail.confidence)}</span>
      <dl class="inspector-dl">
        <div><dt>Entity ID</dt><dd><b>${html(detail.id)}</b></dd></div>
        <div><dt>SPIFFE ID</dt><dd class="mono">${unavailable}</dd></div>
        <div><dt>Region & Cell</dt><dd>${html(detail.region)} / ${html(detail.cell)}</dd></div>
        <div><dt>Evidence Trust</dt><dd>${html(detail.confidence)}</dd></div>
      </dl>
      <div class="inspector-record"><div>REPORTING FEED <b>${html(detail.status.toUpperCase())}</b></div><div>WORKLOAD <b>${html(detail.service)}</b></div><div>LOCAL EVIDENCE <b>${detail.lineage ? 'PRESENT IN FIXTURE' : 'UNAVAILABLE'}</b></div><div>PEER CONTEXT <b>LOGICAL ONLY</b></div><div>PROCESS ANCHOR <b>${detail.lineage ? 'PARTIAL · ' + html(detail.lineage.at(-1).anchor) : 'NOT AVAILABLE'}</b></div></div>
      <span class="meta-kicker">Evidence limits</span><p class="mono">${html(detail.limitation)}</p>
      <button type="button" class="outline-button wide" data-action="EXPANSION" data-value="deep">OPEN FULL NODE ${uiIcon('arrow-up-right')}</button>
      <div class="truth-note"><strong>Source provenance</strong><p>Only Node 03 has source-local ancestry in this fixture.</p></div>
    `;

    const process = detail.status === 'fresh' ? detail.lineage?.at(-1) : null;
    const attributes = {
      scope: detail.confidence,
      processId: process ? `${process.command} · partial anchor (${process.anchor})` : null,
      hostPid: process ? '4892 (synthetic partial anchor)' : null,
    };
    content = renderEntitySections(title, subtitle, eyebrow, detailsHtml, attributes, {}, detail, state.inspectorSection);
  } else {
    content = '<div class="inspector-content"><div class="meta-kicker">No selection</div><p>Select a node or edge to inspect its synthetic source claims and limits.</p></div>';
  }

  const routeHref = state.inspectorOpen && state.inspectorTab !== 'audit' && (detail || edge || record) && !state.replayLinkError
    ? replayInspectionRoute(state) : '';
  const footer = routeHref
    ? `<footer class="kg-drawer-footer"><div class="kg-drawer-footer-actions"><button type="button" class="outline-button kg-copy-btn" data-action="COPY_INSPECTOR_LINK" data-link="${html(routeHref)}" aria-label="Copy link to this selection">${copyButtonContent('Copy link', 'Copied')}</button><a class="outline-button" href="${html(routeHref)}">Link to this selection</a></div><span class="kg-drawer-link-status fine-print" role="status" aria-live="polite"></span></footer>`
    : '';
  return `<aside id="record-inspector" class="inspector ${state.inspectorOpen ? 'open ' : ''}kg-drawer" ${state.inspectorOpen ? '' : 'hidden'} aria-label="Investigation inspector"><div class="inspector-tabs kg-tabs kg-drawer-tabs" role="tablist" aria-label="Inspector views"><button type="button" role="tab" class="kg-tab kg-drawer-tab ${state.inspectorTab === 'investigate' ? 'selected active' : ''}" data-action="INSPECTOR" data-value="investigate" aria-selected="${state.inspectorTab === 'investigate'}" aria-pressed="${state.inspectorTab === 'investigate'}">Investigate</button><button type="button" role="tab" class="kg-tab kg-drawer-tab ${state.inspectorTab === 'audit' ? 'selected active' : ''}" data-action="INSPECTOR" data-value="audit" aria-selected="${state.inspectorTab === 'audit'}" aria-pressed="${state.inspectorTab === 'audit'}">Action / audit</button><button type="button" class="inspector-dismiss kg-drawer-close" data-action="INSPECTOR_CLOSE" aria-label="Close inspector" title="Close inspector (Esc)">${uiIcon('close', 16)}</button></div>${content}${footer}</aside>`;
}
