import { ANALYTICS_FIXTURE } from './analytics-data.js';
import { RECORDED_EVIDENCE } from './recorded-evidence.js';
import { copyHashMarkup, html, rowChevronSvg, specRefsDetails } from './helpers.js';

/**
 * Raw signed in-toto Statement v0.1 wrapped in DSSE envelope metadata.
 */
const RAW_DSSE_ENVELOPE = {
  payloadType: 'https://in-toto.io/Statement/v0.1',
  payload: 'eyJfdHlwZSI6ICdodHRwczovL2luLXRvdG8uaW8vU3RhdGVtZW50L3YwLjEnLCAnc3ViamVjdCc6IFt7J25hbWUnOiAnL3N5cy9mcy9jZ3JvdXAvc3lzdGVtLnNsaWNlL2F1dGgtc2VydmljZS1wcm9kLThmMi5zY29wZScsICdkaWdlc3QnOiB7J2JsYWtlMyc6ICdlM2IwYzQ0Mjk4ZmMxYzE0OWFmYmY0Yzg5OTZmYjkyNDI3YWU0MWU0NjQ5YjkzNGNhNDk1OTkxYjc4NTJiODU1J319XSwgJ3ByZWRpY2F0ZVR5cGUnOiAnaHR0cHM6Ly9rYXJndXMuc2VjdXJpdHkvYXR0ZXN0YXRpb24vY29udGFpbm1lbnQtYWN0aW9uL3YxJywgJ3ByZWRpY2F0ZSc6IHsnYWN0dWF0aW9uJzogJ2Nncm91cC5mcmVlemUnLCAndGFyZ2V0X3BpZCc6IDQ4OTIsICdpbml0aWF0b3InOiAna2FyZ3VzLWF1dGgtZGFlbW9uJywgJ3RhcmdldF9wZXAnOiAna2FyZ3VzLXBlcC13ZXN0LTAxJywgJ3BoaV9hZG1pdCc6ICdNT0RFTEVEX1BBU1MnLCAnYnlzdGFuZGVyc19hZmZlY3RlZCc6IDAsICd1bmRvX3JlY2VpcHRfcmVmJzogJ3RoYXctcmNwdC04ZjEyYSd9fQ==',
  signatures: [
    {
      keyid: 'spiffe://kargus.mesh/node/west-01',
      sig: 'MEQCIBZ9j1Z7dKqT+hL8Y3x9Gv2Z1p3m7k4w6v1u0t9s8r7qAiB+2y4x6w8v0u2t4s6r8q0p2m4k6w8v0u2t4s6r8q=='
    }
  ],
  dsse_metadata: {
    envelope_id: 'd26-m1-containment-001',
    blake3_digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    signer_algorithm: 'Ed25519',
    temporal_coordinates: {
      t_e_ns: 0,
      t_o_offset_us: '+1.42 µs',
      t_r_offset_us: '+18.40 µs',
      t_p_offset_us: '+48.12 µs',
      t_v_expiry: '+10.0 ms'
    },
    in_toto_statement: {
      _type: 'https://in-toto.io/Statement/v0.1',
      subject: [
        {
          name: '/sys/fs/cgroup/system.slice/auth-service-prod-8f2.scope',
          digest: {
            blake3: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
          }
        }
      ],
      predicateType: 'https://kargus.security/attestation/containment-action/v1',
      predicate: {
        actuation: 'cgroup.freeze',
        target_pid: 4892,
        initiator: 'kargus-auth-daemon',
        target_pep: 'kargus-pep-west-01',
        phi_admit: 'MODELED_PASS',
        bystanders_affected: 0,
        undo_receipt_ref: 'thaw-rcpt-8f12a'
      }
    }
  }
};

/**
 * Chronological audit ledger entries.
 */
const AUDIT_LEDGER_ENTRIES = [
  {
    timestamp: '17:42:10.104820',
    eventKind: 'Observed',
    subjectHash: 'blake3:e3b0c442...855',
    fullHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    signerId: 'spiffe://kargus.mesh/node/west-01/obs',
    verdict: 'Signed',
    receiptId: 'dsse-evt-west01-104820',
    caseIndex: 1,
    perspective: 'audit'
  },
  {
    timestamp: '17:42:10.105102',
    eventKind: 'Assessed',
    subjectHash: 'blake3:7a41c998...12b',
    fullHash: '7a41c99810f2d4e689a7413bc5419024f2b1c8e90a8237194f1c99208471e12b',
    signerId: 'spiffe://kargus.mesh/node/west-01/assess',
    verdict: 'Verified',
    receiptId: 'dsse-assess-west01-001',
    caseIndex: 1,
    perspective: 'overview'
  },
  {
    timestamp: '17:42:10.105410',
    eventKind: 'Authorized',
    subjectHash: 'blake3:9f82d103...cc4',
    fullHash: '9f82d1034c568910beaf17283920194857201948571029384756102938475cc4',
    signerId: 'spiffe://kargus.mesh/node/west-01/auth',
    verdict: 'Minted',
    receiptId: 'cap-8f2a-cgroup-freeze',
    caseIndex: 1,
    perspective: 'decision'
  },
  {
    timestamp: '17:42:10.106550',
    eventKind: 'Admitted',
    subjectHash: 'blake3:d481b7a2...09e',
    fullHash: 'd481b7a29e48102938475610293847561029384756102938475610293847509e',
    signerId: 'spiffe://kargus.mesh/node/west-01/pep',
    verdict: 'Executed',
    receiptId: 'd26-m1-containment-001',
    caseIndex: 1,
    perspective: 'decision'
  },
  {
    timestamp: '17:42:10.114200',
    eventKind: 'Thaw verified',
    subjectHash: 'blake3:3c90f418...5a7',
    fullHash: '3c90f418591029384756102938475610293847561029384756102938475615a7',
    signerId: 'spiffe://kargus.mesh/node/west-01/oracle',
    verdict: 'Restored',
    receiptId: 'thaw-rcpt-8f12a',
    caseIndex: 1,
    perspective: 'decision'
  }
];

/**
 * Renders the Cryptographic Provenance & In-Toto DSSE Evidence Ledger destination view (Zone 1/3).
 *
 * @param {Object} state Application state containing destinationQuery, theme, etc.
 * @returns {string} HTML markup for the evidence destination page.
 */
export function evidenceDestinationView(state) {
  const prov = ANALYTICS_FIXTURE?.CRYPTOGRAPHIC_PROVENANCE ?? {};
  const summary = prov.audit_summary ?? {};
  const dsse = prov.dsse_inspection ?? {};

  const totalEnvelopes = summary.total_verified_envelopes !== undefined ? Number(summary.total_verified_envelopes).toLocaleString('en-US') : 'Unavailable in fixture';
  const activeSignerKeys = summary.active_signer_keys_count !== undefined ? `${summary.active_signer_keys_count} modeled Ed25519 keys` : 'Unavailable in fixture';
  const signingAlgorithm = summary.signature_algorithm && summary.hash_algorithm ? `${summary.signature_algorithm} + ${summary.hash_algorithm}` : 'Ed25519 + BLAKE3 (modeled)';
  const svidValidity = dsse.svid_validity_remaining ? `${dsse.svid_validity_remaining} (example)` : 'Unavailable in fixture';

  const query = (state?.destinationQuery ?? '').trim().toLowerCase();
  const allRows = AUDIT_LEDGER_ENTRIES;
  const filteredRows = allRows.filter(row => {
    if (!query) return true;
    const matchTargets = [
      row.timestamp,
      row.eventKind,
      row.subjectHash,
      row.fullHash,
      row.signerId,
      row.verdict,
      row.receiptId
    ];
    return matchTargets.some(val => String(val).toLowerCase().includes(query));
  });

  const rawJsonFormatted = JSON.stringify(RAW_DSSE_ENVELOPE, null, 2);

  const verdictBadge = (verdict) => {
    const isGood = ['Signed', 'Verified', 'Minted', 'Executed', 'Restored'].includes(verdict);
    const tagClass = isGood ? 'status-good' : 'status-warn';
    return `<span class="status-tag ${tagClass} evidence-badge-11px">${html(verdict)}</span>`;
  };

  return `<section class="dest-section evidence-dest-section" aria-labelledby="evidence-dest-heading">
    <header class="dest-header evidence-dest-header-text">
      <div class="evidence-layout-space-between-flex-start">
        <div>
          <h2 id="evidence-dest-heading" class="evidence-heading-18px-ink">Cryptographic Provenance &amp; In-Toto DSSE Evidence Ledger (Synthetic Example)</h2>
          <p class="dest-source evidence-description-13px-secondary-text">Modeled supply chain and attestation envelope structure (no live signer or verifier attached)</p>
          ${specRefsDetails([
            ['Architecture zone', 'Zone 1 ingestion & Zone 3 provenance'],
            ['Statement format', 'https://in-toto.io/Statement/v0.1'],
            ['Retained packet scope', RECORDED_EVIDENCE.scope],
          ])}
        </div>
        <div class="evidence-layout-center-8px">
          <span class="status-tag status-warn evidence-status-good-badge-11px">SYNTHETIC EVIDENCE</span>
        </div>
      </div>
    </header>

    <div class="dest-metrics evidence-dest-metrics-grid-min-210-12px kg-kpi-strip" aria-label="Synthetic cryptographic provenance KPI summary">
      <div class="evidence-vault-card-layout-column-flex-start">
        <span class="evidence-text-secondary-text-12px">Modeled envelopes</span>
        <strong class="evidence-value-ink">${html(totalEnvelopes)}</strong>
        <small class="evidence-description-12px-secondary-text">Synthetic fixture example · unverified</small>
      </div>

      <div class="evidence-vault-card-layout-column-flex-start">
        <span class="evidence-text-secondary-text-12px">Modeled signer keys</span>
        <strong class="evidence-value-ink">${html(activeSignerKeys)}</strong>
        <small class="evidence-description-12px-secondary-text">Example key inventory (fixture)</small>
      </div>

      <div class="evidence-vault-card-layout-column-flex-start">
        <span class="evidence-text-secondary-text-12px">Declared algorithm</span>
        <strong class="evidence-value-ink-2">Ed25519 + BLAKE3</strong>
        <small class="evidence-description-12px-secondary-text">${html(signingAlgorithm)}</small>
      </div>

      <div class="evidence-vault-card-layout-column-flex-start">
        <span class="evidence-text-secondary-text-12px">Example SVID window</span>
        <strong class="evidence-value-ink">${html(svidValidity)}</strong>
        <small class="evidence-description-11px-accent">Modeled <code class="mono">spiffe://kargus.mesh</code> domain</small>
      </div>
    </div>

    <div class="dsse-inspector-panel evidence-dsse-inspector-panel-panel-18px-20px-paper">
      <div class="evidence-layout-space-between-center">
        <div class="evidence-layout-center-10px">
          <h3 class="evidence-heading-15px-ink">Modeled DSSE Envelope Inspector</h3>
          <span class="status-tag status-warn evidence-status-good-badge-11px">Modeled example · not verified</span>
        </div>
        <div class="workload-layout-8px">
          <span class="fine-print">Synthetic payload · not a retained native case</span>
        </div>
      </div>

      <div class="envelope-meta-grid evidence-envelope-meta-grid-grid-min-240-10px">
        <div class="evidence-panel-10px-12px-panel">
          <span class="evidence-text-secondary-text-11px">Example envelope ID</span>
          <strong class="evidence-value-13px-ink"><code class="mono">d26-m1-containment-001</code> <small class="evidence-description-secondary-text">(example)</small></strong>
        </div>
        <div class="evidence-panel-10px-12px-panel">
          <span class="evidence-text-secondary-text-11px">Payload type</span>
          <code class="mono evidence-text-ink-12px">https://in-toto.io/Statement/v0.1</code>
        </div>
        <div class="evidence-panel-10px-12px-panel">
          <span class="evidence-text-secondary-text-11px">Example signer ID</span>
          <span class="evidence-text-ink-12px"><code class="mono">spiffe://kargus.mesh/node/west-01</code> <small class="evidence-description-secondary-text">(Modeled: Ed25519)</small></span>
        </div>
        <div class="evidence-panel-10px-12px-panel-2">
          <span class="evidence-text-secondary-text-11px">Example payload digest (BLAKE3)</span>
          ${copyHashMarkup(RAW_DSSE_ENVELOPE.dsse_metadata.blake3_digest, { label: 'modeled DSSE BLAKE3 digest' })}
        </div>
      </div>

      <div class="temporal-coordinate-box evidence-temporal-coordinate-box-panel-14px-panel">
        <div class="evidence-layout-space-between-center-2">
          <span class="evidence-text-ink-12px-2">
            Modeled 5-Point Temporal Coordinate (&Tau;)
          </span>
          <span class="evidence-text-secondary-text-11px">
            Example binding · <span class="mono">10 ms</span> design window
          </span>
        </div>
        <div class="temporal-steps-grid evidence-temporal-steps-grid-grid-min-130-8px">
          <div class="evidence-panel-8px-10px-paper">
            <span class="workload-text-secondary-text-11px-3">t<sub>e</sub> (Entry)</span>
            <strong class="mono evidence-value-13px-ink-2">.000000000</strong>
            <small class="evidence-description-10px-secondary-text">Syscall invocation</small>
          </div>
          <div class="evidence-panel-8px-10px-paper">
            <span class="workload-text-secondary-text-11px-3">t<sub>o</sub> (eBPF)</span>
            <strong class="mono evidence-value-13px-chart-green">+1.42 µs</strong>
            <small class="evidence-description-10px-secondary-text">In-kernel timestamp</small>
          </div>
          <div class="evidence-panel-8px-10px-paper">
            <span class="workload-text-secondary-text-11px-3">t<sub>r</sub> (Broker)</span>
            <strong class="mono evidence-value-13px-ink-2">+18.40 µs</strong>
            <small class="evidence-description-10px-secondary-text">Zone 1 ingress</small>
          </div>
          <div class="evidence-panel-8px-10px-paper">
            <span class="workload-text-secondary-text-11px-3">t<sub>p</sub> (Seal)</span>
            <strong class="mono evidence-value-13px-accent">+48.12 µs</strong>
            <small class="evidence-description-10px-secondary-text">DSSE wrapped</small>
          </div>
          <div class="evidence-panel-8px-10px-paper">
            <span class="workload-text-secondary-text-11px-3">t<sub>v</sub> (Expiry)</span>
            <strong class="mono evidence-value-13px-secondary-text">+10.0 ms</strong>
            <small class="evidence-description-10px-secondary-text">Max valid window</small>
          </div>
        </div>
      </div>

      <div class="predicate-details-box evidence-predicate-details-box-text">
        <div class="evidence-text-secondary-text-12px-2">
          Attestation predicate details
        </div>
        <div class="predicate-grid evidence-predicate-grid-grid-min-200-10px">
          <div class="evidence-panel-8px-12px-panel">
            <span class="workload-text-secondary-text-11px">Actuation</span>
            <code class="evidence-code-ink">cgroup.freeze</code>
          </div>
          <div class="evidence-panel-8px-12px-panel">
            <span class="workload-text-secondary-text-11px">Target PID</span>
            <strong class="mono evidence-value-ink-3">4892</strong>
          </div>
          <div class="evidence-panel-8px-12px-panel">
            <span class="workload-text-secondary-text-11px">Initiator</span>
            <code class="mono evidence-text-ink-11px">kargus-auth-daemon</code>
          </div>
          <div class="evidence-panel-8px-12px-panel">
            <span class="workload-text-secondary-text-11px">Target PEP</span>
            <code class="mono evidence-text-ink-11px">kargus-pep-west-01</code>
          </div>
          <div class="evidence-panel-8px-12px-panel">
            <span class="workload-text-secondary-text-11px">Phi_admit (&Phi;<sub>admit</sub>)</span>
            <span class="status-tag status-warn evidence-status-good-badge">Modeled pass (unverified)</span>
          </div>
          <div class="evidence-panel-8px-12px-panel">
            <span class="workload-text-secondary-text-11px">Bystanders affected</span>
            <strong class="evidence-value-ink">0 (modeled)</strong>
          </div>
          <div class="evidence-panel-8px-12px-panel-2">
            <span class="workload-text-secondary-text-11px">Example undo receipt ref</span>
            <div class="evidence-layout-space-between-center-3">
              <code class="mono evidence-code-accent">thaw-rcpt-8f12a</code>
              <span class="fine-print">Modeled reference (distinct from D26/M1)</span>
            </div>
          </div>
        </div>
      </div>
    </div>

    <details class="ana-details evidence-ana-details-panel-10px-14px-panel">
      <summary class="evidence-text-accent-13px">
        View Modeled DSSE Envelope JSON
      </summary>
      <pre class="yaml-code evidence-yaml-code-code-11px"><code>${html(rawJsonFormatted)}</code></pre>
    </details>

    <div class="dest-ledger-container evidence-dest-ledger-container-panel-18px-20px-panel">
      <div class="evidence-layout-space-between-center-4">
        <div>
          <h3 class="workload-heading-15px-ink">Modeled Chronological Audit Ledger (Synthetic Example)</h3>
          <p class="evidence-description-12px-secondary-text-2">Illustrative sequence (no live DSSE verifier connected)</p>
        </div>
        <p class="dest-count evidence-description-12px-secondary-text-2" role="status">
          ${filteredRows.length} of ${allRows.length} records
        </p>
      </div>

      <div class="dest-toolbar evidence-dest-toolbar-text">
        <label class="dest-search">
          <span>Filter audit ledger</span>
          <input type="search" data-action="DESTINATION_QUERY" maxlength="128" autocomplete="off" value="${html(state?.destinationQuery ?? '')}" placeholder="Search by hash, signer, or verdict...">
        </label>
        ${query ? `<button type="button" data-action="CLEAR_DESTINATION_QUERY" class="outline-button evidence-control-4px-8px-11px">Reset filter</button>` : ''}
      </div>

      ${filteredRows.length === 0 ? `
        <p class="dest-empty evidence-dest-empty-description-13px-secondary-text">
          No matching records in this ledger. <button type="button" data-action="CLEAR_DESTINATION_QUERY" class="outline-button">Reset filter</button>
        </p>
      ` : `
        <div class="dest-table-scroll" role="region" aria-label="Modeled chronological audit ledger" tabindex="0">
          <table class="dest-table">
            <caption class="sr-only">Modeled chronological audit ledger</caption>
            <thead>
              <tr>
                <th scope="col">Example UTC timestamp</th>
                <th scope="col">Event kind</th>
                <th scope="col">Subject hash (BLAKE3)</th>
                <th scope="col">Signer ID (example)</th>
                <th scope="col">Modeled verdict</th>
                <th scope="col">Example receipt ref</th>
              </tr>
            </thead>
            <tbody>
              ${filteredRows.map(row => `<tr class="kg-linked-row">
                <th scope="row" class="mono evidence-cell-600">
                  ${html(row.timestamp)}
                </th>
                <td>
                  <span class="evidence-panel-2px-6px-bg-subtle">
                    ${html(row.eventKind)}
                  </span>
                </td>
                <td class="evidence-text-ink-12px">
                  ${copyHashMarkup(row.fullHash, { prefix: 'blake3:', label: `${row.eventKind} subject BLAKE3 hash` })}
                </td>
                <td class="mono workload-description-11px-secondary-text">
                  ${html(row.signerId)}
                </td>
                <td>
                  ${verdictBadge(row.verdict)}
                </td>
                <td class="evidence-text-ink-12px">
                  <button type="button" class="dest-link" data-action="OPEN_NATIVE_CASE" data-index="${row.caseIndex}" data-value="${html(row.perspective)}">
                    <code class="mono">${html(row.receiptId)}</code> ${rowChevronSvg()}
                  </button> <small>(modeled)</small>
                </td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      `}
    </div>

    <div class="dest-section recorded-cases-summary evidence-recorded-cases-summary-panel-16px-18px-panel">
      <div class="evidence-layout-space-between-center-2">
        <h3 class="evidence-heading-14px-ink">Separate Retained Native Linux Captures (Scope: ${html(RECORDED_EVIDENCE.scope)})</h3>
        <div>${copyHashMarkup(RECORDED_EVIDENCE.packetSha256, { prefix: 'Packet SHA-256: ', label: 'D26/M1 packet SHA-256' })}</div>
      </div>
      <p class="evidence-description-12px-secondary-text-3">Separate pinned Linux single-node testbed cases (distinct from the synthetic DSSE example above).</p>
      <div class="dest-table-scroll" role="region" aria-label="Native recorded cases" tabindex="0">
        <table class="dest-table">
          <caption class="sr-only">Retained native Linux testbed cases</caption>
          <thead>
            <tr>
              <th scope="col">Scenario</th>
              <th scope="col">Run ID</th>
              <th scope="col">Outcome</th>
              <th scope="col">Observation kind</th>
              <th scope="col">Cleanup</th>
              <th scope="col" class="num">Case #</th>
              <th scope="col">Inspect</th>
            </tr>
          </thead>
          <tbody>
            ${(RECORDED_EVIDENCE.cases || []).map((c, idx) => `<tr class="kg-linked-row">
              <th scope="row"><strong>${html(c.scenario === 'missing-proof' ? 'Presenter Mismatch' : 'Normal Containment')}</strong></th>
              <td class="mono evidence-dest-link-control-11px">${html(c.runId)}</td>
              <td><span class="status-tag ${c.outcome.includes('REJECTED') ? 'status-warn' : 'status-good'}">${html(c.outcome)}</span></td>
              <td class="mono evidence-dest-link-control-11px">${html(c.observation?.kind ?? '--')}</td>
              <td><span class="status-tag status-good">${html(c.cleanup ?? '--')}</span></td>
              <td class="num">${idx + 1}</td>
              <td>
                <button type="button" class="dest-link" data-action="OPEN_NATIVE_CASE" data-index="${idx}" data-value="audit">
                  Inspect Case ${idx + 1} ${rowChevronSvg()}
                </button>
              </td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>
  </section>`;
}
