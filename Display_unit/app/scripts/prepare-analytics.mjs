import { readFile } from 'node:fs/promises';

const source = new URL('../../../docs/architecture-gap-and-evolution/display-layer/prototype/index.html', import.meta.url);

// Fields approved for the browser projection. A new source field stays private by default.
const projection = {
  FLEET_TOPOLOGY: {
    summary: 'total_nodes healthy_nodes stale_nodes active_containment_nodes total_regions total_cells net_throughput_gbps wire_expansion_pct retry_packets_sec packet_drop_count',
    regions: 'region_id name total_nodes healthy_nodes stale_nodes active_containment_nodes cells_count throughput_gbps avg_rtt_ms wire_expansion_pct active_tunnels status',
    cell_07: {fields:'name cluster region', nodes:'id name role status kernel uptime cpu_pct rss_mb lsm_status containment'},
    peer_link_matrix:'source target status transport rtt_ms queue_depth wire_expansion_pct drop_count throughput_mbps cipher last_handshake',
  },
  ZONE0_KERNEL_PMU: {
    fields: 'host_id host_name kernel_version lsm_framework verifier_status',
    hooks: 'name hook_point status prog_id fd verifier_insns max_insns stack_depth_bytes max_stack_bytes jit_status memory_locked_kb',
    ring_buffer: {fields:'map_type allocation_mb_per_core total_allocation_mb fill_watermark_pct peak_watermark_pct zero_syscall_consume_rate_pct epoll_fallback_sleep_rate_pct hardware_drops_count events_drained_per_sec avg_batch_size_events', per_core_metrics:'core_id fill_pct events_sec zero_syscall_pct drops'},
    pmu_counters: 'instructions_retired_per_sec cycles_per_instruction l1d_cache_miss_pct branch_mispredict_pct last_level_cache_miss_pct speculative_execution_anomalies memory_bus_locks_per_sec',
  },
  ZONE1_INGESTION: {active_syscall_stream: {fields:'id syscall verdict envelope_id', process:'pid ppid uid gid', temporal_coordinates:'t_e_formatted t_o_formatted t_r_formatted t_p_formatted t_v_formatted'}},
  ZONE2_THREAT_REASONING: {
    incident: 'id title severity host workload status containment_state first_observed_utc contained_utc containment_latency_ms',
    kahn_dag: {nodes:'id role pid ppid uid gid status', edges:'from to hook type label'},
    scm_counterfactual: {fields:'intervention intervention_target_pid predicted_collateral_loss collateral_pids_affected upstream_availability_impact_pct standby_failover_latency_ms mathematical_confidence_score', bystander_evaluations:'workload pid predicted_impact actual_status heartbeat_ms'},
    mitre_attack_matrix:'tactic_id name tactic severity status',
    byzantine_fusion:{fields:'score threshold verdict',contributing_observers:'observer_id role weight signer_valid byzantine_fault_prob'},
    smt_formal_invariants:'id name status prover proof_time_ms',
  },
  ZONE3_DECLARATIVE_POLICY: {
    desired_posture:'file_name git_revision reconciliation_mode',
    drift_ledger:{summary:'total_resources_tracked drifted_resources auto_reconciled manual_action_required', items:'resource target expected reality status severity'},
    capability_vault:{fields:'active_svid_issuance_rate nonce_vault_capacity nonce_vault_utilized nonce_collisions dsse_key_rotation_countdown signer_algorithm',active_tokens:'target action ttl_us status minted_utc'},
    phi_admit_checklist:'step name status latency_us',
    active_containments:'id target_cgroup primary_pid mechanism enforcement_point containment_state initiated_utc actuation_latency_ms collateral_bystander_count undo_receipt_id',
    bystander_heartbeats:'workload pid state heartbeat_rtt_ms cpu_pct rss_mb status',
    thaw_receipts:'receipt_id target oracle readiness required_operator_confirmation',
  },
  CRYPTOGRAPHIC_PROVENANCE: {
    audit_summary:'total_verified_envelopes integrity_verdict active_signer_keys_count hash_algorithm signature_algorithm specification',
    dsse_inspection:{fields:'envelope_id payload_type signer_key_id signer_algorithm svid_expiration_utc svid_validity_remaining',in_toto_statement:{fields:'_type predicateType',predicate:'actuation target_pid initiator target_pep phi_admit_verified collateral_bystander_count undo_receipt_ref'}},
    chronological_audit_ledger:'timestamp_utc event_kind signer_id verdict envelope_link',
  },
  SLA_INFRASTRUCTURE_HEALTH:{
    latency_waterfall:{fields:'budget_max_ms total_measured_latency_ms budget_margin_ms budget_headroom_pct',stages:'id name time_us budget_us pct_of_budget'},
    host_resource_budgets:{resident_memory:'measured_mb target_ceiling_mb margin_mb',cpu_overhead:'measured_pct target_ceiling_pct margin_pct',ring_buffer_contention:'lock_contention_events',packet_drops:'total_drops'},
    systemd_daemons:'unit status pid memory_rss_mb memory_max_mb cpu_pct restarts watchdog_status zone',
  },
  FORENSIC_TIMELINE:{
    operating_modes:{live_stream:'event_rate_per_sec buffer_depth_events',forensic_scrubber:'time_window_start_utc time_window_end_utc'},
    milestones:'step timestamp_utc stage title active_cgroup_state',
  },
};

function selectFields(value, schema) {
  if (Array.isArray(value)) return value.map(entry => selectFields(entry, schema));
  const fields = typeof schema === 'string' ? schema : schema.fields;
  const result = {};
  for (const key of fields?.split(' ') ?? []) {
    if (!['number','string','boolean'].includes(typeof value[key])) throw new Error('Invalid analytics scalar: ' + key);
    result[key] = value[key];
  }
  if (typeof schema !== 'string') {
    for (const [key, child] of Object.entries(schema)) {
      if (key !== 'fields') result[key] = selectFields(value[key], child);
    }
  }
  return result;
}

export async function buildAnalytics() {
  const page = await readFile(source, 'utf8');
  const embedded = page.match(/^\s*const EMBEDDED_DATA = (.+);\s*$/m);
  if (!embedded) throw new Error('Prototype dataset missing');
  const data = selectFields(JSON.parse(embedded[1]), projection);
  data.resourceSamples = {};
  for (const metric of ['cpu','rss']) {
    const marker = "drawResourceChart($('kg-" + metric + "-chart'), ";
    const series = page.split(marker)[1]?.match(/^\[([\d., ]+)\]/);
    if (!series) throw new Error('Prototype resource series missing: ' + metric);
    data.resourceSamples[metric] = JSON.parse(series[0]);
  }
  const safe = JSON.stringify(data, null, 2).replace(/[<>&\u2028\u2029]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4,'0'));
  return '// Generated by prepare-analytics.mjs from the static example.\nexport const ANALYTICS_FIXTURE = ' + safe + ';\n';
}
