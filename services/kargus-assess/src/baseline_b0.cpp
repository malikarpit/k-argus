#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include "kargus/assess/action_translation.hpp"
#include <algorithm>

namespace kargus::assess {

namespace {
void preserve_unknown_consequences(ActionProposalObject& proposal,
                                   const CounterfactualEvaluationResult& result) {
    if (result.model_completeness == AssessmentCompleteness::COMPLETE) return;
    // Support and observation heuristics cannot fill an absent consequence
    // model, including through the historical file/socket action fallback.
    proposal.action_type = kWireSafeHold.wire_value;
    proposal.consequence_complete = false;
    proposal.certificate.proposed_action = "SAFE_HOLD";
    proposal.require_human_override = true;
    proposal.estimated_security_benefit = 0.0;
    proposal.estimated_availability_impact = 0.0;
    proposal.certificate.predicted_security_gain = 0.0;
    proposal.certificate.predicted_sla_impact = 0.0;
    proposal.certificate.downstream_affected_count = 0;
    proposal.consequence_certificate_hash.clear();
    proposal.analytical_model_version += ";consequence=UNKNOWN";
}
} // namespace

bool BaselineB0Evaluator::is_interactive_shell(const std::string& binary_path) {
    if (binary_path.empty()) return false;
    static const std::vector<std::string> shells = {
        "/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh", "/bin/ash", "/bin/csh", "/bin/tcsh", "/bin/ksh",
        "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/zsh", "/usr/bin/ash", "/usr/bin/csh", "/usr/bin/tcsh", "/usr/bin/ksh",
        "/bin/busybox"
    };
    for (const auto& s : shells) {
        if (binary_path == s) return true;
    }
    auto slash = binary_path.find_last_of('/');
    std::string name = (slash == std::string::npos) ? binary_path : binary_path.substr(slash + 1);
    return (name == "sh" || name == "bash" || name == "dash" || name == "zsh" ||
            name == "ash" || name == "csh" || name == "tcsh" || name == "ksh");
}

bool BaselineB0Evaluator::is_webserver_or_daemon(const std::string& binary_path) {
    if (binary_path.empty()) return false;
    static const std::vector<std::string> daemons = {
        "nginx", "httpd", "apache2", "node", "nodejs", "python", "python3",
        "redis-server", "gunicorn", "uvicorn", "envoy", "caddy",
        "lighttpd", "mysqld", "postgres", "java", "ruby", "php"
    };
    auto slash = binary_path.find_last_of('/');
    std::string name = (slash == std::string::npos) ? binary_path : binary_path.substr(slash + 1);
    for (const auto& d : daemons) {
        if (name == d) return true;
        if (name.starts_with(d)) {
            // Exclude common monitoring agents like node_exporter
            if (d == "node" && name.starts_with("node_exporter")) {
                continue;
            }
            char next = name[d.length()];
            if (next == '-' || next == '.' || (next >= '0' && next <= '9')) {
                return true;
            }
        }
    }
    return false;
}

bool BaselineB0Evaluator::is_temporary_directory(const std::string& binary_path) {
    if (binary_path.empty()) return false;
    static const std::vector<std::string> temp_prefixes = {
        "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/lock/", "/var/run/", "memfd:", "/memfd:"
    };
    for (const auto& p : temp_prefixes) {
        if (binary_path.starts_with(p)) return true;
    }
    return false;
}

bool BaselineB0Evaluator::is_legitimate_privilege_escalation(const std::string& binary_path) {
    if (binary_path.empty()) return false;
    return (binary_path == "/usr/bin/sudo" ||
            binary_path == "/usr/bin/su" ||
            binary_path == "/bin/su");
}

bool BaselineB0Evaluator::is_sensitive_credential_file(const std::string& path) {
    if (path.empty()) return false;
    static const std::vector<std::string> prefixes = {
        "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/pam.d/",
        "/root/.ssh/", "memfd:", "/memfd:"
    };
    for (const auto& p : prefixes) {
        if (path.starts_with(p)) return true;
    }
    if (path.find(".ssh/id_") != std::string::npos || path.find("/.ssh/authorized_keys") != std::string::npos) {
        return true;
    }
    return false;
}

bool BaselineB0Evaluator::is_unauthorized_outbound_socket(const ParsedSocketConnect& conn, const std::string& binary_path) {
    if (conn.family != 2 /* AF_INET */ && conn.family != 10 /* AF_INET6 */) {
        return false;
    }
    // Check if loopback
    if (conn.remote_ip == "127.0.0.1" || conn.remote_ip == "::1" || conn.remote_ip.empty()) {
        return false;
    }
    // Interactive shell opening an outbound socket is a reverse shell
    if (is_interactive_shell(binary_path)) {
        return true;
    }
    // Also if comm is a shell or script engine attempting outbound connection
    if (conn.comm == "sh" || conn.comm == "bash" || conn.comm == "dash" || conn.comm == "zsh" ||
        conn.comm == "ash" || conn.comm == "nc" || conn.comm == "netcat" || conn.comm == "ncat") {
        return true;
    }
    return false;
}

std::vector<ActionProposalObject> BaselineB0Evaluator::evaluate_exec(
    const CausalDagEngine& dag,
    const DagNode& exec_node,
    const std::string& parent_node_id,
    const std::string& evidence_id,
    uint64_t now_ns,
    CounterfactualEvaluator* evaluator,
    const std::vector<EvidenceItemView>* corroborating_evidence,
    const CandidateIndependenceModel* ind_model
) {
    std::vector<ActionProposalObject> proposals;

    // Invariant: Every proposal must trace to admitted evidence (INV-E01, INV-ACT-09, REQ-EVID-001)
    if (evidence_id.empty()) {
        return proposals;
    }

    // Resolve effective OS parent: prefer explicit parent_node_id, fallback to exec_node.parent_node_id or dag lineage edge (R-09)
    std::string effective_parent_id = parent_node_id;
    if (effective_parent_id.empty()) {
        if (!exec_node.parent_node_id.empty()) {
            effective_parent_id = exec_node.parent_node_id;
        } else {
            auto lineage = dag.get_lineage_parent(exec_node.id);
            if (lineage.has_value()) {
                effective_parent_id = lineage.value();
            }
        }
    }
    auto parent_node_opt = dag.get_node(effective_parent_id);
    const bool missing_ancestry = !parent_node_opt.has_value();

    CounterfactualEvaluator local_evaluator;
    CounterfactualEvaluator* cf_eval = evaluator ? evaluator : &local_evaluator;

    // Helper lambda to construct certified proposal using SCM counterfactual evaluation
    auto construct_proposal = [&](const std::string& rule_id, double threat_conf) {
        auto cf_result = cf_eval->evaluate_candidate_actions(dag, exec_node.id, threat_conf, now_ns);

        auto blast_radius = cf_result.model_completeness == AssessmentCompleteness::COMPLETE
            ? dag.simulate_consequence_containment(exec_node.id) : std::vector<NodeId>{};
        bool hits_critical = dag.contains_critical_service(blast_radius);

        ActionProposalObject p;
        p.proposal_id = "prop-" + exec_node.id + "-" + rule_id;
        p.rule_id = rule_id;
        p.observation_rule_confidence = threat_conf;
        p.target_entity_id = exec_node.id;

        const auto resolved = resolve_proposal_action(cf_result.selected_action.has_value()
            ? std::optional{cf_result.selected_action->action} : std::nullopt);
        p.action_type = resolved.mapping.wire_value;
        if (!resolved.rejected) {
            p.estimated_availability_impact = cf_result.selected_action->availability_impact;
        } else {
            // CGROUP_FREEZE fallback (historical) is unsafe without a selected action.
            // Reject unsupported/absent actions into non-disruptive, escalated hold.
            p.estimated_availability_impact = 0.0;
        }
        p.estimated_security_benefit = resolved.rejected ? 0.0 : threat_conf;

        p.supporting_evidence_ids = {evidence_id};
        p.analytical_model_version = std::string(kAnalyticalModelVersionB0);
        p.proposal_time_ns = now_ns;

        p.certificate.target_node_id = exec_node.id;
        p.certificate.proposed_action = resolved.mapping.certificate_name;
        p.certificate.downstream_affected_count = blast_radius.size();
        p.certificate.predicted_security_gain = p.estimated_security_benefit;
        p.certificate.predicted_sla_impact = p.estimated_availability_impact;
        p.certificate.dwell_time_ms = 500;

        // Human override enforced if critical service involved, SLA impact excessive, or SCM vetoed (INV-ACT-10).
        // Unsupported/missing ancestry or traversal uncertainty strictly reduces authority (C04-B02 contract).
        p.require_human_override = (resolved.rejected ||
            p.action_type == kWireProcessTerminate.wire_value ||
            p.estimated_availability_impact > 0.8 || hits_critical || cf_result.require_human_override ||
            missing_ancestry || exec_node.traversal_uncertainty);

        if (missing_ancestry && rule_id != "RULE-B0-04-ANCESTOR-TRAVERSAL-UNCERTAIN") {
            // Unsupported/missing ancestry reduces authority:
            // High-impact destructive/network actions are capped to reversible CGROUP_FREEZE
            if (p.action_type == kWireProcessTerminate.wire_value || p.action_type == kWireNetworkIsolate.wire_value) {
                p.action_type = kWireCgroupFreeze.wire_value;
                p.certificate.proposed_action = "CGROUP_FREEZE";
            }
            // Discount estimated security benefit to reflect causal uncertainty
            p.estimated_security_benefit = std::min(p.estimated_security_benefit, 0.70);
            p.certificate.predicted_security_gain = p.estimated_security_benefit;
        }

        // Model T1 Independence & Paraconsistent Conflict Gating (INV-IND-01, ADR-0018, ADR-0019, ADR-0021, C07-B04)
        if (ind_model != nullptr && corroborating_evidence != nullptr && !corroborating_evidence->empty()) {
            auto eval_res = ind_model->evaluate(*corroborating_evidence);
            for (const auto& ev : *corroborating_evidence) {
                if (std::find(p.supporting_evidence_ids.begin(), p.supporting_evidence_ids.end(), ev.evidence_id) == p.supporting_evidence_ids.end()) {
                    p.supporting_evidence_ids.push_back(ev.evidence_id);
                }
            }

            // Bind cryptographic SupportCertificate (C07-B04)
            p.support_certificate = eval_res.certificate;
            p.consequence_certificate_hash = eval_res.certificate.canonical_digest;
            p.analytical_model_version = eval_res.certificate.analytical_model_version; // "T1-v2.1.0"
            p.estimated_security_benefit = eval_res.projected_probability;
            p.certificate.predicted_security_gain = eval_res.projected_probability;

            // Invariant 1: Paraconsistent conflict mass check (ADR-0019, EV-F04)
            // If conflict_mass >= 0.50 or verdict is CONTESTED, state is in Contradiction:
            // Downgrade to non-disruptive SAFE_HOLD and require human override.
            if (eval_res.conflict_mass >= 0.50 || eval_res.verdict == "CONTESTED") {
                p.action_type = 6; // ACTION_TYPE_SAFE_HOLD (proto/kargus/v1/proposal.proto)
                p.certificate.proposed_action = "SAFE_HOLD";
                p.require_human_override = true;
            }
            // Invariant 2: Conservative support lower bound & failure diversity (INV-PROJ-13, C07-B04)
            // Low conservative support (n_eff_low < min_support_low) or failed failure-diversity cannot escalate.
            else if (eval_res.verdict != "ADMIT" ||
                     eval_res.n_eff_low < ind_model->weights().min_support_low ||
                     eval_res.n_div_fail < ind_model->weights().min_failure_diversity) {
                if (p.action_type == 1 || p.action_type == 2 || p.action_type == 3 || p.action_type == 4 || p.action_type == 5) {
                    p.action_type = 6; // Downgrade to SAFE_HOLD
                    p.certificate.proposed_action = "SAFE_HOLD";
                }
                p.require_human_override = true;
            } else if (p.action_type == 3 || p.action_type == 4 || p.action_type == 5) {
                // Tier E3+ hard containment strictly requires N_eff_low >= 2.5
                if (eval_res.n_eff_low < 2.5) {
                    p.require_human_override = true;
                }
            }
        }

        preserve_unknown_consequences(p, cf_result);
        return p;
    };

    // Rule B0-01: Interactive shell spawned from webserver / network daemon (Log4Shell, RCE, Web Shell)
    if (is_interactive_shell(exec_node.binary_path) && parent_node_opt.has_value()) {
        const auto& parent = parent_node_opt.value();
        if (is_webserver_or_daemon(parent.binary_path)) {
            proposals.push_back(construct_proposal("RULE-B0-01-SHELL-FROM-WEBSERVER", 0.95));
        }
    }

    // Rule B0-02: Temporary directory / fileless memory execution
    if (is_temporary_directory(exec_node.binary_path)) {
        proposals.push_back(construct_proposal("RULE-B0-02-TEMP-DIR-EXEC", 0.90));
    }

    // Rule B0-03: Privilege mutation without legitimate sudo/su
    if (exec_node.uid == 0 && parent_node_opt.has_value()) {
        const auto& parent = parent_node_opt.value();
        if (parent.uid > 0) {
            if (!is_legitimate_privilege_escalation(exec_node.binary_path)) {
                proposals.push_back(construct_proposal("RULE-B0-03-PRIVILEGE-MUTATION", 0.98));
            }
        }
    }

    // Rule B0-04: Ancestor cgroup traversal uncertain / read error (Fail-Closed Safety under Uncertainty R-04)
    if (exec_node.traversal_uncertainty) {
        proposals.push_back(construct_proposal("RULE-B0-04-ANCESTOR-TRAVERSAL-UNCERTAIN", 0.85));
    }

    return proposals;
}

std::vector<ActionProposalObject> BaselineB0Evaluator::evaluate_socket_connect(
    const CausalDagEngine& dag,
    const ParsedSocketConnect& conn,
    const std::string& evidence_id,
    uint64_t now_ns,
    CounterfactualEvaluator* evaluator,
    const std::vector<EvidenceItemView>* corroborating_evidence,
    const CandidateIndependenceModel* ind_model
) {
    std::vector<ActionProposalObject> proposals;
    if (evidence_id.empty()) {
        return proposals;
    }

    std::string proc_id = "proc:v1:" + conn.host_boot_uuid + ":" + conn.cgroup_uuid + ":" +
                          std::to_string(conn.birth_time_ns) + ":" + std::to_string(conn.host_pid) + ":" +
                          std::to_string(conn.mnt_ns_id);

    auto proc_node_opt = dag.get_node(proc_id);
    std::string bin_path = proc_node_opt.has_value() ? proc_node_opt->binary_path : "";
    if (bin_path.empty()) {
        bin_path = conn.comm;
    }

    if (!is_unauthorized_outbound_socket(conn, bin_path)) {
        return proposals;
    }

    CounterfactualEvaluator local_evaluator;
    CounterfactualEvaluator* cf_eval = evaluator ? evaluator : &local_evaluator;

    const std::string rule_id = "RULE-B0-05-REVERSE-SHELL-SOCKET";
    const double threat_conf = 0.95;

    auto cf_result = cf_eval->evaluate_candidate_actions(dag, proc_id, threat_conf, now_ns);
    auto blast_radius = cf_result.model_completeness == AssessmentCompleteness::COMPLETE
        ? dag.simulate_consequence_containment(proc_id) : std::vector<NodeId>{};
    bool hits_critical = dag.contains_critical_service(blast_radius);

    ActionProposalObject p;
    p.proposal_id = "prop-" + proc_id + "-" + rule_id;
    p.rule_id = rule_id;
    p.observation_rule_confidence = threat_conf;
    p.target_entity_id = proc_id;

    const auto resolved = resolve_proposal_action(cf_result.selected_action.has_value()
        ? std::optional{cf_result.selected_action->action} : std::nullopt);

    if (!resolved.rejected) {
        p.action_type = resolved.mapping.wire_value;
        p.estimated_availability_impact = cf_result.selected_action->availability_impact;
        p.estimated_security_benefit = threat_conf;
        p.certificate.proposed_action = resolved.mapping.certificate_name;
    } else {
        p.action_type = kWireNetworkIsolate.wire_value;
        p.certificate.proposed_action = "NETWORK_ISOLATE";
        p.estimated_availability_impact = 0.05;
        p.estimated_security_benefit = threat_conf;
    }

    p.supporting_evidence_ids = {evidence_id};
    p.analytical_model_version = std::string(kAnalyticalModelVersionB0);
    p.proposal_time_ns = now_ns;

    p.certificate.target_node_id = proc_id;
    p.certificate.downstream_affected_count = blast_radius.size();
    p.certificate.predicted_security_gain = p.estimated_security_benefit;
    p.certificate.predicted_sla_impact = p.estimated_availability_impact;
    p.certificate.dwell_time_ms = 500;

    p.require_human_override = (resolved.rejected ||
        p.action_type == kWireProcessTerminate.wire_value ||
        p.estimated_availability_impact > 0.8 || hits_critical || cf_result.require_human_override ||
        !proc_node_opt.has_value() || (proc_node_opt.has_value() && proc_node_opt->traversal_uncertainty));

    // Fuse corroborating evidence if provided
    if (ind_model != nullptr && corroborating_evidence != nullptr && !corroborating_evidence->empty()) {
        auto eval_res = ind_model->evaluate(*corroborating_evidence);
        for (const auto& ev : *corroborating_evidence) {
            if (std::find(p.supporting_evidence_ids.begin(), p.supporting_evidence_ids.end(), ev.evidence_id) == p.supporting_evidence_ids.end()) {
                p.supporting_evidence_ids.push_back(ev.evidence_id);
            }
        }
        p.support_certificate = eval_res.certificate;
        p.consequence_certificate_hash = eval_res.certificate.canonical_digest;
        p.analytical_model_version = eval_res.certificate.analytical_model_version;
        p.estimated_security_benefit = eval_res.projected_probability;
        p.certificate.predicted_security_gain = eval_res.projected_probability;

        if (eval_res.conflict_mass >= 0.50 || eval_res.verdict == "CONTESTED") {
            p.action_type = 6;
            p.certificate.proposed_action = "SAFE_HOLD";
            p.require_human_override = true;
        } else if (eval_res.verdict != "ADMIT" ||
                   eval_res.n_eff_low < ind_model->weights().min_support_low ||
                   eval_res.n_div_fail < ind_model->weights().min_failure_diversity) {
            p.action_type = 6;
            p.certificate.proposed_action = "SAFE_HOLD";
            p.require_human_override = true;
        } else if (p.action_type == 3 || p.action_type == 4 || p.action_type == 5) {
            if (eval_res.n_eff_low < 2.5) {
                p.require_human_override = true;
            }
        }
    }

    preserve_unknown_consequences(p, cf_result);
    proposals.push_back(std::move(p));
    return proposals;
}

std::vector<ActionProposalObject> BaselineB0Evaluator::evaluate_file_open(
    const CausalDagEngine& dag,
    const ParsedFileOpen& file,
    const std::string& evidence_id,
    uint64_t now_ns,
    CounterfactualEvaluator* evaluator,
    const std::vector<EvidenceItemView>* corroborating_evidence,
    const CandidateIndependenceModel* ind_model
) {
    std::vector<ActionProposalObject> proposals;
    if (evidence_id.empty()) {
        return proposals;
    }

    if (!is_sensitive_credential_file(file.file_path)) {
        return proposals;
    }

    // Exclude legitimate root security services (e.g. sshd, login, sudo reading shadow/ssh)
    if (file.uid == 0 && (file.comm == "sshd" || file.comm == "login" || file.comm == "su" || file.comm == "sudo")) {
        return proposals;
    }

    std::string proc_id = "proc:v1:" + file.host_boot_uuid + ":" + file.cgroup_uuid + ":" +
                          std::to_string(file.birth_time_ns) + ":" + std::to_string(file.host_pid) + ":" +
                          std::to_string(file.mnt_ns_id);

    auto proc_node_opt = dag.get_node(proc_id);

    CounterfactualEvaluator local_evaluator;
    CounterfactualEvaluator* cf_eval = evaluator ? evaluator : &local_evaluator;

    const std::string rule_id = "RULE-B0-06-SENSITIVE-CREDENTIAL-ACCESS";
    const double threat_conf = 0.92;

    auto cf_result = cf_eval->evaluate_candidate_actions(dag, proc_id, threat_conf, now_ns);
    auto blast_radius = cf_result.model_completeness == AssessmentCompleteness::COMPLETE
        ? dag.simulate_consequence_containment(proc_id) : std::vector<NodeId>{};
    bool hits_critical = dag.contains_critical_service(blast_radius);

    ActionProposalObject p;
    p.proposal_id = "prop-" + proc_id + "-" + rule_id;
    p.rule_id = rule_id;
    p.observation_rule_confidence = threat_conf;
    p.target_entity_id = proc_id;

    const auto resolved = resolve_proposal_action(cf_result.selected_action.has_value()
        ? std::optional{cf_result.selected_action->action} : std::nullopt);

    if (!resolved.rejected) {
        p.action_type = resolved.mapping.wire_value;
        p.estimated_availability_impact = cf_result.selected_action->availability_impact;
        p.estimated_security_benefit = threat_conf;
        p.certificate.proposed_action = resolved.mapping.certificate_name;
    } else {
        p.action_type = kWireCgroupFreeze.wire_value;
        p.certificate.proposed_action = "CGROUP_FREEZE";
        p.estimated_availability_impact = 0.05;
        p.estimated_security_benefit = threat_conf;
    }

    p.supporting_evidence_ids = {evidence_id};
    p.analytical_model_version = std::string(kAnalyticalModelVersionB0);
    p.proposal_time_ns = now_ns;

    p.certificate.target_node_id = proc_id;
    p.certificate.downstream_affected_count = blast_radius.size();
    p.certificate.predicted_security_gain = p.estimated_security_benefit;
    p.certificate.predicted_sla_impact = p.estimated_availability_impact;
    p.certificate.dwell_time_ms = 500;

    p.require_human_override = (resolved.rejected ||
        p.action_type == kWireProcessTerminate.wire_value ||
        p.estimated_availability_impact > 0.8 || hits_critical || cf_result.require_human_override ||
        !proc_node_opt.has_value() || (proc_node_opt.has_value() && proc_node_opt->traversal_uncertainty));

    // Fuse corroborating evidence if provided
    if (ind_model != nullptr && corroborating_evidence != nullptr && !corroborating_evidence->empty()) {
        auto eval_res = ind_model->evaluate(*corroborating_evidence);
        for (const auto& ev : *corroborating_evidence) {
            if (std::find(p.supporting_evidence_ids.begin(), p.supporting_evidence_ids.end(), ev.evidence_id) == p.supporting_evidence_ids.end()) {
                p.supporting_evidence_ids.push_back(ev.evidence_id);
            }
        }
        p.support_certificate = eval_res.certificate;
        p.consequence_certificate_hash = eval_res.certificate.canonical_digest;
        p.analytical_model_version = eval_res.certificate.analytical_model_version;
        p.estimated_security_benefit = eval_res.projected_probability;
        p.certificate.predicted_security_gain = eval_res.projected_probability;

        if (eval_res.conflict_mass >= 0.50 || eval_res.verdict == "CONTESTED") {
            p.action_type = 6;
            p.certificate.proposed_action = "SAFE_HOLD";
            p.require_human_override = true;
        } else if (eval_res.verdict != "ADMIT" ||
                   eval_res.n_eff_low < ind_model->weights().min_support_low ||
                   eval_res.n_div_fail < ind_model->weights().min_failure_diversity) {
            p.action_type = 6;
            p.certificate.proposed_action = "SAFE_HOLD";
            p.require_human_override = true;
        } else if (p.action_type == 3 || p.action_type == 4 || p.action_type == 5) {
            if (eval_res.n_eff_low < 2.5) {
                p.require_human_override = true;
            }
        }
    }

    preserve_unknown_consequences(p, cf_result);
    proposals.push_back(std::move(p));
    return proposals;
}

} // namespace kargus::assess
