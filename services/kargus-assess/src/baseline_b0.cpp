#include "kargus/assess/baseline_b0.hpp"
#include <algorithm>

namespace kargus::assess {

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

std::vector<ActionProposalObject> BaselineB0Evaluator::evaluate_exec(
    const CausalDagEngine& dag,
    const DagNode& exec_node,
    const std::string& parent_node_id,
    const std::string& evidence_id,
    uint64_t now_ns
) {
    std::vector<ActionProposalObject> proposals;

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

    // Rule B0-01: Interactive shell spawned from webserver / network daemon (Log4Shell, RCE, Web Shell)
    if (is_interactive_shell(exec_node.binary_path) && parent_node_opt.has_value()) {
        const auto& parent = parent_node_opt.value();
        if (is_webserver_or_daemon(parent.binary_path)) {
            auto blast_radius = dag.simulate_consequence_containment(exec_node.id);
            bool hits_critical = dag.contains_critical_service(blast_radius);
            double sla_impact = std::min(1.0, 0.1 * static_cast<double>(blast_radius.size()));

            ActionProposalObject p;
            p.proposal_id = "prop-" + exec_node.id + "-b0-01";
            p.rule_id = "RULE-B0-01-SHELL-FROM-WEBSERVER";
            p.target_entity_id = exec_node.id;
            p.action_type = 1; // ACTION_TYPE_CGROUP_FREEZE (proto/kargus/v1/proposal.proto)
            p.estimated_availability_impact = sla_impact;
            p.estimated_security_benefit = 0.95;
            p.supporting_evidence_ids = {evidence_id};
            p.analytical_model_version = "b0-strict-v1.0.0";
            p.proposal_time_ns = now_ns;

            p.certificate.target_node_id = exec_node.id;
            p.certificate.proposed_action = "CGROUP_FREEZE";
            p.certificate.downstream_affected_count = blast_radius.size();
            p.certificate.predicted_security_gain = 0.95;
            p.certificate.predicted_sla_impact = sla_impact;
            p.certificate.dwell_time_ms = 500;
            p.require_human_override = (sla_impact > 0.8 || hits_critical); // INV-ACT-10

            proposals.push_back(p);
        }
    }

    // Rule B0-02: Temporary directory / fileless memory execution
    if (is_temporary_directory(exec_node.binary_path)) {
        auto blast_radius = dag.simulate_consequence_containment(exec_node.id);
        bool hits_critical = dag.contains_critical_service(blast_radius);
        double sla_impact = std::min(1.0, 0.05 * static_cast<double>(blast_radius.size()));

        ActionProposalObject p;
        p.proposal_id = "prop-" + exec_node.id + "-b0-02";
        p.rule_id = "RULE-B0-02-TEMP-DIR-EXEC";
        p.target_entity_id = exec_node.id;
        p.action_type = 1; // ACTION_TYPE_CGROUP_FREEZE
        p.estimated_availability_impact = sla_impact;
        p.estimated_security_benefit = 0.90;
        p.supporting_evidence_ids = {evidence_id};
        p.analytical_model_version = "b0-strict-v1.0.0";
        p.proposal_time_ns = now_ns;

        p.certificate.target_node_id = exec_node.id;
        p.certificate.proposed_action = "CGROUP_FREEZE";
        p.certificate.downstream_affected_count = blast_radius.size();
        p.certificate.predicted_security_gain = 0.90;
        p.certificate.predicted_sla_impact = sla_impact;
        p.certificate.dwell_time_ms = 500;
        p.require_human_override = (sla_impact > 0.8 || hits_critical);

        proposals.push_back(p);
    }

    // Rule B0-03: Privilege mutation without legitimate sudo/su
    if (exec_node.uid == 0 && parent_node_opt.has_value()) {
        const auto& parent = parent_node_opt.value();
        if (parent.uid > 0) {
            bool is_legit_priv_escalation = (
                exec_node.binary_path == "/usr/bin/sudo" ||
                exec_node.binary_path == "/usr/bin/su" ||
                exec_node.binary_path == "/bin/su"
            );
            if (!is_legit_priv_escalation) {
                auto blast_radius = dag.simulate_consequence_containment(exec_node.id);
                bool hits_critical = dag.contains_critical_service(blast_radius);
                double sla_impact = std::min(1.0, 0.15 * static_cast<double>(blast_radius.size()));

                ActionProposalObject p;
                p.proposal_id = "prop-" + exec_node.id + "-b0-03";
                p.rule_id = "RULE-B0-03-PRIVILEGE-MUTATION";
                p.target_entity_id = exec_node.id;
                p.action_type = 1; // ACTION_TYPE_CGROUP_FREEZE
                p.estimated_availability_impact = sla_impact;
                p.estimated_security_benefit = 0.98;
                p.supporting_evidence_ids = {evidence_id};
                p.analytical_model_version = "b0-strict-v1.0.0";
                p.proposal_time_ns = now_ns;

                p.certificate.target_node_id = exec_node.id;
                p.certificate.proposed_action = "CGROUP_FREEZE";
                p.certificate.downstream_affected_count = blast_radius.size();
                p.certificate.predicted_security_gain = 0.98;
                p.certificate.predicted_sla_impact = sla_impact;
                p.certificate.dwell_time_ms = 500;
                p.require_human_override = (sla_impact > 0.8 || hits_critical); // INV-ACT-10

                proposals.push_back(p);
            }
        }
    }

    // Rule B0-04: Ancestor cgroup traversal uncertain / read error (Fail-Closed Safety under Uncertainty R-04)
    if (exec_node.traversal_uncertainty) {
        auto blast_radius = dag.simulate_consequence_containment(exec_node.id);
        bool hits_critical = dag.contains_critical_service(blast_radius);
        double sla_impact = std::min(1.0, 0.02 * static_cast<double>(blast_radius.size()));

        ActionProposalObject p;
        p.proposal_id = "prop-" + exec_node.id + "-b0-04";
        p.rule_id = "RULE-B0-04-ANCESTOR-TRAVERSAL-UNCERTAIN";
        p.target_entity_id = exec_node.id;
        p.action_type = 1; // ACTION_TYPE_CGROUP_FREEZE (Scoped Safe-Hold)
        p.estimated_availability_impact = sla_impact;
        p.estimated_security_benefit = 0.85;
        p.supporting_evidence_ids = {evidence_id};
        p.analytical_model_version = "b0-strict-v1.0.0";
        p.proposal_time_ns = now_ns;

        p.certificate.target_node_id = exec_node.id;
        p.certificate.proposed_action = "CGROUP_FREEZE";
        p.certificate.downstream_affected_count = blast_radius.size();
        p.certificate.predicted_security_gain = 0.85;
        p.certificate.predicted_sla_impact = sla_impact;
        p.certificate.dwell_time_ms = 500;
        p.require_human_override = (sla_impact > 0.8 || hits_critical);

        proposals.push_back(p);
    }

    return proposals;
}

} // namespace kargus::assess
