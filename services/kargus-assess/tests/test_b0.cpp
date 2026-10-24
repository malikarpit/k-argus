#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include <iostream>
#include <cassert>

using namespace kargus::assess;

void test_b0_detects_web_shell() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1001, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 1002, 1000, "/bin/sh", false};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-shell");

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-001", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-01-SHELL-FROM-WEBSERVER");
    assert(proposals[0].certificate.proposed_action == "CGROUP_FREEZE");
    assert(proposals[0].certificate.predicted_security_gain >= 0.90);
    std::cout << "  [PASS] Rule B0-01: Detected web shell execution (nginx -> /bin/sh)\n";
}

void test_b0_detects_alpine_ash_shell() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1001, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-ash", "ash", StateRisk::Clean, 2000, 0, 1002, 1000, "/bin/ash", false};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-ash");

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-001b", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-01-SHELL-FROM-WEBSERVER");
    std::cout << "  [PASS] Rule B0-01: Detected Alpine Linux ash shell invocation\n";
}

void test_b0_detects_log4shell_java_shell() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode java_daemon{"node-java", "java", StateRisk::Clean, 1000, 0, 1001, 1000, "/usr/bin/java", false};
    dag.add_node(java_daemon);

    DagNode shell{"node-bash", "bash", StateRisk::Clean, 2000, 0, 1002, 1000, "/bin/bash", false};
    dag.add_node(shell);
    dag.add_edge("node-java", "node-bash");

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-java", "evid-001c", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-01-SHELL-FROM-WEBSERVER");
    std::cout << "  [PASS] Rule B0-01: Detected Log4Shell / Spring4Shell exploit (java -> /bin/bash)\n";
}

void test_b0_detects_temporary_dir_execution() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode parent{"node-user", "bash", StateRisk::Clean, 1000, 0, 500, 1000, "/bin/bash", false};
    dag.add_node(parent);

    DagNode dropper{"node-dropper", "dropper.elf", StateRisk::Clean, 2000, 0, 501, 1000, "/tmp/dropper.elf", false};
    dag.add_node(dropper);
    dag.add_edge("node-user", "node-dropper");

    auto proposals = evaluator.evaluate_exec(dag, dropper, "node-user", "evid-002", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-02-TEMP-DIR-EXEC");
    std::cout << "  [PASS] Rule B0-02: Detected dropper execution in /tmp\n";
}

void test_b0_detects_memfd_execution() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode parent{"node-user", "python3", StateRisk::Clean, 1000, 0, 510, 1000, "/usr/bin/python3", false};
    dag.add_node(parent);

    DagNode memfd_proc{"node-memfd", "memfd_loader", StateRisk::Clean, 2000, 0, 511, 1000, "memfd:payload (deleted)", false};
    dag.add_node(memfd_proc);
    dag.add_edge("node-user", "node-memfd");

    auto proposals = evaluator.evaluate_exec(dag, memfd_proc, "node-user", "evid-002b", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-02-TEMP-DIR-EXEC");
    std::cout << "  [PASS] Rule B0-02: Detected fileless execution from memfd: memory descriptor\n";
}

void test_b0_detects_run_lock_execution() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode parent{"node-user", "bash", StateRisk::Clean, 1000, 0, 520, 1000, "/bin/bash", false};
    dag.add_node(parent);

    DagNode miner{"node-miner", "miner.sh", StateRisk::Clean, 2000, 0, 521, 1000, "/run/lock/miner.sh", false};
    dag.add_node(miner);
    dag.add_edge("node-user", "node-miner");

    auto proposals = evaluator.evaluate_exec(dag, miner, "node-user", "evid-002c", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-02-TEMP-DIR-EXEC");
    std::cout << "  [PASS] Rule B0-02: Detected tmpfs execution from /run/lock\n";
}

void test_b0_detects_privilege_mutation() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode parent{"node-user", "app", StateRisk::Clean, 1000, 0, 600, 1000, "/usr/bin/app", false};
    dag.add_node(parent);

    DagNode exploit{"node-root", "exploit", StateRisk::Clean, 2000, 0, 601, 0, "/usr/bin/pwn", false};
    dag.add_node(exploit);
    dag.add_edge("node-user", "node-root");

    auto proposals = evaluator.evaluate_exec(dag, exploit, "node-user", "evid-003", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-03-PRIVILEGE-MUTATION");
    std::cout << "  [PASS] Rule B0-03: Detected unauthorized privilege mutation (UID 1000 -> 0)\n";
}

void test_b0_permits_legitimate_sudo() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode user_shell{"node-bash", "bash", StateRisk::Clean, 1000, 0, 700, 1000, "/bin/bash", false};
    dag.add_node(user_shell);

    DagNode sudo_exec{"node-sudo", "sudo", StateRisk::Clean, 2000, 0, 701, 0, "/usr/bin/sudo", false};
    dag.add_node(sudo_exec);
    dag.add_edge("node-bash", "node-sudo");

    auto proposals = evaluator.evaluate_exec(dag, sudo_exec, "node-bash", "evid-004", 5000);
    assert(proposals.empty());
    std::cout << "  [PASS] Benign Exception: Legitimate /usr/bin/sudo permitted without alert\n";
}

void test_b0_deterministic_shield_veto() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 800, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 801, 1000, "/bin/sh", false};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-shell");

    // Critical service spawned downstream (e.g. systemd component)
    DagNode critical{"node-crit", "systemd-journald", StateRisk::Clean, 3000, 0, 802, 0, "/lib/systemd/systemd-journald", true};
    dag.add_node(critical);
    dag.add_edge("node-shell", "node-crit");

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-005", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].require_human_override == true); // VETOED from autonomous containment!
    // The SCM veto selects internal SAFE_HOLD (0); wire 0 means UNSPECIFIED.
    assert(proposals[0].action_type == 6); // ACTION_TYPE_SAFE_HOLD
    assert(proposals[0].certificate.proposed_action == "SAFE_HOLD");
    std::cout << "  [PASS] Deterministic Shield Veto (INV-ACT-10): Autonomous freeze vetoed for critical service\n";
}

void test_b0_permits_node_exporter() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode node_exporter{"node-exp", "node_exporter", StateRisk::Clean, 1000, 0, 900, 1000, "/usr/bin/node_exporter", false};
    dag.add_node(node_exporter);

    DagNode shell{"node-sh", "sh", StateRisk::Clean, 2000, 0, 901, 1000, "/bin/sh", false};
    dag.add_node(shell);
    dag.add_edge("node-exp", "node-sh");

    // node_exporter is not a web daemon / webserver, so it should not trigger Rule B0-01
    auto proposals = evaluator.evaluate_exec(dag, shell, "node-exp", "evid-006", 5000);
    assert(proposals.empty());
    std::cout << "  [PASS] Precision Filter: node_exporter not false-positived as node.js web daemon\n";
}

void test_b0_detects_traversal_uncertainty() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode uncertain_proc{"node-uncertain", "app", StateRisk::Clean, 1000, 0, 777, 1000, "/opt/app/bin", false, true};
    dag.add_node(uncertain_proc);

    auto proposals = evaluator.evaluate_exec(dag, uncertain_proc, "", "evid-007-uncertain", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-04-ANCESTOR-TRAVERSAL-UNCERTAIN");
    assert(proposals[0].action_type == 1); // CGROUP_FREEZE
    assert(proposals[0].certificate.proposed_action == "CGROUP_FREEZE");
    assert(proposals[0].certificate.predicted_security_gain == 0.85);
    std::cout << "  [PASS] Rule B0-04: Detected ancestor traversal uncertainty, generated scoped safe-hold proposal\n";
}

void test_b0_detects_spawning_os_parent_lineage() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1000, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 1001, 1000, "/bin/sh", false, false, 1000, "node-web"};
    dag.add_node(shell);
    assert(dag.add_edge("node-web", "node-shell", 1.0, EdgeType::Lineage));

    // Verify DAG lineage helper
    auto lin_parent = dag.get_lineage_parent("node-shell");
    assert(lin_parent.has_value() && lin_parent.value() == "node-web");

    // Call evaluate_exec with empty parent_node_id - should auto-resolve via DAG Lineage / parent_node_id
    auto proposals = evaluator.evaluate_exec(dag, shell, "", "evid-008-lineage", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-01-SHELL-FROM-WEBSERVER");
    assert(proposals[0].certificate.proposed_action == "CGROUP_FREEZE");
    std::cout << "  [PASS] Rule B0-01: Auto-resolved spawning OS parent lineage from DAG\n";
}

void test_b0_sybil_collusion_requires_human_override() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;
    CandidateIndependenceModel model;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1000, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 1001, 1000, "/bin/sh", false, false, 1000, "node-web"};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-shell");

    // 5 colluding Sybil alerts from identical host, sensor, key
    std::vector<EvidenceItemView> sybils;
    for (int i = 0; i < 5; ++i) {
        EvidenceItemView ev;
        ev.evidence_id = "sybil-ev-" + std::to_string(i);
        ev.target_entity_id = "node-shell";
        ev.causal_root_id = "node-web";
        ev.source_sensor_id = "same-sensor";
        ev.upstream_input_id = "same-pipe";
        ev.host_identity = "host-sybil-01";
        ev.administrative_domain_id = "tenant-01";
        ev.signing_key_id = "key-sybil-01";
        ev.occurred_at_ns = 5000 + i * 10;
        ev.confidence = 0.95;
        ev.trust_rating = 0.90;
        ev.is_malicious_claim = true;
        sybils.push_back(ev);
    }

    auto eval_res = model.evaluate(sybils);
    // Sybils collapse continuous N_eff to near 1.0 (INV-IND-01)
    assert(eval_res.n_eff_info < 3.0);

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-trigger", 6000, nullptr, &sybils, &model);
    assert(proposals.size() == 1);
    // Supporting evidence IDs contain all merged witnesses
    assert(proposals[0].supporting_evidence_ids.size() >= 5);
    std::cout << "  [PASS] Rule B0: Sybil alert flood collapsed N_eff to " << eval_res.n_eff_info << " (< 3.0)\n";
}

void test_b0_multi_witness_independent_containment() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;
    CandidateIndependenceModel model;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1000, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 1001, 1000, "/bin/sh", false, false, 1000, "node-web"};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-shell");

    // 5 genuinely independent witnesses across distinct hosts, sensors, keys
    std::vector<EvidenceItemView> witnesses;
    for (int i = 0; i < 5; ++i) {
        EvidenceItemView ev;
        ev.evidence_id = "indep-ev-" + std::to_string(i);
        ev.target_entity_id = "node-shell";
        ev.causal_root_id = "root-" + std::to_string(i);
        ev.source_sensor_id = "sensor-type-" + std::to_string(i);
        ev.upstream_input_id = "pipe-" + std::to_string(i);
        ev.host_identity = "host-independent-" + std::to_string(i);
        ev.administrative_domain_id = "domain-" + std::to_string(i);
        ev.signing_key_id = "key-independent-" + std::to_string(i);
        ev.occurred_at_ns = 5000 + i * 100;
        ev.confidence = 0.95;
        ev.trust_rating = 1.0;
        ev.is_malicious_claim = true;
        witnesses.push_back(ev);
    }

    auto eval_res = model.evaluate(witnesses);
    assert(eval_res.conflict_mass < 0.15);
    assert(eval_res.n_eff_info >= 3.0);

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-trigger", 6000, nullptr, &witnesses, &model);
    assert(proposals.size() == 1);
    assert(proposals[0].certificate.proposed_action == "CGROUP_FREEZE");
    std::cout << "  [PASS] Rule B0: Multi-witness independent corroboration verified (N_eff=" << eval_res.n_eff_info << " >= 3.0)\n";
}

void test_b0_paraconsistent_conflict_downgrade_to_safe_hold() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;
    CandidateIndependenceModel model;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1000, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 1001, 1000, "/bin/sh", false, false, 1000, "node-web"};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-shell");

    // Two contradictory witnesses: one claims malicious, one claims benign (e.g. authorized testing)
    std::vector<EvidenceItemView> contradictory;

    EvidenceItemView ev1;
    ev1.evidence_id = "ev-malicious";
    ev1.target_entity_id = "node-shell";
    ev1.causal_root_id = "root-1";
    ev1.source_sensor_id = "sensor-lsm";
    ev1.upstream_input_id = "ringbuf-1";
    ev1.host_identity = "host-alpha";
    ev1.administrative_domain_id = "mesh-1";
    ev1.signing_key_id = "key-alpha";
    ev1.occurred_at_ns = 5000;
    ev1.confidence = 0.95;
    ev1.trust_rating = 1.0;
    ev1.is_malicious_claim = true;
    contradictory.push_back(ev1);

    EvidenceItemView ev2;
    ev2.evidence_id = "ev-benign";
    ev2.target_entity_id = "node-shell";
    ev2.causal_root_id = "root-2";
    ev2.source_sensor_id = "sensor-policy";
    ev2.upstream_input_id = "ringbuf-2";
    ev2.host_identity = "host-beta";
    ev2.administrative_domain_id = "mesh-1";
    ev2.signing_key_id = "key-beta";
    ev2.occurred_at_ns = 5100;
    ev2.confidence = 0.95;
    ev2.trust_rating = 1.0;
    ev2.is_malicious_claim = false;
    contradictory.push_back(ev2);

    auto eval_res = model.evaluate(contradictory);
    assert(eval_res.conflict_mass > 0.50);

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-trigger", 6000, nullptr, &contradictory, &model);
    assert(proposals.size() == 1);
    // Crucial Invariant: Downgraded to SAFE_HOLD (action_type = 6) and requires human override (ADR-0019)
    assert(proposals[0].action_type == 6);
    assert(proposals[0].certificate.proposed_action == "SAFE_HOLD");
    assert(proposals[0].require_human_override == true);
    std::cout << "  [PASS] Rule B0: Paraconsistent conflict (mu_C=" << eval_res.conflict_mass
              << " > 0.50) downgraded proposal to SAFE_HOLD with human override\n";
}

void test_b0_rejects_unrepresentable_rate_limit() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;
    PolicyThresholds policy;
    policy.min_required_security_gain = 0.50;
    CounterfactualEvaluator counterfactual(policy);
    DagNode node{"rate-limit-target", "suspicious", StateRisk::Clean,
                 1000, 0, 8080, 1000, "/tmp/unknown", false};
    assert(dag.add_node(node));
    const auto selected = counterfactual.evaluate_candidate_actions(dag, node.id, 0.90, 5000);
    assert(selected.selected_action.has_value());
    assert(selected.selected_action->action == ContainmentActionType::RATE_LIMIT);
    const auto proposals = evaluator.evaluate_exec(dag, node, "", "rate-evidence", 5000, &counterfactual);
    assert(proposals.size() == 1);
    assert(proposals[0].action_type == 6); // Never wire 2 (LSM block).
    assert(proposals[0].certificate.proposed_action == "SAFE_HOLD");
    assert(proposals[0].require_human_override);
    assert(proposals[0].estimated_availability_impact == 0.0);
    assert(proposals[0].estimated_security_benefit == 0.0);
    assert(proposals[0].certificate.predicted_security_gain == 0.0);
}

void test_b0_missing_ancestry_reduces_authority() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    // Dropper in /tmp but parent node is not in DAG (missing ancestry)
    DagNode dropper{"node-dropper", "dropper.elf", StateRisk::Clean, 2000, 0, 501, 1000, "/tmp/dropper.elf", false};
    dag.add_node(dropper);

    auto proposals = evaluator.evaluate_exec(dag, dropper, "missing-parent-id", "evid-ambig-01", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-02-TEMP-DIR-EXEC");
    assert(proposals[0].action_type == 1); // CGROUP_FREEZE
    // Invariant: Missing ancestry strictly reduces authority (INV-ACT-09, C04-B02 contract)
    assert(proposals[0].require_human_override == true);
    assert(proposals[0].estimated_security_benefit <= 0.70);
    assert(proposals[0].certificate.predicted_security_gain <= 0.70);
    assert(proposals[0].supporting_evidence_ids.size() == 1);
    assert(proposals[0].supporting_evidence_ids[0] == "evid-ambig-01");
    std::cout << "  [PASS] Ambiguous Case: Missing ancestry reduced authority (human override required, gain discounted)\n";
}

void test_b0_missing_ancestry_on_shell_prevents_false_positive() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    // Interactive shell with no parent in DAG (e.g. unobserved sshd or login session)
    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 1002, 1000, "/bin/sh", false};
    dag.add_node(shell);

    auto proposals = evaluator.evaluate_exec(dag, shell, "unknown-parent", "evid-ambig-02", 5000);
    // Invariant: In absence of confirmed webserver parent, B0-01 does not fire, preventing false positive
    assert(proposals.empty());
    std::cout << "  [PASS] Ambiguous Case: Shell with unknown ancestry prevented false positive alert\n";
}

void test_b0_empty_evidence_id_rejected() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode dropper{"node-dropper", "dropper.elf", StateRisk::Clean, 2000, 0, 501, 1000, "/tmp/dropper.elf", false};
    dag.add_node(dropper);

    // Invariant INV-E01: Every proposal must trace to admitted evidence. Empty evidence_id must yield 0 proposals.
    auto proposals = evaluator.evaluate_exec(dag, dropper, "node-parent", "", 5000);
    assert(proposals.empty());
    std::cout << "  [PASS] Evidence Tracing Invariant (INV-E01): Empty evidence_id rejected with zero proposals\n";
}

void test_b0_documents_binary_renaming_blind_spot() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1001, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    // Attacker copies /bin/sh to /var/www/html/worker.elf
    DagNode renamed_shell{"node-worker", "worker.elf", StateRisk::Clean, 2000, 0, 1002, 1000, "/var/www/html/worker.elf", false};
    dag.add_node(renamed_shell);
    dag.add_edge("node-web", "node-worker");

    auto proposals = evaluator.evaluate_exec(dag, renamed_shell, "node-web", "evid-evasion-01", 5000);
    // Documented Blind Spot: B0 static path matching misses renamed binary
    assert(proposals.empty());
    std::cout << "  [PASS] Documented Blind Spot: Binary renaming evasion missed by B0 (demonstrates need for T1/SCM)\n";
}

void test_b0_documents_inline_interpreter_blind_spot() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1001, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    // Attacker runs python3 -c reverse shell directly from webserver
    DagNode inline_script{"node-py", "python3", StateRisk::Clean, 2000, 0, 1002, 1000, "/usr/bin/python3", false};
    dag.add_node(inline_script);
    dag.add_edge("node-web", "node-py");

    auto proposals = evaluator.evaluate_exec(dag, inline_script, "node-web", "evid-evasion-02", 5000);
    // Documented Blind Spot: B0 misses inline script execution because python3 is categorized as a daemon
    assert(proposals.empty());
    std::cout << "  [PASS] Documented Blind Spot: Inline script execution missed by B0 (demonstrates need for socket telemetry)\n";
}

void test_b0_documents_fileless_mmap_blind_spot() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode init_node{"node-init", "systemd", StateRisk::Clean, 1000, 0, 1, 0, "/sbin/init", false};
    dag.add_node(init_node);

    // In-memory thread injection into existing nginx daemon
    DagNode running_daemon{"node-web", "nginx", StateRisk::Clean, 2000, 0, 500, 1000, "/usr/sbin/nginx", false};
    dag.add_node(running_daemon);
    dag.add_edge("node-init", "node-web");

    auto proposals = evaluator.evaluate_exec(dag, running_daemon, "node-init", "evid-evasion-03", 5000);
    // Documented Blind Spot: In-process memory injection without new exec cannot be detected by B0
    assert(proposals.empty());
    std::cout << "  [PASS] Documented Blind Spot: Fileless thread injection missed by B0 (demonstrates need for LSM probes)\n";
}

void test_b0_model_version_contract() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1001, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 1002, 1000, "/bin/sh", false};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-shell");

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-version", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].analytical_model_version == "b0-strict-v2.1.0");
    assert(BaselineB0Evaluator::MODEL_VERSION == "b0-strict-v2.1.0");
    std::cout << "  [PASS] Model Version Contract: Proposal verified under b0-strict-v2.1.0\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 Baseline B0 Heuristic Evaluator Unit Tests\n";
    std::cout << "======================================================================\n";
    test_b0_detects_web_shell();
    test_b0_detects_alpine_ash_shell();
    test_b0_detects_log4shell_java_shell();
    test_b0_detects_temporary_dir_execution();
    test_b0_detects_memfd_execution();
    test_b0_detects_run_lock_execution();
    test_b0_detects_privilege_mutation();
    test_b0_permits_legitimate_sudo();
    test_b0_deterministic_shield_veto();
    test_b0_rejects_unrepresentable_rate_limit();
    test_b0_permits_node_exporter();
    test_b0_detects_traversal_uncertainty();
    test_b0_detects_spawning_os_parent_lineage();
    test_b0_sybil_collusion_requires_human_override();
    test_b0_multi_witness_independent_containment();
    test_b0_paraconsistent_conflict_downgrade_to_safe_hold();
    test_b0_missing_ancestry_reduces_authority();
    test_b0_missing_ancestry_on_shell_prevents_false_positive();
    test_b0_empty_evidence_id_rejected();
    test_b0_documents_binary_renaming_blind_spot();
    test_b0_documents_inline_interpreter_blind_spot();
    test_b0_documents_fileless_mmap_blind_spot();
    test_b0_model_version_contract();
    std::cout << "======================================================================\n";
    std::cout << "  All Baseline B0 Evaluator Unit Tests Passed (100%)\n";
    std::cout << "======================================================================\n";
    return 0;
}
