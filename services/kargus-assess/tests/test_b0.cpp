#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/baseline_b0.hpp"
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
    std::cout << "  [PASS] Deterministic Shield Veto (INV-ACT-10): Autonomous freeze vetoed for critical service\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 Baseline B0 Heuristic Evaluator Unit Tests\n";
    std::cout << "======================================================================\n";
    test_b0_detects_web_shell();
    test_b0_detects_temporary_dir_execution();
    test_b0_detects_memfd_execution();
    test_b0_detects_privilege_mutation();
    test_b0_permits_legitimate_sudo();
    test_b0_deterministic_shield_veto();
    std::cout << "======================================================================\n";
    std::cout << "  All Baseline B0 Evaluator Unit Tests Passed (100%)\n";
    std::cout << "======================================================================\n";
    return 0;
}
