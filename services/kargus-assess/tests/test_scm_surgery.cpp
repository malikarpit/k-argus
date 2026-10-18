#include "kargus/assess/scm_engine.hpp"
#include <iostream>
#include <cassert>

using namespace kargus::assess;

void test_graph_surgery_severing() {
    std::cout << "[TEST] Running test_graph_surgery_severing...\n";
    CausalDagEngine dag;
    SCMEngine scm;

    DagNode root("proc-root", "root_proc", StateRisk::Clean, 1000, 0, 100, 0, "/usr/bin/root");
    DagNode parent("proc-parent", "parent_proc", StateRisk::Clean, 2000, 0, 101, 1000, "/usr/bin/parent");
    DagNode target("proc-target", "target_proc", StateRisk::Suspicious, 3000, 0, 102, 1000, "/usr/bin/target");
    DagNode child("proc-child", "child_proc", StateRisk::Clean, 4000, 0, 103, 1000, "/usr/bin/child");

    assert(dag.add_node(root));
    assert(dag.add_node(parent));
    assert(dag.add_node(target));
    assert(dag.add_node(child));

    assert(dag.add_edge("proc-root", "proc-target"));
    assert(dag.add_edge("proc-parent", "proc-target"));
    assert(dag.add_edge("proc-target", "proc-child"));

    // Perform SCM Graph Surgery do(A = CGROUP_FREEZE)
    auto result = scm.perform_graph_surgery(dag, "proc-target", ContainmentActionType::CGROUP_FREEZE);

    assert(!result.violates_critical_invariant);
    assert(result.action == ContainmentActionType::CGROUP_FREEZE);
    assert(result.clamped_state == NodeStructuralState::FROZEN);

    // Verify all incoming edges to target were severed (G_{\overline{A}})
    assert(result.severed_edges.size() == 2);
    // Downstream child without alternative parents should be impacted
    assert(result.affected_subgraph_size == 2); // target + child
    std::cout << "  ✔ Passed test_graph_surgery_severing\n";
}

void test_redundancy_absorption() {
    std::cout << "[TEST] Running test_redundancy_absorption...\n";
    CausalDagEngine dag;
    SCMEngine scm;

    DagNode target("pod-payment-1", "payment_api", StateRisk::Suspicious, 1000, 0, 501, 1000, "/app/payment");
    DagNode child("pod-checkout", "checkout_svc", StateRisk::Clean, 2000, 0, 502, 1000, "/app/checkout");

    assert(dag.add_node(target));
    assert(dag.add_node(child));
    assert(dag.add_edge("pod-payment-1", "pod-checkout"));

    // Register SCM properties: payment_api has 3 healthy replicas
    SCMNodeProperties props;
    props.id = "pod-payment-1";
    props.label = "payment_api";
    props.replica_count = 3;
    scm.register_node_properties(props);

    assert(scm.has_healthy_redundancy("pod-payment-1"));

    auto result = scm.perform_graph_surgery(dag, "pod-payment-1", ContainmentActionType::CGROUP_FREEZE);

    assert(!result.violates_critical_invariant);
    // Because healthy replicas exist, child is NOT strictly impacted
    assert(result.affected_subgraph_size == 1); // Only target itself
    std::cout << "  ✔ Passed test_redundancy_absorption\n";
}

void test_critical_service_veto() {
    std::cout << "[TEST] Running test_critical_service_veto...\n";
    CausalDagEngine dag;
    SCMEngine scm;

    DagNode systemd("proc-systemd", "systemd", StateRisk::Clean, 1, 0, 1, 0, "/lib/systemd/systemd", true);
    assert(dag.add_node(systemd));

    // Attempting disruptive containment on PID 1 must be strictly vetoed (INV-ACT-10)
    auto result_freeze = scm.perform_graph_surgery(dag, "proc-systemd", ContainmentActionType::CGROUP_FREEZE);
    assert(result_freeze.violates_critical_invariant);
    assert(result_freeze.veto_reason.find("Deterministic Shield Veto") != std::string::npos);

    auto result_kill = scm.perform_graph_surgery(dag, "proc-systemd", ContainmentActionType::KILL_PROCESS);
    assert(result_kill.violates_critical_invariant);

    // Passive SAFE_HOLD on critical infrastructure is permitted for forensic logging
    auto result_hold = scm.perform_graph_surgery(dag, "proc-systemd", ContainmentActionType::SAFE_HOLD);
    assert(!result_hold.violates_critical_invariant);
    std::cout << "  ✔ Passed test_critical_service_veto\n";
}

void test_quorum_preservation() {
    std::cout << "[TEST] Running test_quorum_preservation...\n";
    CausalDagEngine dag;
    SCMEngine scm;

    DagNode node_a("node-etcd-1", "etcd_1", StateRisk::Clean, 1000, 0, 201, 0, "/usr/bin/etcd");
    assert(dag.add_node(node_a));

    // 3-node cluster: quorum needed is 2. Containing 1 leaves 2 alive -> preserves quorum
    SCMNodeProperties p3;
    p3.id = "node-etcd-1";
    p3.replica_count = 3;
    scm.register_node_properties(p3);
    assert(scm.preserves_quorum("node-etcd-1"));

    // 2-node cluster: quorum needed is 2. Containing 1 leaves 1 alive -> quorum broken!
    p3.replica_count = 2;
    scm.register_node_properties(p3);
    assert(!scm.preserves_quorum("node-etcd-1"));

    auto result = scm.perform_graph_surgery(dag, "node-etcd-1", ContainmentActionType::CGROUP_FREEZE);
    assert(result.violates_critical_invariant);
    assert(result.veto_reason.find("Quorum Loss Invariant") != std::string::npos);
    std::cout << "  ✔ Passed test_quorum_preservation\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  Running K-ARGUS SCM Graph Surgery Unit & Invariant Tests (Path C)\n";
    std::cout << "======================================================================\n";

    test_graph_surgery_severing();
    test_redundancy_absorption();
    test_critical_service_veto();
    test_quorum_preservation();

    std::cout << "✔ ALL SCM GRAPH SURGERY TESTS PASSED\n";
    return 0;
}
