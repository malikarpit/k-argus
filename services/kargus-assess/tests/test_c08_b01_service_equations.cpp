#include "kargus/assess/typed_service.hpp"
#include "kargus/assess/scm_engine.hpp"
#include <iostream>
#include <fstream>
#include <cassert>
#include <cmath>

#ifndef KARGUS_FIXTURES_DIR
#define KARGUS_FIXTURES_DIR "../../contracts/fixtures"
#endif

using namespace kargus::assess;

// Helper to create a fully populated TypedServiceNode
TypedServiceNode create_test_node(
    const std::string& id,
    const std::string& label,
    ServiceCriticality crit,
    double cap_rps,
    double arr_rps,
    double q_cur,
    double q_max,
    double retry_p,
    uint32_t retries,
    uint64_t now,
    uint64_t window_sec = 60
) {
    TypedServiceNode node;
    node.id = id;
    node.label = label;
    node.criticality = crit;

    uint64_t window_ns = window_sec * 1000000000ULL;
    node.aggregate_capacity_rps = ProvenanceValue<double>(cap_rps, ProvenanceSource::MEASURED, now, window_ns);
    node.nominal_arrival_rate_rps = ProvenanceValue<double>(arr_rps, ProvenanceSource::MEASURED, now, window_ns);
    node.current_queue_depth = ProvenanceValue<double>(q_cur, ProvenanceSource::MEASURED, now, window_ns);
    node.max_queue_capacity = ProvenanceValue<double>(q_max, ProvenanceSource::MEASURED, now, window_ns);
    node.retry_probability = ProvenanceValue<double>(retry_p, ProvenanceSource::MEASURED, now, window_ns);
    node.max_retry_attempts = ProvenanceValue<uint32_t>(retries, ProvenanceSource::MEASURED, now, window_ns);

    return node;
}

void test_serial_chain_equations() {
    std::cout << "[TEST 1] Serial Chain (AND Dependency) Equation...\n";
    uint64_t now = 1000000000000ULL; // 1000s in ns
    TypedServiceEvaluator eval;

    auto web_gw = create_test_node("web-gw", "Web Gateway", ServiceCriticality::BUSINESS_IMPORTANT, 500, 200, 10, 1000, 0.0, 1, now);
    auto order_svc = create_test_node("order-svc", "Order Service", ServiceCriticality::BUSINESS_IMPORTANT, 300, 200, 20, 600, 0.2, 3, now);
    auto payment_svc = create_test_node("payment-svc", "Payment Service", ServiceCriticality::BUSINESS_CRITICAL, 250, 200, 15, 500, 0.3, 3, now);
    auto ledger_db = create_test_node("ledger-db", "Ledger DB", ServiceCriticality::CRITICAL_CONTROL_PLANE, 400, 200, 5, 800, 0.0, 0, now);

    eval.register_service_node(web_gw);
    eval.register_service_node(order_svc);
    eval.register_service_node(payment_svc);
    eval.register_service_node(ledger_db);

    std::vector<TypedServiceEdge> edges = {
        {"web-gw", "order-svc", ServiceDependencyType::SERIAL_CHAIN, ProvenanceSource::CONFIGURED, now, 300000000000ULL, false, 1.0},
        {"order-svc", "payment-svc", ServiceDependencyType::SERIAL_CHAIN, ProvenanceSource::CONFIGURED, now, 300000000000ULL, false, 1.0},
        {"payment-svc", "ledger-db", ServiceDependencyType::SERIAL_CHAIN, ProvenanceSource::CONFIGURED, now, 300000000000ULL, false, 1.0}
    };

    auto res = eval.evaluate_serial_chain("payment-svc", edges, now);

    assert(res.completeness == AssessmentCompleteness::COMPLETE);
    assert(!res.action_allowed);
    assert(!res.is_executable);
    assert(res.requires_human_override);
    assert(res.outage_score == 1.0);
    assert(res.downstream_loss_fraction == 1.0);
    assert(res.analytical_model_version == SCM_TYPED_MODEL_VERSION);

    // Verify impacted services include payment-svc and callers/downstream
    assert(!res.impacted_service_ids.empty());
    std::cout << "  ✔ Passed test_serial_chain_equations\n";
}

void test_redundant_pool_healthy_spare_capacity() {
    std::cout << "[TEST 2] Parallel Redundant with Measured Healthy Spare Capacity...\n";
    uint64_t now = 1000000000000ULL;
    TypedServiceEvaluator eval;

    auto pool = create_test_node("api-pool", "API Pool", ServiceCriticality::BUSINESS_IMPORTANT, 240, 100, 0, 500, 0.1, 2, now);

    uint64_t rep_window = 30000000000ULL; // 30s
    ReplicaState rep1;
    rep1.replica_id = "api-01";
    rep1.is_alive = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep1.is_healthy = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep1.current_load_rps = ProvenanceValue<double>(50.0, ProvenanceSource::MEASURED, now, rep_window);
    rep1.max_capacity_rps = ProvenanceValue<double>(120.0, ProvenanceSource::MEASURED, now, rep_window);

    ReplicaState rep2;
    rep2.replica_id = "api-02";
    rep2.is_alive = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep2.is_healthy = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep2.current_load_rps = ProvenanceValue<double>(50.0, ProvenanceSource::MEASURED, now, rep_window);
    rep2.max_capacity_rps = ProvenanceValue<double>(120.0, ProvenanceSource::MEASURED, now, rep_window);

    pool.replicas.push_back(rep1);
    pool.replicas.push_back(rep2);
    eval.register_service_node(pool);

    // Intervene on api-01. Surviving replica api-02 has spare capacity = 120 - 50 = 70 >= 50
    auto res = eval.evaluate_redundant_pool("api-pool", "api-01", now);

    assert(res.completeness == AssessmentCompleteness::COMPLETE);
    assert(res.redundancy_absorbed);
    assert(res.action_allowed);
    assert(res.is_executable);
    assert(!res.requires_human_override);
    assert(res.outage_score == 0.0);

    // Check SCMEngine integration
    SCMEngine scm;
    scm.register_typed_service(pool);
    assert(scm.has_healthy_redundancy("api-pool", now));

    std::cout << "  ✔ Passed test_redundant_pool_healthy_spare_capacity\n";
}

void test_redundant_pool_saturated_capacity() {
    std::cout << "[TEST 3] Parallel Redundant with Saturated Spare Capacity (Replica Count != Spare Capacity)...\n";
    uint64_t now = 1000000000000ULL;
    TypedServiceEvaluator eval;

    auto pool = create_test_node("calc-pool", "Compute Pool", ServiceCriticality::BUSINESS_IMPORTANT, 160, 150, 10, 350, 0.1, 2, now);

    uint64_t rep_window = 30000000000ULL;
    ReplicaState rep1;
    rep1.replica_id = "calc-01";
    rep1.is_alive = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep1.is_healthy = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep1.current_load_rps = ProvenanceValue<double>(75.0, ProvenanceSource::MEASURED, now, rep_window);
    rep1.max_capacity_rps = ProvenanceValue<double>(80.0, ProvenanceSource::MEASURED, now, rep_window);

    ReplicaState rep2;
    rep2.replica_id = "calc-02";
    rep2.is_alive = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep2.is_healthy = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep2.current_load_rps = ProvenanceValue<double>(75.0, ProvenanceSource::MEASURED, now, rep_window);
    rep2.max_capacity_rps = ProvenanceValue<double>(80.0, ProvenanceSource::MEASURED, now, rep_window);

    pool.replicas.push_back(rep1);
    pool.replicas.push_back(rep2);
    eval.register_service_node(pool);

    // Intervene on calc-01. Surviving replica calc-02 has spare capacity = 80 - 75 = 5 < 75!
    auto res = eval.evaluate_redundant_pool("calc-pool", "calc-01", now);

    assert(res.completeness == AssessmentCompleteness::COMPLETE);
    assert(!res.redundancy_absorbed); // Invariant enforced: replica_count=2 did NOT guarantee spare capacity!
    assert(!res.action_allowed);
    assert(!res.is_executable);
    assert(res.requires_human_override);
    assert(res.outage_score > 0.0);
    // Queue buffer overflow time = (350 - 10) / (75 - 5) = 340 / 70 ≈ 4.857s
    assert(res.time_to_overflow_sec > 0.0);

    std::cout << "  ✔ Passed test_redundant_pool_saturated_capacity\n";
}

void test_redundant_pool_unhealthy_peer() {
    std::cout << "[TEST 4] Parallel Redundant with Unhealthy Peer Replica...\n";
    uint64_t now = 1000000000000ULL;
    TypedServiceEvaluator eval;

    auto pool = create_test_node("auth-pool", "Auth Pool", ServiceCriticality::BUSINESS_CRITICAL, 200, 100, 0, 400, 0.0, 1, now);

    uint64_t rep_window = 30000000000ULL;
    ReplicaState rep1;
    rep1.replica_id = "auth-01";
    rep1.is_alive = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep1.is_healthy = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
    rep1.current_load_rps = ProvenanceValue<double>(100.0, ProvenanceSource::MEASURED, now, rep_window);
    rep1.max_capacity_rps = ProvenanceValue<double>(150.0, ProvenanceSource::MEASURED, now, rep_window);

    ReplicaState rep2;
    rep2.replica_id = "auth-02";
    rep2.is_alive = ProvenanceValue<bool>(false, ProvenanceSource::MEASURED, now, rep_window); // Dead replica
    rep2.is_healthy = ProvenanceValue<bool>(false, ProvenanceSource::MEASURED, now, rep_window);
    rep2.current_load_rps = ProvenanceValue<double>(0.0, ProvenanceSource::MEASURED, now, rep_window);
    rep2.max_capacity_rps = ProvenanceValue<double>(150.0, ProvenanceSource::MEASURED, now, rep_window);

    pool.replicas.push_back(rep1);
    pool.replicas.push_back(rep2);
    eval.register_service_node(pool);

    // Intervene on auth-01. Surviving replica auth-02 is dead!
    auto res = eval.evaluate_redundant_pool("auth-pool", "auth-01", now);

    assert(res.completeness == AssessmentCompleteness::COMPLETE);
    assert(!res.redundancy_absorbed);
    assert(!res.action_allowed);
    assert(!res.is_executable);
    assert(res.outage_score == 1.0);

    // Verify SCMEngine integration refuses to claim healthy redundancy
    SCMEngine scm;
    scm.register_typed_service(pool);
    assert(!scm.has_healthy_redundancy("auth-pool", now));

    std::cout << "  ✔ Passed test_redundant_pool_unhealthy_peer\n";
}

void test_quorum_consensus_equations() {
    std::cout << "[TEST 5] Quorum Consensus (k-of-n) Equations...\n";
    uint64_t now = 1000000000000ULL;
    TypedServiceEvaluator eval;

    auto raft_cluster = create_test_node("raft-cluster", "Raft Cluster", ServiceCriticality::CRITICAL_CONTROL_PLANE, 1000, 300, 0, 2000, 0.1, 3, now);
    raft_cluster.quorum_k = 2; // Requires 2-of-3

    uint64_t rep_window = 30000000000ULL;
    for (int i = 1; i <= 3; ++i) {
        ReplicaState rep;
        rep.replica_id = "raft-0" + std::to_string(i);
        rep.is_alive = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
        rep.is_healthy = ProvenanceValue<bool>(true, ProvenanceSource::MEASURED, now, rep_window);
        rep.current_load_rps = ProvenanceValue<double>(100.0, ProvenanceSource::MEASURED, now, rep_window);
        rep.max_capacity_rps = ProvenanceValue<double>(400.0, ProvenanceSource::MEASURED, now, rep_window);
        raft_cluster.replicas.push_back(rep);
    }
    eval.register_service_node(raft_cluster);

    // Case A: 3 healthy nodes, containing 1 leaves 2 alive -> Preserves quorum!
    auto res_pres = eval.evaluate_quorum_consensus("raft-cluster", "raft-01", now);
    assert(res_pres.completeness == AssessmentCompleteness::COMPLETE);
    assert(res_pres.quorum_preserved);
    assert(res_pres.action_allowed);
    assert(res_pres.outage_score == 0.0);

    // Case B: 1 node already dead, containing 2nd node breaks quorum!
    raft_cluster.replicas[2].is_alive.value = false;
    raft_cluster.replicas[2].is_healthy.value = false;
    eval.register_service_node(raft_cluster);

    auto res_broken = eval.evaluate_quorum_consensus("raft-cluster", "raft-01", now);
    assert(res_broken.completeness == AssessmentCompleteness::COMPLETE);
    assert(!res_broken.quorum_preserved);
    assert(!res_broken.action_allowed);
    assert(!res_broken.is_executable);
    assert(res_broken.requires_human_override);
    assert(res_broken.outage_score == 1.0);

    // Verify SCMEngine integration reflects this
    SCMEngine scm;
    scm.register_typed_service(raft_cluster);
    assert(!scm.preserves_quorum("raft-cluster", now));

    std::cout << "  ✔ Passed test_quorum_consensus_equations\n";
}

void test_shared_resource_retry_amplification() {
    std::cout << "[TEST 6] Shared Resource Contention & Capped Retry Amplification...\n";
    uint64_t now = 1000000000000ULL;
    TypedServiceEvaluator eval;

    // Verify finite retry multiplier formula: E[N] = (1 - r^K) / (1 - r)
    // For r = 0.5, K = 3 -> (1 - 0.125) / 0.5 = 1.75
    double mult = TypedServiceEvaluator::compute_retry_multiplier(0.5, 3);
    assert(std::abs(mult - 1.75) < 1e-6);

    // For r = 1.0, K = 3 -> 3.0 (EV-F31: No division by zero, no infinite assumption)
    double mult_one = TypedServiceEvaluator::compute_retry_multiplier(1.0, 3);
    assert(std::abs(mult_one - 3.0) < 1e-6);

    // For r = 0.0, K = 3 -> 1.0
    double mult_zero = TypedServiceEvaluator::compute_retry_multiplier(0.0, 3);
    assert(std::abs(mult_zero - 1.0) < 1e-6);

    // Register shared resource pool: capacity = 100, background = 10
    SharedResourcePool pool;
    pool.id = "db-conn-pool-primary";
    pool.label = "DB Connection Pool";
    pool.total_capacity = ProvenanceValue<double>(100.0, ProvenanceSource::MEASURED, now, 60000000000ULL);
    pool.background_load = ProvenanceValue<double>(10.0, ProvenanceSource::MEASURED, now, 60000000000ULL);
    pool.consumer_service_ids = {"billing-service", "inventory-service"};
    eval.register_shared_resource(pool);

    // Register billing service: load = 40, r = 0.5, K = 3 -> amplified load = 40 * 1.75 = 70
    auto billing = create_test_node("billing-service", "Billing Service", ServiceCriticality::BUSINESS_IMPORTANT, 100, 40, 0, 200, 0.5, 3, now);
    billing.shared_resource_ids.push_back("db-conn-pool-primary");
    eval.register_service_node(billing);

    // Register inventory service: load = 45
    auto inventory = create_test_node("inventory-service", "Inventory Service", ServiceCriticality::BUSINESS_IMPORTANT, 100, 45, 0, 200, 0.0, 1, now);
    inventory.shared_resource_ids.push_back("db-conn-pool-primary");
    eval.register_service_node(inventory);

    // Evaluate intervention with retry spiral trigger
    // Total demand = 70 (billing) + 45 (inventory) + 10 (background) = 125 > 100!
    auto res = eval.evaluate_shared_resource("billing-service", true, now);

    assert(res.completeness == AssessmentCompleteness::COMPLETE);
    assert(res.pool_saturated);
    assert(!res.action_allowed);
    assert(!res.is_executable);
    assert(res.requires_human_override);
    assert(res.retry_multiplier == 1.75);
    assert(!res.collateral_starvation_ids.empty());
    assert(res.collateral_starvation_ids[0] == "inventory-service");

    std::cout << "  ✔ Passed test_shared_resource_retry_amplification\n";
}

void test_provenance_and_default_refusal() {
    std::cout << "[TEST 7] Input Provenance Enforcement & Refusal of Default Filling...\n";
    uint64_t now = 1000000000000ULL;
    TypedServiceEvaluator eval;

    // Case A: Missing parameter (max_queue_capacity is not present)
    auto missing_node = create_test_node("metrics-agg", "Metrics Aggregator", ServiceCriticality::BEST_EFFORT, 500, 200, 10, 1000, 0.1, 2, now);
    missing_node.max_queue_capacity.is_present = false;
    missing_node.max_queue_capacity.source = ProvenanceSource::UNKNOWN;
    eval.register_service_node(missing_node);

    auto res_missing = eval.evaluate_serial_chain("metrics-agg", {}, now);
    // Invariant enforced: Never fill missing parameters with safe-looking defaults!
    assert(res_missing.completeness == AssessmentCompleteness::INSUFFICIENT_PROVENANCE);
    assert(!res_missing.action_allowed);
    assert(!res_missing.is_executable);

    // Case B: Stale telemetry (acquired 120s ago with 30s freshness window)
    uint64_t stale_acquired = now - 120000000000ULL; // 120s ago
    auto stale_node = create_test_node("cache-proxy", "Cache Proxy", ServiceCriticality::BUSINESS_IMPORTANT, 1000, 500, 5, 2000, 0.0, 1, stale_acquired, 30);
    eval.register_service_node(stale_node);

    auto res_stale = eval.evaluate_serial_chain("cache-proxy", {}, now);
    assert(res_stale.completeness == AssessmentCompleteness::STALE_INPUTS);
    assert(!res_stale.action_allowed);
    assert(!res_stale.is_executable);

    std::cout << "  ✔ Passed test_provenance_and_default_refusal\n";
}

void test_dag_adapter_os_lineage_rejection() {
    std::cout << "[TEST 8] DAG View Adapter OS Lineage Rejection...\n";
    uint64_t now = 1000000000000ULL;
    CausalDagEngine dag;

    // Add nodes
    DagNode systemd("proc-systemd", "systemd", StateRisk::Clean, 100, 0, 1, 0, "/lib/systemd/systemd", true);
    DagNode bash("proc-bash", "bash", StateRisk::Clean, 200, 0, 101, 1000, "/bin/bash", false);
    dag.add_node(systemd);
    dag.add_node(bash);

    // Add OS Lineage edge (fork/clone)
    dag.add_edge("proc-systemd", "proc-bash", 1.0, EdgeType::Lineage);

    std::vector<TypedServiceEdge> out_edges;
    auto comp = DagViewAdapter::extract_service_edges(dag, now, out_edges);

    // Invariant enforced: OS lineage is NEVER used as service causation!
    assert(comp == AssessmentCompleteness::OS_LINEAGE_REJECTED);
    assert(out_edges.empty());

    std::cout << "  ✔ Passed test_dag_adapter_os_lineage_rejection\n";
}

void test_golden_matrix_fixture_file() {
    std::cout << "[TEST 9] Golden Fixture Matrix File Parity...\n";
    std::string fixture_path = std::string(KARGUS_FIXTURES_DIR) + "/typed_service_equations_matrix.json";
    std::ifstream file(fixture_path);
    assert(file.is_open() && "Golden fixture typed_service_equations_matrix.json must exist");

    std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    assert(!content.empty());
    assert(content.find("\"matrix_version\": \"2.1.0\"") != std::string::npos);
    assert(content.find("SCENARIO-SERIAL-01") != std::string::npos);
    assert(content.find("SCENARIO-REDUNDANT-HEALTHY-01") != std::string::npos);
    assert(content.find("SCENARIO-REDUNDANT-SATURATED-02") != std::string::npos);
    assert(content.find("SCENARIO-REDUNDANT-UNHEALTHY-03") != std::string::npos);
    assert(content.find("SCENARIO-QUORUM-PRESERVED-01") != std::string::npos);
    assert(content.find("SCENARIO-QUORUM-BROKEN-02") != std::string::npos);
    assert(content.find("SCENARIO-SHARED-RESOURCE-01") != std::string::npos);
    assert(content.find("SCENARIO-MISSING-PARAM-INCOMPLETE-01") != std::string::npos);
    assert(content.find("SCENARIO-STALE-TELEMETRY-INCOMPLETE-02") != std::string::npos);
    assert(content.find("SCENARIO-OS-LINEAGE-REJECTED-01") != std::string::npos);

    std::cout << "  ✔ Passed test_golden_matrix_fixture_file\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Phase C08 Batch C08-B01: Typed Service Equations & Provenance\n";
    std::cout << "======================================================================\n";

    test_serial_chain_equations();
    test_redundant_pool_healthy_spare_capacity();
    test_redundant_pool_saturated_capacity();
    test_redundant_pool_unhealthy_peer();
    test_quorum_consensus_equations();
    test_shared_resource_retry_amplification();
    test_provenance_and_default_refusal();
    test_dag_adapter_os_lineage_rejection();
    test_golden_matrix_fixture_file();

    std::cout << "======================================================================\n";
    std::cout << "  [PASS] ALL 9 C08-B01 TYPED SERVICE & PROVENANCE TESTS PASSED CLEANLY\n";
    std::cout << "======================================================================\n";
    return 0;
}
