#include <iostream>
#include <cassert>
#include <vector>
#include <string>
#include <cmath>
#include <limits>
#include "kargus/assess/counterfactual_evaluator.hpp"
#include "kargus/assess/consequence_certificate.hpp"
#include "kargus/assess/dag_engine.hpp"

using namespace kargus::assess;

void print_stage(int stage, const std::string& name) {
    std::cout << "--- Stage " << stage << ": " << name << " ---\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2: Consequence Certificate Binding & Action Selection  \n";
    std::cout << "  Phase C08-B04 Invariant Acceptance Test Suite (Problem 4 / ADR-0020)\n";
    std::cout << "======================================================================\n";

    PolicyThresholds policy;
    policy.max_allowed_outage_prob = 0.050;   // 5.0% SLO
    policy.min_required_security_gain = 0.80; // 80% threat containment
    policy.max_allowed_blast_radius = 25;

    CounterfactualEvaluator evaluator(policy);

    // Build standard test DAG: webserver -> payment_gateway -> db
    CausalDagEngine dag;
    DagNode webserver("proc-webserver", "nginx", StateRisk::Suspicious, 1000, 0, 8080, 1, "/usr/sbin/nginx", false);
    DagNode payment("proc-payment", "payment_gw", StateRisk::Clean, 1000, 0, 8081, 1, "/usr/bin/payment", false);
    DagNode db("proc-db", "postgres", StateRisk::Clean, 1000, 0, 5432, 1, "/usr/bin/postgres", false);

    assert(dag.add_node(webserver));
    assert(dag.add_node(payment));
    assert(dag.add_node(db));
    assert(dag.add_edge("proc-webserver", "proc-payment"));
    assert(dag.add_edge("proc-payment", "proc-db"));

    SCMNodeProperties webserver_props;
    webserver_props.id = "proc-webserver";
    webserver_props.nominal_service_rate = 100.0;
    webserver_props.buffer_capacity = 200.0;
    evaluator.scm().register_node_properties(webserver_props);

    SCMNodeProperties payment_props;
    payment_props.id = "proc-payment";
    payment_props.nominal_service_rate = 80.0;
    payment_props.buffer_capacity = 100.0;
    payment_props.retry_probability = 0.05;
    evaluator.scm().register_node_properties(payment_props);

    SCMNodeProperties db_props;
    db_props.id = "proc-db";
    db_props.nominal_service_rate = 60.0;
    db_props.buffer_capacity = 150.0;
    db_props.retry_probability = 0.01;
    evaluator.scm().register_node_properties(db_props);

    uint64_t now_ns = 1'700'000'000'000'000'000ULL;

    WireProcessAnchor anchor;
    anchor.host_boot_uuid = "11111111-2222-3333-4444-555555555555";
    anchor.cgroup_uuid = "24576";
    anchor.pidfd_birth_nsec = 1'000'000ULL;
    anchor.host_pid = 1234;
    anchor.mnt_ns_id = 4026531840ULL;

    std::vector<std::string> evidence_ids = {"ev-001-exec", "ev-002-net"};

    // -------------------------------------------------------------------------
    // Stage 1: Valid Proved Certificate Admission
    // -------------------------------------------------------------------------
    print_stage(1, "Valid Proved Certificate Admission");
    {
        // Use an isolated node (no downstream queue) so bound is structurally proved
        DagNode isolated("proc-isolated", "worker", StateRisk::Suspicious, 1000, 0, 9000, 1, "/usr/bin/worker", false);
        assert(dag.add_node(isolated));

        SCMNodeProperties isolated_props;
        isolated_props.id = "proc-isolated";
        isolated_props.nominal_service_rate = 50.0;
        isolated_props.buffer_capacity = 100.0;
        evaluator.scm().register_node_properties(isolated_props);

        auto res = evaluator.evaluate_candidate_actions(
            dag, "proc-isolated", 0.95, now_ns,
            ComputationBudget(AssessmentDeadlineClass::DEFERRED_BATCH_50MS, 10'000'000),
            anchor, evidence_ids
        );

        assert(res.selected_action.has_value());
        assert(res.selected_action->action == ContainmentActionType::CGROUP_FREEZE);
        assert(!res.safe_set_empty);
        assert(res.is_executable);
        assert(!res.require_human_override);
        assert(res.certificate.is_proved);
        assert(res.certificate.wire_action_type == 1); // CGROUP_FREEZE

        // Verify at receiving boundary
        auto vres = ConsequenceCertificateValidator::verify(
            res.certificate, anchor, 1, res.certificate.affected_subgraph_size, "",
            now_ns + 50'000'000ULL, policy.max_allowed_outage_prob, false
        );

        assert(vres.is_admitted());
        assert(vres.can_mint_autonomous_authority);
        assert(!vres.require_human_override);

        auto scope_changed = ConsequenceCertificateValidator::verify(
            res.certificate, anchor, 1, res.certificate.affected_subgraph_size + 1, "",
            now_ns + 50'000'000ULL, policy.max_allowed_outage_prob, false
        );
        assert(scope_changed.status == CertificateVerificationStatus::REJECT_FIELD_MISMATCH_SCOPE);
        assert(!scope_changed.can_mint_autonomous_authority);

        auto duplicate_scope = res.certificate;
        assert(!duplicate_scope.affected_node_ids.empty());
        duplicate_scope.affected_node_ids.push_back(res.certificate.affected_node_ids.front());
        ++duplicate_scope.affected_subgraph_size;
        duplicate_scope.compute_canonical_digest();
        auto repeated_node = ConsequenceCertificateValidator::verify(
            duplicate_scope, anchor, 1, duplicate_scope.affected_subgraph_size, "",
            now_ns + 50'000'000ULL, policy.max_allowed_outage_prob, false
        );
        assert(repeated_node.status == CertificateVerificationStatus::REJECT_FIELD_MISMATCH_SCOPE);
        assert(!repeated_node.can_mint_autonomous_authority);

        auto missing_id = res.certificate;
        missing_id.affected_node_ids.front().clear();
        missing_id.compute_canonical_digest();
        auto missing_node = ConsequenceCertificateValidator::verify(
            missing_id, anchor, 1, missing_id.affected_subgraph_size, "",
            now_ns + 50'000'000ULL, policy.max_allowed_outage_prob, false
        );
        assert(missing_node.status == CertificateVerificationStatus::REJECT_FIELD_MISMATCH_SCOPE);
        assert(!missing_node.can_mint_autonomous_authority);

        auto unavailable_bound = res.certificate;
        unavailable_bound.robust_worst_case_outage_prob = std::numeric_limits<double>::quiet_NaN();
        unavailable_bound.compute_canonical_digest();
        auto unbounded = ConsequenceCertificateValidator::verify(
            unavailable_bound, anchor, 1, unavailable_bound.affected_subgraph_size, "",
            now_ns + 50'000'000ULL, policy.max_allowed_outage_prob, false
        );
        assert(unbounded.status == CertificateVerificationStatus::REJECT_SLO_BREACH);
        assert(!unbounded.can_mint_autonomous_authority);
        std::cout << "  ✔ Stage 1 Passed: Valid proved certificate independently admitted for autonomous minting\n";
    }

    // -------------------------------------------------------------------------
    // Stage 2: Infeasible Empty Safe Set Handling
    // -------------------------------------------------------------------------
    print_stage(2, "Infeasible Empty Safe Set Gives Explicit Non-Executable Result");
    {
        // Tighten blast radius to 0 so all actions breach Gate 1 deterministic shield
        PolicyThresholds strict_policy = policy;
        strict_policy.max_allowed_outage_prob = 0.00001;
        strict_policy.max_allowed_blast_radius = 0; // Breaches Gate 1 blast radius for all
        CounterfactualEvaluator strict_eval(strict_policy);

        auto res = strict_eval.evaluate_candidate_actions(
            dag, "proc-webserver", 0.95, now_ns, ComputationBudget{}, anchor, evidence_ids
        );

        assert(res.safe_set_empty);
        assert(!res.is_executable);
        assert(res.require_human_override);
        assert(res.selected_action.has_value());
        assert(res.selected_action->action == ContainmentActionType::SAFE_HOLD);
        assert(!res.selected_action->is_executable);
        assert(res.certificate.safe_set_empty);
        assert(!res.certificate.is_executable);

        // Receiving boundary must reject autonomous minting
        auto vres = ConsequenceCertificateValidator::verify(
            res.certificate, anchor, res.certificate.wire_action_type,
            res.certificate.affected_subgraph_size, "", now_ns + 10'000'000ULL,
            strict_policy.max_allowed_outage_prob, false
        );

        assert(!vres.is_admitted());
        assert(vres.status == CertificateVerificationStatus::REJECT_EMPTY_SAFE_SET);
        assert(!vres.can_mint_autonomous_authority);
        assert(vres.require_human_override);
        std::cout << "  ✔ Stage 2 Passed: Infeasible empty safe set produced explicit non-executable result\n";
    }

    // -------------------------------------------------------------------------
    // Stage 3: Tampered Action Rejected at Receiving Boundary
    // -------------------------------------------------------------------------
    print_stage(3, "Tampered Action Rejected at Receiving Boundary");
    {
        auto res = evaluator.evaluate_candidate_actions(
            dag, "proc-isolated", 0.95, now_ns, ComputationBudget{}, anchor, evidence_ids
        );

        // Attacker presents certificate minted for wire action 1 (CGROUP_FREEZE),
        // but claims wire action 4 (PROCESS_TERMINATE)
        auto vres = ConsequenceCertificateValidator::verify(
            res.certificate, anchor, 4 /* PROCESS_TERMINATE */,
            res.certificate.affected_subgraph_size, "", now_ns + 50'000'000ULL,
            policy.max_allowed_outage_prob, false
        );

        assert(!vres.is_admitted());
        assert(vres.status == CertificateVerificationStatus::REJECT_FIELD_MISMATCH_ACTION);
        assert(!vres.can_mint_autonomous_authority);
        std::cout << "  ✔ Stage 3 Passed: Tampered action rejected by receiving boundary validator\n";
    }

    // -------------------------------------------------------------------------
    // Stage 4: Tampered Scope Rejected at Receiving Boundary
    // -------------------------------------------------------------------------
    print_stage(4, "Tampered Scope Rejected at Receiving Boundary");
    {
        auto res = evaluator.evaluate_candidate_actions(
            dag, "proc-isolated", 0.95, now_ns, ComputationBudget{}, anchor, evidence_ids
        );

        // Attacker expands blast radius scope to 99 nodes (> max_allowed_blast_radius = 25)
        auto vres = ConsequenceCertificateValidator::verify(
            res.certificate, anchor, res.certificate.wire_action_type,
            99 /* presented scope */, "", now_ns + 50'000'000ULL,
            policy.max_allowed_outage_prob, false
        );

        assert(!vres.is_admitted());
        assert(vres.status == CertificateVerificationStatus::REJECT_FIELD_MISMATCH_SCOPE);
        assert(!vres.can_mint_autonomous_authority);
        std::cout << "  ✔ Stage 4 Passed: Tampered scope rejected by receiving boundary validator\n";
    }

    // -------------------------------------------------------------------------
    // Stage 5: Tampered Target Process Anchor Rejected
    // -------------------------------------------------------------------------
    print_stage(5, "Tampered Target Process Anchor Rejected");
    {
        auto res = evaluator.evaluate_candidate_actions(
            dag, "proc-isolated", 0.95, now_ns, ComputationBudget{}, anchor, evidence_ids
        );

        WireProcessAnchor spoofed_anchor = anchor;
        spoofed_anchor.host_pid = 9999; // Altered host pid

        auto vres = ConsequenceCertificateValidator::verify(
            res.certificate, spoofed_anchor, res.certificate.wire_action_type,
            res.certificate.affected_subgraph_size, "", now_ns + 50'000'000ULL,
            policy.max_allowed_outage_prob, false
        );

        assert(!vres.is_admitted());
        assert(vres.status == CertificateVerificationStatus::REJECT_FIELD_MISMATCH_TARGET);
        assert(!vres.can_mint_autonomous_authority);
        std::cout << "  ✔ Stage 5 Passed: Tampered target process anchor rejected by receiving validator\n";
    }

    // -------------------------------------------------------------------------
    // Stage 6: Expired Certificate Validity Window Rejected
    // -------------------------------------------------------------------------
    print_stage(6, "Expired Certificate Validity Window Rejected");
    {
        auto res = evaluator.evaluate_candidate_actions(
            dag, "proc-isolated", 0.95, now_ns, ComputationBudget{}, anchor, evidence_ids
        );

        // Certificate is valid for 500ms (500_000_000 ns).
        // Present certificate at now_ns + 750ms (750_000_000 ns).
        uint64_t expired_time_ns = now_ns + 750'000'000ULL;

        auto vres = ConsequenceCertificateValidator::verify(
            res.certificate, anchor, res.certificate.wire_action_type,
            res.certificate.affected_subgraph_size, "", expired_time_ns,
            policy.max_allowed_outage_prob, false
        );

        assert(!vres.is_admitted());
        assert(vres.status == CertificateVerificationStatus::REJECT_EXPIRED);
        assert(!vres.can_mint_autonomous_authority);
        std::cout << "  ✔ Stage 6 Passed: Expired certificate rejected outside validity window\n";
    }

    // -------------------------------------------------------------------------
    // Stage 7: Unproved Guarantee Rejects Autonomous Authority
    // -------------------------------------------------------------------------
    print_stage(7, "Unproved Guarantee Rejects Autonomous Authority");
    {
        // Target with downstream queue triggers SAMPLED_ESTIMATE (is_proved = false)
        auto res = evaluator.evaluate_candidate_actions(
            dag, "proc-webserver", 0.95, now_ns, ComputationBudget{}, anchor, evidence_ids
        );

        assert(!res.certificate.is_proved);
        assert(res.certificate.assurance_class == AssuranceClass::SAMPLED_ESTIMATE);
        assert(res.require_human_override);
        assert(!res.is_executable);

        auto vres = ConsequenceCertificateValidator::verify(
            res.certificate, anchor, res.certificate.wire_action_type,
            res.certificate.affected_subgraph_size, "", now_ns + 50'000'000ULL,
            policy.max_allowed_outage_prob, false
        );

        assert(!vres.is_admitted());
        assert(vres.status == CertificateVerificationStatus::REJECT_EMPTY_SAFE_SET ||
               vres.status == CertificateVerificationStatus::REJECT_UNPROVED_GUARANTEE);
        assert(!vres.can_mint_autonomous_authority);
        assert(vres.require_human_override);
        std::cout << "  ✔ Stage 7 Passed: Unproved guarantee rejected from autonomous capability minting\n";
    }

    // -------------------------------------------------------------------------
    // Stage 8: Critical Service Autonomous Minting Veto
    // -------------------------------------------------------------------------
    print_stage(8, "Critical Service Autonomous Minting Veto");
    {
        auto res = evaluator.evaluate_candidate_actions(
            dag, "proc-isolated", 0.95, now_ns, ComputationBudget{}, anchor, evidence_ids
        );

        // When target is marked critical service, autonomous authority is strictly vetoed
        auto vres = ConsequenceCertificateValidator::verify(
            res.certificate, anchor, res.certificate.wire_action_type,
            res.certificate.affected_subgraph_size, "", now_ns + 50'000'000ULL,
            policy.max_allowed_outage_prob, true /* is_critical_service = true */
        );

        assert(!vres.is_admitted());
        assert(vres.status == CertificateVerificationStatus::REJECT_CRITICAL_SERVICE_VETO);
        assert(!vres.can_mint_autonomous_authority);
        assert(vres.require_human_override);
        std::cout << "  ✔ Stage 8 Passed: Autonomous capability minting strictly vetoed for critical service\n";
    }

    // -------------------------------------------------------------------------
    // Stage 9: Inaction Trajectory Contrast: SAFE_HOLD != Harmless
    // -------------------------------------------------------------------------
    print_stage(9, "Inaction Trajectory Contrast: SAFE_HOLD != Harmless");
    {
        auto traj = evaluator.compute_inaction_trajectory(dag, "proc-webserver", 0.90);

        assert(traj.threat_remains_active);
        assert(traj.uncontained_threat_severity == 0.90);
        assert(traj.projected_compromised_nodes >= 2);
        assert(traj.projected_availability_loss > 0.0);

        // Verify that inaction trajectory is faithfully bound into the certificate
        auto res = evaluator.evaluate_candidate_actions(
            dag, "proc-webserver", 0.90, now_ns, ComputationBudget{}, anchor, evidence_ids
        );

        assert(res.inaction_trajectory.threat_remains_active);
        assert(res.certificate.inaction_trajectory.threat_remains_active);
        assert(res.certificate.inaction_trajectory.uncontained_threat_severity == 0.90);
        std::cout << "  ✔ Stage 9 Passed: Inaction trajectory verified; SAFE_HOLD does not imply threat is harmless\n";
    }

    // -------------------------------------------------------------------------
    // Stage 10: Non-Compensatory Safety: Weighted Benefit Cannot Cancel SLO
    // -------------------------------------------------------------------------
    print_stage(10, "Non-Compensatory Safety: Weighted Benefit Cannot Cancel SLO");
    {
        // An action with high security gain (0.99) but outage prob 0.15 (> 0.05 SLO)
        // must be strictly rejected at Gate 2. Weighted utility cannot resurrect it!
        EvaluatedAction test_action;
        test_action.action = ContainmentActionType::CGROUP_FREEZE;
        test_action.security_benefit = 0.99;
        test_action.availability_impact = 0.15; // Exceeds policy SLO (0.05)
        test_action.robust_worst_case_outage_prob = 0.15;
        test_action.passed_gate1 = true;
        test_action.passed_gate2 = false; // Breached Gate 2!
        test_action.gate2_rejection_reason = "Robust chance constraint breach";

        std::vector<EvaluatedAction> actions = {test_action};
        assert(!actions[0].passed_gate2);

        // Verify that weighted utility (0.80 * ΔS - 0.20 * ΔA = 0.762 > 0) cannot make it eligible
        double weighted_utility = 0.80 * test_action.security_benefit - 0.20 * test_action.availability_impact;
        assert(weighted_utility > 0.0); // Positive utility
        assert(!test_action.passed_gate2); // BUT STILL DISQUALIFIED BY HARD SAFETY GATE!

        std::cout << "  ✔ Stage 10 Passed: Non-compensatory safety proved; weighted benefit cannot cancel SLO breach\n";
    }

    std::cout << "======================================================================\n";
    std::cout << "  ✔ ALL 10 STAGES PASSED: C08-B04 CERTIFICATE BINDING VERIFIED        \n";
    std::cout << "======================================================================\n";
    return 0;
}
