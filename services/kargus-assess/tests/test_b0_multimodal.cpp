// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include <iostream>
#include <cassert>

using namespace kargus::assess;

void test_b0_detects_reverse_shell_socket() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    std::string boot_uuid = "boot-node-1";
    std::string cgroup_uuid = "cgroup-test-1";
    uint64_t birth_ns = 100000;
    uint32_t pid = 4321;
    uint64_t mnt_ns = 4026531840ULL;

    std::string proc_id = "proc:v1:" + boot_uuid + ":" + cgroup_uuid + ":" +
                          std::to_string(birth_ns) + ":" + std::to_string(pid) + ":" +
                          std::to_string(mnt_ns);

    DagNode proc_node{proc_id, "bash", StateRisk::Clean, birth_ns, 0, pid, 1000, "/bin/bash", false};
    dag.add_node(proc_node);

    ParsedSocketConnect conn{};
    conn.host_boot_uuid = boot_uuid;
    conn.cgroup_uuid = cgroup_uuid;
    conn.birth_time_ns = birth_ns;
    conn.host_pid = pid;
    conn.mnt_ns_id = mnt_ns;
    conn.uid = 1000;
    conn.comm = "bash";
    conn.family = 2; // AF_INET
    conn.remote_ip = "198.51.100.24";
    conn.remote_port = 4444;
    conn.protocol = 6; // IPPROTO_TCP

    auto proposals = evaluator.evaluate_socket_connect(dag, conn, "evid-sock-001", 200000);
    assert(proposals[0].action_type == 1 || proposals[0].action_type == 3);
    assert(proposals[0].certificate.proposed_action == "CGROUP_FREEZE" || proposals[0].certificate.proposed_action == "NETWORK_ISOLATE");
    assert(proposals[0].estimated_security_benefit >= 0.90);
    assert(proposals[0].target_entity_id == proc_id);
    std::cout << "  [PASS] Rule B0-05: Detected reverse shell outbound connection (/bin/bash -> 198.51.100.24:4444)\n";
}

void test_b0_allows_benign_loopback_socket() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    ParsedSocketConnect conn{};
    conn.host_boot_uuid = "boot-node-1";
    conn.cgroup_uuid = "cgroup-test-1";
    conn.birth_time_ns = 100000;
    conn.host_pid = 4322;
    conn.mnt_ns_id = 4026531840ULL;
    conn.uid = 1000;
    conn.comm = "curl";
    conn.family = 2;
    conn.remote_ip = "127.0.0.1";
    conn.remote_port = 8080;

    auto proposals = evaluator.evaluate_socket_connect(dag, conn, "evid-sock-002", 200000);
    assert(proposals.empty());
    std::cout << "  [PASS] Benign Exception: Legitimate loopback connection (127.0.0.1:8080) permitted\n";
}

void test_b0_detects_sensitive_shadow_read() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    std::string boot_uuid = "boot-node-1";
    std::string cgroup_uuid = "cgroup-test-2";
    uint64_t birth_ns = 110000;
    uint32_t pid = 7890;
    uint64_t mnt_ns = 4026531840ULL;

    std::string proc_id = "proc:v1:" + boot_uuid + ":" + cgroup_uuid + ":" +
                          std::to_string(birth_ns) + ":" + std::to_string(pid) + ":" +
                          std::to_string(mnt_ns);

    DagNode proc_node{proc_id, "exfil", StateRisk::Clean, birth_ns, 0, pid, 1000, "/usr/bin/python3", false};
    dag.add_node(proc_node);

    ParsedFileOpen file{};
    file.host_boot_uuid = boot_uuid;
    file.cgroup_uuid = cgroup_uuid;
    file.birth_time_ns = birth_ns;
    file.host_pid = pid;
    file.mnt_ns_id = mnt_ns;
    file.uid = 1000;
    file.comm = "python3";
    file.file_path = "/etc/shadow";

    auto proposals = evaluator.evaluate_file_open(dag, file, "evid-file-001", 210000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-06-SENSITIVE-CREDENTIAL-ACCESS");
    assert(proposals[0].action_type == 1); // ACTION_TYPE_CGROUP_FREEZE
    assert(proposals[0].certificate.proposed_action == "CGROUP_FREEZE");
    assert(proposals[0].estimated_security_benefit >= 0.90);
    std::cout << "  [PASS] Rule B0-06: Detected unauthorized sensitive file access (python3 -> /etc/shadow)\n";
}

void test_b0_allows_legitimate_sshd_shadow_read() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    ParsedFileOpen file{};
    file.host_boot_uuid = "boot-node-1";
    file.cgroup_uuid = "cgroup-root";
    file.birth_time_ns = 110000;
    file.host_pid = 100;
    file.mnt_ns_id = 4026531840ULL;
    file.uid = 0; // Root service
    file.comm = "sshd";
    file.file_path = "/etc/shadow";

    auto proposals = evaluator.evaluate_file_open(dag, file, "evid-file-002", 210000);
    assert(proposals.empty());
    std::cout << "  [PASS] Benign Exception: Legitimate daemon access (root sshd -> /etc/shadow) permitted\n";
}

void test_b0_detects_ssh_private_key_access() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    ParsedFileOpen file{};
    file.host_boot_uuid = "boot-node-1";
    file.cgroup_uuid = "cgroup-user";
    file.birth_time_ns = 120000;
    file.host_pid = 8888;
    file.mnt_ns_id = 4026531840ULL;
    file.uid = 1000;
    file.comm = "cat";
    file.file_path = "/root/.ssh/id_rsa";

    auto proposals = evaluator.evaluate_file_open(dag, file, "evid-file-003", 220000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-06-SENSITIVE-CREDENTIAL-ACCESS");
    std::cout << "  [PASS] Rule B0-06: Detected credential theft access (/root/.ssh/id_rsa)\n";
}

void test_b0_multimodal_neff_and_paraconsistent_conflict() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;
    CandidateIndependenceModel ind_model;

    std::string boot_uuid = "boot-node-1";
    std::string cgroup_uuid = "cgroup-c2";
    uint64_t birth_ns = 130000;
    uint32_t pid = 9999;
    uint64_t mnt_ns = 4026531840ULL;

    std::string proc_id = "proc:v1:" + boot_uuid + ":" + cgroup_uuid + ":" +
                          std::to_string(birth_ns) + ":" + std::to_string(pid) + ":" +
                          std::to_string(mnt_ns);

    DagNode proc_node{proc_id, "sh", StateRisk::Clean, birth_ns, 0, pid, 1000, "/bin/sh", false};
    dag.add_node(proc_node);

    ParsedSocketConnect conn{};
    conn.host_boot_uuid = boot_uuid;
    conn.cgroup_uuid = cgroup_uuid;
    conn.birth_time_ns = birth_ns;
    conn.host_pid = pid;
    conn.mnt_ns_id = mnt_ns;
    conn.uid = 1000;
    conn.comm = "sh";
    conn.family = 2;
    conn.remote_ip = "203.0.113.50";
    conn.remote_port = 1337;

    // Witness A (malicious claim) and Witness B (contradictory benign claim -> mu_C >= 0.50)
    std::vector<EvidenceItemView> corroborating;
    EvidenceItemView w1{};
    w1.evidence_id = "evid-w1";
    w1.target_entity_id = proc_id;
    w1.source_sensor_id = "sensor-1";
    w1.signing_key_id = "key-alpha";
    w1.is_malicious_claim = true;
    w1.occurred_at_ns = 250000;
    corroborating.push_back(w1);

    EvidenceItemView w2{};
    w2.evidence_id = "evid-w2";
    w2.target_entity_id = proc_id;
    w2.source_sensor_id = "sensor-2";
    w2.signing_key_id = "key-beta";
    w2.is_malicious_claim = false; // Contradictory evidence
    w2.occurred_at_ns = 250000;
    corroborating.push_back(w2);

    auto proposals = evaluator.evaluate_socket_connect(dag, conn, "evid-primary", 250000, nullptr, &corroborating, &ind_model);
    assert(proposals.size() == 1);
    assert(proposals[0].has_valid_support_certificate() == false);
    // Paraconsistent contradiction must downgrade to SAFE_HOLD and require human override
    assert(proposals[0].action_type == 6); // ACTION_TYPE_SAFE_HOLD
    assert(proposals[0].certificate.proposed_action == "SAFE_HOLD");
    assert(proposals[0].require_human_override == true);
    std::cout << "  [PASS] Rule B0-05: Paraconsistent contradiction (mu_C >= 0.50) safely downgraded to SAFE_HOLD with human override\n";
}

void test_b0_multimodal_evidence_tracing_invariant() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    ParsedSocketConnect conn{};
    conn.family = 2;
    conn.remote_ip = "198.51.100.24";
    conn.comm = "bash";

    ParsedFileOpen file{};
    file.file_path = "/etc/shadow";
    file.comm = "cat";

    // Empty evidence_id must yield zero proposals (INV-E01)
    auto sock_props = evaluator.evaluate_socket_connect(dag, conn, "", 1000);
    assert(sock_props.empty());

    auto file_props = evaluator.evaluate_file_open(dag, file, "", 1000);
    assert(file_props.empty());
    std::cout << "  [PASS] Evidence Tracing Invariant (INV-E01): Empty evidence_id rejected with zero proposals for multi-modal events\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 Multi-Modality B0 Evaluator Unit Tests (B0-05 & B0-06)\n";
    std::cout << "======================================================================\n";

    test_b0_detects_reverse_shell_socket();
    test_b0_allows_benign_loopback_socket();
    test_b0_detects_sensitive_shadow_read();
    test_b0_allows_legitimate_sshd_shadow_read();
    test_b0_detects_ssh_private_key_access();
    test_b0_multimodal_neff_and_paraconsistent_conflict();
    test_b0_multimodal_evidence_tracing_invariant();

    std::cout << "======================================================================\n";
    std::cout << "  All Multi-Modality B0 Evaluator Unit Tests Passed (100%)\n";
    std::cout << "======================================================================\n";
    return 0;
}
