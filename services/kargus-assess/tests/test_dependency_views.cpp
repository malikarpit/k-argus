#include "kargus/assess/typed_service.hpp"
#include "kargus/assess/process_lineage.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include "kargus/assess/baseline_b0.hpp"
#include <cassert>
#include <iostream>
#include <cstring>
using namespace kargus::assess;
namespace {
struct Snapshot { std::vector<uint8_t> bytes; size_t offset{}; };
bool append_snapshot(void* raw, std::span<const uint8_t> bytes) {
    auto& snapshot=*static_cast<Snapshot*>(raw);
    snapshot.bytes.insert(snapshot.bytes.end(),bytes.begin(),bytes.end());return true;
}
bool read_snapshot(void* raw, std::span<uint8_t> bytes) {
    auto& snapshot=*static_cast<Snapshot*>(raw);
    if(bytes.size()>snapshot.bytes.size()-snapshot.offset)return false;
    std::memcpy(bytes.data(),snapshot.bytes.data()+snapshot.offset,bytes.size());
    snapshot.offset+=bytes.size();return true;
}
}
int main() {
    CausalDagEngine graph;
    ParsedFileOpen file;
    file.event_id="file";file.host_boot_uuid="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    file.cgroup_uuid="7001";file.birth_time_ns=100;file.host_pid=41;file.mnt_ns_id=7;
    file.file_path="/tmp/marker";file.inode=2;file.device_id=1;
    assert(graph.record_file_open(file));
    ParsedSocketConnect connect;
    connect.event_id="connect";connect.host_boot_uuid=file.host_boot_uuid;
    connect.cgroup_uuid="7001";connect.birth_time_ns=100;connect.host_pid=41;connect.mnt_ns_id=7;
    connect.family=2;connect.remote_ip="127.0.0.1";connect.remote_port=8000;
    assert(graph.record_socket_connect(connect));
    const auto observed_nodes = graph.node_count();
    auto unknown = connect;
    unknown.event_id = "truncated-connect";
    unknown.is_truncated = true;
    assert(graph.record_socket_connect(unknown));
    unknown.event_id = "zero-port";
    unknown.is_truncated = false;
    unknown.remote_port = 0;
    assert(graph.record_socket_connect(unknown));
    assert(graph.node_count() == observed_nodes);
    assert(graph.get_edges_by_type(EdgeType::ServiceDependence).empty());
    std::vector<TypedServiceEdge> model;
    assert(DagViewAdapter::extract_service_edges(graph,1000,model)==AssessmentCompleteness::INSUFFICIENT_PROVENANCE);
    assert(model.empty());
    assert(graph.get_edges_by_type(EdgeType::FileObservation).size()==1);
    assert(graph.get_edges_by_type(EdgeType::SocketObservation).size()==1);
    const auto observations=graph.edge_count();
    assert(graph.add_node(DagNode("svc:worker","worker")));
    assert(graph.add_node(DagNode("svc:api","api")));
    assert(graph.add_node(DagNode("lineage-parent","parent")));
    const auto process="proc:v1:"+file.host_boot_uuid+":7001:100:41:7";
    // Resource namespaces belong to observed relationships. A declaration
    // cannot occupy their pair and hide a later exact observation projection.
    CausalDagEngine collision;
    assert(collision.add_node(DagNode(process,"process")));
    const auto endpoint=graph.socket_observation_target(connect);
    const auto resource=graph.file_observation_target(file);
    assert(collision.add_node(DagNode(endpoint,"endpoint")));
    assert(collision.add_node(DagNode(resource,"file")));
    assert(!collision.add_service_dependency(process,endpoint));
    assert(!collision.add_edge(process,resource,1.0,EdgeType::ServiceDependence));
    assert(collision.record_socket_connect(connect));
    assert(collision.record_file_open(file));
    assert(collision.has_observation_projection(connect));
    assert(collision.has_observation_projection(file));
    auto observed_evaluator=CounterfactualEvaluator::observed_projection();
    const auto unknown_consequence=observed_evaluator.evaluate_candidate_actions(graph,process,0.95,1000);
    assert(unknown_consequence.model_completeness==AssessmentCompleteness::INSUFFICIENT_PROVENANCE);
    assert(!unknown_consequence.is_executable && unknown_consequence.require_human_override);
    assert(unknown_consequence.overall_assurance==AssuranceClass::COMPUTE_UNKNOWN);
    assert(unknown_consequence.selected_action->action==ContainmentActionType::SAFE_HOLD);
    assert(unknown_consequence.certificate.affected_node_ids.empty());
    assert(!unknown_consequence.certificate.is_proved);
    assert(unknown_consequence.inaction_if_known()==nullptr);
    assert(unknown_consequence.inaction_trajectory.uncontained_threat_severity==0.95);
    for(const auto now:{999ULL,1000ULL,1001ULL}) {
        const auto refusal=ConsequenceCertificateValidator::verify(unknown_consequence.certificate,
            WireProcessAnchor{},6,0,"",now,0.05,false);
        assert(!refusal.is_admitted() && !refusal.can_mint_autonomous_authority);
    }
    ParsedProcessExec suspicious;
    suspicious.event_id="suspicious-exec";suspicious.host_boot_uuid=file.host_boot_uuid;
    suspicious.cgroup_uuid=file.cgroup_uuid;suspicious.birth_time_ns=file.birth_time_ns;
    suspicious.host_pid=file.host_pid;suspicious.mnt_ns_id=file.mnt_ns_id;
    suspicious.binary_path="/tmp/d12-demo";suspicious.event_time_ns=200;suspicious.observed_time_ns=201;
    assert(project_observed_exec(graph,suspicious,1000)==ExecProjectionStatus::kAdded);
    BaselineB0Evaluator baseline;
    const auto assert_unknown=[](const auto& proposals) {
        assert(!proposals.empty());
        for(const auto& proposal:proposals) {
            assert(proposal.action_type==6 && proposal.require_human_override);
            assert(!proposal.consequence_complete && proposal.observation_rule_confidence>0.0);
            assert(proposal.estimated_security_benefit==0 && proposal.estimated_availability_impact==0);
            assert(proposal.certificate.downstream_affected_count==0);
            assert(proposal.certificate.predicted_security_gain==0 && proposal.certificate.predicted_sla_impact==0);
            assert(proposal.consequence_certificate_hash.empty());
            assert(proposal.analytical_model_version.find("consequence=UNKNOWN")!=std::string::npos);
        }
    };
    assert_unknown(baseline.evaluate_exec(graph,*graph.get_node(process),"",suspicious.event_id,1000,&observed_evaluator));
    auto sensitive=file;sensitive.event_id="sensitive-file";sensitive.file_path="/etc/shadow";
    assert_unknown(baseline.evaluate_file_open(graph,sensitive,sensitive.event_id,1000,&observed_evaluator));
    auto outbound=connect;outbound.event_id="outbound";outbound.remote_ip="192.0.2.1";outbound.comm="sh";
    assert_unknown(baseline.evaluate_socket_connect(graph,outbound,outbound.event_id,1000,&observed_evaluator));
    assert(graph.add_edge("lineage-parent",process,1.0,EdgeType::Lineage));
    assert(graph.add_service_dependency("svc:worker","svc:api"));
    TypedServiceEdge declaration;
    declaration.source_id="svc:worker";declaration.target_id="svc:api";
    declaration.dependency_type=ServiceDependencyType::SERIAL_CHAIN;
    declaration.provenance=ProvenanceSource::CONFIGURED;
    declaration.acquired_timestamp_ns=100;declaration.freshness_window_ns=1000;
    const std::vector<TypedServiceEdge> declarations{declaration};
    assert(DagViewAdapter::extract_service_edges(graph,1000,declarations,model)==AssessmentCompleteness::COMPLETE);
    assert(model.size()==1 && model[0].acquired_timestamp_ns==100 && model[0].freshness_window_ns==1000);
    assert(model[0].source_id=="svc:worker" && model[0].target_id=="svc:api");
    assert(graph.get_edges_by_type(EdgeType::FileObservation).size()==1);
    assert(graph.get_edges_by_type(EdgeType::SocketObservation).size()==1);
    assert(graph.edge_count()==observations+2);
    auto invalid=declarations;
    invalid[0].acquired_timestamp_ns=1001;
    assert(DagViewAdapter::extract_service_edges(graph,1000,invalid,model)==AssessmentCompleteness::STALE_INPUTS && model.empty());
    invalid[0]=declaration;invalid[0].provenance=ProvenanceSource::UNKNOWN;
    assert(DagViewAdapter::extract_service_edges(graph,1000,invalid,model)==AssessmentCompleteness::INSUFFICIENT_PROVENANCE && model.empty());
    invalid[0]=declaration;invalid[0].target_id="file:v1:1:2";invalid[0].source_id=process;
    assert(DagViewAdapter::extract_service_edges(graph,1000,invalid,model)==AssessmentCompleteness::UNSUPPORTED_TOPOLOGY && model.empty());
    invalid={declaration,declaration};
    assert(DagViewAdapter::extract_service_edges(graph,1000,invalid,model)==AssessmentCompleteness::INSUFFICIENT_PROVENANCE && model.empty());
    assert(!graph.add_service_dependency("svc:api","svc:worker"));
    CausalDagEngine reordered;
    ParsedProcessExec parent;
    parent.event_id="late-parent";parent.host_boot_uuid=file.host_boot_uuid;
    parent.cgroup_uuid="7001";parent.birth_time_ns=90;parent.host_pid=40;parent.mnt_ns_id=7;
    parent.binary_path="/bin/parent";parent.event_time_ns=200;parent.observed_time_ns=200;
    auto child=parent;child.event_id="early-child";child.birth_time_ns=100;child.host_pid=41;
    child.binary_path="/bin/child";child.event_time_ns=210;child.observed_time_ns=210;
    child.has_parent_anchor=true;child.parent_pid=40;child.parent_host_boot_uuid=parent.host_boot_uuid;
    child.parent_cgroup_uuid="7001";child.parent_birth_time_ns=90;child.parent_host_pid=40;child.parent_mnt_ns_id=7;
    assert(project_observed_exec(reordered,child,250)==ExecProjectionStatus::kAdded);
    assert(!reordered.get_lineage_parent(process));
    auto competing = child;
    competing.event_id = "conflicting-late-parent";
    competing.observed_time_ns = 220;
    competing.parent_pid = 39;
    competing.parent_host_pid = 39;
    assert(project_observed_exec(reordered,competing,250)==ExecProjectionStatus::kConflict);
    auto reused_parent = parent;
    reused_parent.event_id = "reused-parent-pid";
    reused_parent.birth_time_ns = 120;
    reused_parent.observed_time_ns = 240;
    assert(project_observed_exec(reordered,reused_parent,250)==ExecProjectionStatus::kAdded);
    assert(!reordered.get_lineage_parent(process));
    assert(project_observed_exec(reordered,parent,250)==ExecProjectionStatus::kAdded);
    assert(reordered.get_lineage_parent(process)=="proc:v1:"+parent.host_boot_uuid+":7001:90:40:7");
    // Exact ancestry resolution does not retroactively prove a complete
    // observation history or erase uncertainty recorded before its arrival.
    assert(reordered.get_node(process)->traversal_uncertainty);
    CausalDagEngine checkpoint_graph;
    auto frame=connect;
    frame.event_id="checkpoint-observed";frame.event_time_ns=210;frame.observed_time_ns=211;
    frame.receive_time_ns=212;frame.process_time_ns=213;frame.validity_time_ns=1000;
    ExecProjectionReservation reservation;
    assert(checkpoint_graph.prepare_observation(frame,220,reservation)==ExecProjectionStatus::kAdded);
    assert(checkpoint_graph.commit_observation(reservation)==ExecProjectionStatus::kAdded);
    Snapshot snapshot;
    assert(checkpoint_graph.write_checkpoint(append_snapshot,&snapshot,1<<20)==CausalDagEngine::CheckpointStatus::kOk);
    assert(snapshot.bytes[8]==2);
    CausalDagEngine restored;
    assert(restored.restore_checkpoint(read_snapshot,&snapshot,snapshot.bytes.size(),250)==CausalDagEngine::CheckpointStatus::kOk);
    assert(restored.get_edges_by_type(EdgeType::SocketObservation).size()==1);
    assert(restored.get_edges_by_type(EdgeType::ServiceDependence).empty());
    // A version-1 writer represented the same endpoint as ServiceDependence.
    // Re-encode that one edge with a valid checksum and exercise migration.
    auto legacy=snapshot;legacy.offset=0;legacy.bytes[8]=1;
    auto read_u64=[&](size_t at) {
        uint64_t value=0;for(size_t i=0;i<8;++i)value|=uint64_t(legacy.bytes.at(at+i))<<(8*i);return value;
    };
    auto skip_string=[&](size_t& at) {const auto length=read_u64(at);at+=8+length;assert(at<=legacy.bytes.size());};
    size_t at=66;
    const auto node_count=read_u64(24);
    for(size_t i=0;i<node_count;++i) {for(size_t field=0;field<6;++field)skip_string(at);at+=51;}
    skip_string(at);skip_string(at);at+=8;assert(legacy.bytes.at(at)==uint8_t(EdgeType::SocketObservation));
    legacy.bytes[at]=uint8_t(EdgeType::ServiceDependence);
    blake3_hasher hash;blake3_hasher_init(&hash);
    blake3_hasher_update(&hash,legacy.bytes.data(),legacy.bytes.size()-32);
    blake3_hasher_finalize(&hash,legacy.bytes.data()+legacy.bytes.size()-32,32);
    CausalDagEngine migrated;
    assert(migrated.restore_checkpoint(read_snapshot,&legacy,legacy.bytes.size(),250)==CausalDagEngine::CheckpointStatus::kOk);
    assert(migrated.get_edges_by_type(EdgeType::SocketObservation).size()==1);
    assert(migrated.get_edges_by_type(EdgeType::ServiceDependence).empty());
    const auto reseal=[&]() {
        legacy.offset=0;blake3_hasher_init(&hash);
        blake3_hasher_update(&hash,legacy.bytes.data(),legacy.bytes.size()-32);
        blake3_hasher_finalize(&hash,legacy.bytes.data()+legacy.bytes.size()-32,32);
    };
    // Version 2 explicitly types observations; a resource target relabeled as
    // a declared service is corruption, even under a recomputed valid checksum.
    legacy.bytes[8]=2;reseal();
    CausalDagEngine invalid_target;
    assert(invalid_target.restore_checkpoint(read_snapshot,&legacy,legacy.bytes.size(),250)==CausalDagEngine::CheckpointStatus::kCorrupt);
    assert(invalid_target.node_count()==0);
    for(const auto& resource_id:{std::string("file:v1:1:2"),std::string("endpoint:net:127.0.0.1:8000")}) {
      for(const auto& target_id:{std::string("svc:target"),resource_id+":other"}) {
        CausalDagEngine resource_source;
        assert(resource_source.add_node(DagNode(resource_id,"observed resource")));
        assert(resource_source.add_node(DagNode(target_id,"declared service or observed resource")));
        assert(resource_source.add_edge(resource_id,target_id,1.0,EdgeType::Influence));
        legacy={};
        assert(resource_source.write_checkpoint(append_snapshot,&legacy,1<<20)==CausalDagEngine::CheckpointStatus::kOk);
        at=66;
        for(size_t i=0;i<read_u64(24);++i) {for(size_t field=0;field<6;++field)skip_string(at);at+=51;}
        skip_string(at);skip_string(at);at+=8;
        legacy.bytes.at(at)=uint8_t(EdgeType::ServiceDependence);
        for(const auto version:{1,2}) {
            legacy.bytes[8]=version;reseal();
            CausalDagEngine invalid_source;
            assert(invalid_source.restore_checkpoint(read_snapshot,&legacy,legacy.bytes.size(),250)==CausalDagEngine::CheckpointStatus::kCorrupt);
            assert(invalid_source.node_count()==0 && invalid_source.edge_count()==0);
        }
      }
    }
    std::cout<<"PASS observed relationships do not manufacture a configured service model\n";
}
