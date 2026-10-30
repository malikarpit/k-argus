#include "kargus/assess/observation_claim.hpp"
#include <array>
#include <cassert>
#include <cmath>
#include <limits>
#include <iostream>
using namespace kargus::assess;
namespace {
using Status=ObservationClaimStatus;
std::vector<uint8_t> snapshot(const EpistemicMultiValueRegister& reg){
    std::vector<uint8_t> bytes;
    const auto put=[](void* raw,std::span<const uint8_t> data){auto& out=*static_cast<std::vector<uint8_t>*>(raw);out.insert(out.end(),data.begin(),data.end());return true;};
    assert(reg.write_checkpoint(put,&bytes,1U<<20)==EpistemicMultiValueRegister::CheckpointStatus::kOk);return bytes;
}
ActionProposalObject result(std::string rule,double confidence){
    ActionProposalObject p;p.proposal_id="display-id";p.rule_id=std::move(rule);p.target_entity_id="process";
    p.estimated_security_benefit=confidence;p.proposal_time_ns=100;p.supporting_evidence_ids={"signed-event"};return p;
}
void multiple_rules_are_one_dot_and_all_results_remain(){
    const std::array<ActionProposalObject,4> rules{result("r1",.25),result("r2",.70),result("r3",.80),result("r4",.60)};
    std::array<size_t,4> order{0,1,2,3};size_t permutations{};
    do{
        std::vector<ActionProposalObject> outputs;for(const auto i:order)outputs.push_back(rules[i]);
        EpistemicMultiValueRegister reg;
        assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",7)==Status::Recorded);
        assert(reg.siblings().size()==1);const auto& claim=reg.siblings()[0];
        assert(claim.target_entity=="process"&&claim.assertion=="MALICIOUS"&&claim.confidence==.80&&claim.timestamp_ns==100);
        assert(claim.dot.replica_id=="verified-producer"&&claim.dot.sequence==7);
        assert(outputs.size()==4);for(size_t i=0;i<4;++i){assert(outputs[i].rule_id==rules[order[i]].rule_id);
            assert(outputs[i].estimated_security_benefit==rules[order[i]].estimated_security_benefit);
            assert(outputs[i].supporting_evidence_ids==rules[order[i]].supporting_evidence_ids);}
        const auto before=snapshot(reg);std::reverse(outputs.begin(),outputs.end());
        assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",7)==Status::AlreadyRecorded);
        assert(snapshot(reg)==before);
        outputs[0].estimated_security_benefit=.99;
        assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",7)==Status::Conflict);
        assert(snapshot(reg)==before);++permutations;
    }while(std::next_permutation(order.begin(),order.end()));
    assert(permutations==24);
}
void invalid_input_and_old_dots_cannot_mutate_state(){
    EpistemicMultiValueRegister reg;const auto empty=snapshot(reg);std::vector<ActionProposalObject> outputs;
    assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::NoClaim&&snapshot(reg)==empty);
    for(const auto confidence:std::array<double,4>{-.1,1.1,std::numeric_limits<double>::infinity(),std::numeric_limits<double>::quiet_NaN()}){
        outputs={result("valid",.7),result("invalid",confidence)};
        assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::Invalid&&snapshot(reg)==empty);
    }
    outputs={result("wrong-entity",.7)};outputs[0].target_entity_id="another-process";
    assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::Invalid&&snapshot(reg)==empty);
    outputs={result("",.7)};assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::Invalid&&snapshot(reg)==empty);
    outputs={result("r1",.7)};outputs[0].proposal_time_ns=101;
    assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::Invalid&&snapshot(reg)==empty);
    outputs={result("r1",.7),result("r1",.8)};
    assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::Invalid&&snapshot(reg)==empty);
    outputs={result("r1",.7)};
    assert(record_observation_risk(reg,"process",outputs,100,"",1)==Status::Invalid&&snapshot(reg)==empty);
    assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",0)==Status::Invalid&&snapshot(reg)==empty);
    reg.update("process","BENIGN",.9,100,"verified-producer",1);const auto conflicting=snapshot(reg);
    assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::Conflict&&snapshot(reg)==conflicting);
    reg.update("process","BENIGN",.9,101,"verified-producer",2);const auto dominated=snapshot(reg);
    assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::Conflict&&snapshot(reg)==dominated);
    assert(record_observation_risk(reg,"process",outputs,100,"another-producer",1)==Status::Recorded);
    assert(reg.siblings().size()==2&&reg.conflict_mass()>0.0); // preserve concurrent contradictory claims
}
void actual_multirule_evaluation_preserves_each_output(){
    CausalDagEngine graph;DagNode parent;parent.id="parent";parent.binary_path="/usr/sbin/nginx";parent.uid=1000;
    assert(graph.add_node(parent));DagNode child;child.id="process";child.parent_node_id="parent";
    child.binary_path="/tmp/dropper";child.uid=0;child.traversal_uncertainty=true;assert(graph.add_node(child));
    BaselineB0Evaluator evaluator;const auto outputs=evaluator.evaluate_exec(graph,child,"parent","signed-event",100);
    assert(outputs.size()>=2);EpistemicMultiValueRegister reg;
    assert(record_observation_risk(reg,"process",outputs,100,"verified-producer",1)==Status::Recorded);
    assert(reg.siblings().size()==1);
    for(const auto& p:outputs)assert(!p.rule_id.empty()&&p.supporting_evidence_ids[0]=="signed-event");
    assert(!snapshot(reg).empty());
}
}
int main(){multiple_rules_are_one_dot_and_all_results_remain();invalid_input_and_old_dots_cannot_mutate_state();actual_multirule_evaluation_preserves_each_output();std::cout<<"observation risk claim: PASS\n";}
