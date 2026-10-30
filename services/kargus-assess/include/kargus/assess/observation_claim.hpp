#pragma once
#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/crdt.hpp"
#include <span>
#include <cmath>
#include <algorithm>

namespace kargus::assess {
// One event may produce several rule outputs. Those remain distinct results,
// not independent observations or repeated mutations of the same causal dot.
inline constexpr std::string_view kObservationRiskModel="local-observation-risk:max-v1";
enum class ObservationClaimStatus { Recorded, AlreadyRecorded, NoClaim, Invalid, Conflict };
// This is only risk-claim idempotence. The completion coordinator must
// independently bind every immutable rule result before publishing completion.
inline ObservationClaimStatus record_observation_risk(EpistemicMultiValueRegister& reg,
    const std::string& entity,std::span<const ActionProposalObject> results,uint64_t evaluation_time,
    const std::string& producer_replica,uint64_t producer_sequence) {
    using Status=ObservationClaimStatus;
    if(entity.empty()||producer_replica.empty()||!producer_sequence||!evaluation_time)return Status::Invalid;
    if(results.empty())return Status::NoClaim;
    double confidence=0.0;
    for(size_t i=0;i<results.size();++i){
        const auto& result=results[i];
        if(result.rule_id.empty()||result.target_entity_id!=entity||result.analytical_model_version.empty()||
           result.proposal_time_ns!=evaluation_time||!std::isfinite(result.estimated_security_benefit)||
           result.estimated_security_benefit<0.0||result.estimated_security_benefit>1.0)return Status::Invalid;
        for(size_t j=0;j<i;++j)if(results[j].rule_id==result.rule_id)return Status::Invalid;
        confidence=std::max(confidence,result.estimated_security_benefit);
    }
    const CausalDot dot{producer_replica,producer_sequence};
    if(reg.causal_context().contains(dot)){
        size_t matches=0;
        for(const auto& claim:reg.siblings())if(claim.dot==dot){
            if(claim.target_entity!=entity||claim.assertion!="MALICIOUS"||
               claim.confidence!=confidence||claim.timestamp_ns!=evaluation_time)return Status::Conflict;
            ++matches;
        }
        // A dominated dot must not be resurrected. Existing duplicate dots are
        // not repaired by silently deleting evidence or conflict state.
        return matches==1?Status::AlreadyRecorded:Status::Conflict;
    }
    reg.update(entity,"MALICIOUS",confidence,evaluation_time,producer_replica,producer_sequence);
    return Status::Recorded;
}
} // namespace kargus::assess
