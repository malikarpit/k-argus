#pragma once
#include "kargus/assess/assessment_completion_log.hpp"
#include "kargus/assess/local_analytical_checkpoint.hpp"

namespace kargus::assess {
// Single-writer analytical publication. Result storage and ownership release
// remain independent transactions; construct only on unpublished fresh maps.
class AssessmentPublication {
public:
    enum class Status { Ok,Invalid,Conflict,ResourceLimit,Unknown,Stale };
    struct Reservation {uint64_t token{},instance{};};
    AssessmentPublication(const RecoveryContext&,const ReceiverCheckpoint::CommittedCut&,
        const LocalAnalyticalCheckpoint::Config&,LocalAnalyticalCheckpoint::WindowMap&,
        LocalAnalyticalCheckpoint::RegisterMap&);
    AssessmentPublication(const RecoveryContext&,const ReceiverCheckpoint::CommittedCut&,
        const ReceiverCheckpoint::AssessmentCut&,const LocalAnalyticalCheckpoint::Config&,
        LocalAnalyticalCheckpoint::WindowMap&,LocalAnalyticalCheckpoint::RegisterMap&);
    ~AssessmentPublication();
    AssessmentPublication(const AssessmentPublication&)=delete;
    AssessmentPublication& operator=(const AssessmentPublication&)=delete;
    Status status() const noexcept;
    Status prepare(const ObservationAssessmentWork&,const AssessmentRecord::Value&,Reservation&);
    // Restore an already committed historical result without substituting
    // present uncertainty for its original evaluation context. This does not
    // clear current uncertainty or authorize fresh computation/admission.
    Status prepare_stored(const ObservationAssessmentWork&,const AssessmentRecord::Value&,
        const AssessmentCompletionLog&,const AssessmentCompletionLog::Receipt&,Reservation&);

    const AssessmentRecord::Value* prepared_value(Reservation) const noexcept;
    Status commit(Reservation,const AssessmentCompletionLog&,const AssessmentCompletionLog::Receipt&) noexcept;
    bool cancel(Reservation) noexcept;
    uint64_t last_published_sequence() const noexcept;
    AssessmentRecord::Digest context_digest() const noexcept;
    uint64_t evaluation_boottime_ns() const noexcept;
private:
    friend class ReceiverCheckpoint;
    bool matches_parts(const RecoveryContext&,const LocalAnalyticalCheckpoint::Config&,
        const LocalAnalyticalCheckpoint::WindowMap&,const LocalAnalyticalCheckpoint::RegisterMap&) const noexcept;
    Status prepare_impl(const ObservationAssessmentWork&,const AssessmentRecord::Value&,Reservation&,bool stored,bool original_input=false);
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace kargus::assess
