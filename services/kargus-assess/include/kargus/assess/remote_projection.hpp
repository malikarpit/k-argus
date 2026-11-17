#pragma once
#include "kargus/assess/mesh_receiving.hpp"
#include "kargus/assess/process_lineage.hpp"
#include <memory>

namespace kargus::assess {
struct RemoteClockSample {
    uint64_t boottime_ns{}, monotonic_ns{}, utc_ns{}, uncertainty_ns{}, span_ns{};
    bool synchronized{};
    static std::optional<RemoteClockSample> capture();
};
// Same-boot first deadlines and invalidation survive process restart. Exhaustion
// preserves prior records and refuses live projection; custody is unaffected.
class RemoteLeaseStore {
public:
    RemoteLeaseStore(const std::string& path, const std::array<uint8_t,16>& boot);
    bool check(const std::array<uint8_t,32>& work, const ParsedOriginTimingV2& origin,
               const std::string& expected_boot, uint64_t validity, const RemoteClockSample& sample);
private:
    struct Lease {
        std::array<uint8_t,32> work{};
        uint64_t deadline{}, utc_floor{}, last_boot{}, bound{}, expiry{}, origin_bound{};
        bool invalid{};
    };
    EvidenceArchive archive_;
    std::array<uint8_t,16> boot_{};
    std::array<Lease,256> leases_{};
    size_t count_{};
    bool ready_{};
    static bool recover(void*, const EvidenceArchive::RecordView&);
    bool persist(const Lease&, uint64_t now);
};
enum class RemoteProjectionStatus { Projected, Duplicate, Ineligible, Invalid, ResourceLimit, Unknown };
// Provenance is kept outside the local graph and cannot be converted to a local
// assessment/proposal. Exact signed observations are never rewritten.
class RemoteProjectionOwner {
public:
    static constexpr std::string_view provenance="RemoteObservationOnly";
    RemoteProjectionOwner(const std::string& directory, const std::array<uint8_t,16>& boot);
    RemoteProjectionStatus project(std::span<const uint8_t> request,
        const RemoteEvidenceEnrollment&, const MeshReceipt&, const RemoteClockSample&);
    struct Reference {
        std::array<uint8_t,32> work{},request_digest{};
        std::array<uint8_t,16> receiver_boot{};
        std::string origin_boot, event_id;
    };
    const CausalDagEngine* graph(std::string_view origin_boot) const noexcept;
    std::span<const Reference> references() const noexcept { return {references_.data(), references_count_}; }
    bool write_checkpoints(const std::string& directory) const;
private:
    struct Origin { std::string boot;uint32_t domain{};std::unique_ptr<CausalDagEngine> graph; };
    RemoteLeaseStore leases_;
    std::array<uint8_t,16> boot_{};
    std::array<Origin,2> origins_{};
    std::array<Reference,256> references_{};
    size_t references_count_{};
};
}
