// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#include "kargus/assess/controlled_live_model.hpp"
#include "kargus/assess/fluid_queue.hpp"

#include "blake3.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <fcntl.h>
#include <map>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace kargus::assess {
namespace {
constexpr size_t kMaxModelBytes = 4096;
constexpr uint64_t kMaxModelLifetimeNs = 45'000'000'000ULL;

bool parse_u64(std::string_view value, uint64_t& out) {
    if (value.empty()) return false;
    const auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), out);
    return ec == std::errc{} && end == value.data() + value.size();
}

bool parse_anchor(std::string_view text, ControlledLiveAnchor& anchor) {
    // Canonical process identity: proc:v1:BOOT:CGROUP:BIRTH:PID:NS.
    if (!text.starts_with("proc:v1:")) return false;
    const auto a = text.find(':', 8);
    const auto b = a == text.npos ? a : text.find(':', a + 1);
    const auto c = b == text.npos ? b : text.find(':', b + 1);
    const auto d = c == text.npos ? c : text.find(':', c + 1);
    if (a == text.npos || b == text.npos || c == text.npos || d == text.npos ||
        text.find(':', d + 1) != text.npos) return false;
    anchor.host_boot_uuid = std::string(text.substr(8, a - 8));
    anchor.cgroup_uuid = std::string(text.substr(a + 1, b - a - 1));
    uint64_t pid = 0;
    if (anchor.host_boot_uuid.empty() || anchor.cgroup_uuid.empty() ||
        !parse_u64(text.substr(b + 1, c - b - 1), anchor.birth_time_ns) ||
        !parse_u64(text.substr(c + 1, d - c - 1), pid) || pid == 0 || pid > UINT32_MAX ||
        !parse_u64(text.substr(d + 1), anchor.mnt_ns_id) || anchor.mnt_ns_id == 0) return false;
    anchor.host_pid = static_cast<uint32_t>(pid);
    return true;
}

bool event_matches(const ParsedFileOpen& event, const ControlledLiveAnchor& a) {
    return event.host_boot_uuid == a.host_boot_uuid && event.cgroup_uuid == a.cgroup_uuid &&
        event.birth_time_ns == a.birth_time_ns && event.host_pid == a.host_pid && event.mnt_ns_id == a.mnt_ns_id;
}
bool event_matches(const ParsedSocketConnect& event, const ControlledLiveAnchor& a) {
    return event.host_boot_uuid == a.host_boot_uuid && event.cgroup_uuid == a.cgroup_uuid &&
        event.birth_time_ns == a.birth_time_ns && event.host_pid == a.host_pid && event.mnt_ns_id == a.mnt_ns_id;
}

std::string digest(std::string_view bytes) {
    std::array<uint8_t, 32> out{};
    blake3_hasher h;
    blake3_hasher_init_derive_key(&h, "K-ARGUS D17 Controlled Live Model v1");
    blake3_hasher_update(&h, bytes.data(), bytes.size());
    blake3_hasher_finalize(&h, out.data(), out.size());
    static constexpr char hex[] = "0123456789abcdef";
    std::string result = "blake3:";
    for (uint8_t b : out) { result.push_back(hex[b >> 4]); result.push_back(hex[b & 15]); }
    return result;
}
} // namespace

std::string ControlledLiveAnchor::id() const {
    return "proc:v1:" + host_boot_uuid + ":" + cgroup_uuid + ":" +
        std::to_string(birth_time_ns) + ":" + std::to_string(host_pid) + ":" + std::to_string(mnt_ns_id);
}

std::optional<ControlledLiveModel> load_controlled_live_model(
    const std::string& path, uint64_t now, std::string& error) {
    error = "invalid controlled live model";
    if (path.empty() || now == 0) return std::nullopt;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { error = "cannot open controlled live model"; return std::nullopt; }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > static_cast<off_t>(kMaxModelBytes) || (st.st_mode & 022) != 0 ||
        (st.st_uid != 0 && st.st_uid != ::geteuid())) {
        ::close(fd); error = "controlled live model ownership, mode, type, or size rejected"; return std::nullopt;
    }
    std::string bytes(static_cast<size_t>(st.st_size), '\0');
    size_t read_bytes = 0;
    while (read_bytes < bytes.size()) {
        const auto n = ::read(fd, bytes.data() + read_bytes, bytes.size() - read_bytes);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ::close(fd); error = "controlled live model read failed"; return std::nullopt; }
        read_bytes += static_cast<size_t>(n);
    }
    ::close(fd);
    if (bytes.back() != '\n' || std::any_of(bytes.begin(), bytes.end(), [](unsigned char c) {
        return c != '\n' && (c < 0x20 || c > 0x7e);
    })) return std::nullopt;

    std::istringstream input(bytes);
    std::string line;
    if (!std::getline(input, line) || line != "KARGUS-CONTROLLED-LIVE-MODEL-V1") return std::nullopt;
    std::map<std::string, std::string> fields;
    while (std::getline(input, line)) {
        if (line.empty() || line.find('\r') != line.npos) return std::nullopt;
        const auto eq = line.find('=');
        if (eq == line.npos || eq == 0 || eq + 1 == line.size() ||
            !fields.emplace(line.substr(0, eq), line.substr(eq + 1)).second) return std::nullopt;
    }
    static const std::array<std::string_view, 18> keys{
        "model_id", "valid_until_boottime_ns", "parent_anchor", "child_anchor", "target_cgroup_uuid",
        "marker_path", "ack_endpoint", "current_members", "independent_witness", "witness_scope",
        "arrivals", "queue", "retries", "service_rps", "queue_capacity", "horizon_ms", "freeze_ms", "schema"};
    if (fields.size() != keys.size()) return std::nullopt;
    for (const auto key : keys) if (!fields.contains(std::string(key))) return std::nullopt;
    if (fields["schema"] != "kargus.controlled-live-model.v1") return std::nullopt;
    ControlledLiveModel model;
    model.model_id = fields["model_id"];
    if (model.model_id.empty() || model.model_id.size() > 64 ||
        !std::all_of(model.model_id.begin(), model.model_id.end(), [](unsigned char c) { return c >= 0x21 && c <= 0x7e; }) ||
        !parse_u64(fields["valid_until_boottime_ns"], model.valid_until_boottime_ns) ||
        model.valid_until_boottime_ns <= now || model.valid_until_boottime_ns - now > kMaxModelLifetimeNs ||
        !parse_anchor(fields["parent_anchor"], model.parent) || !parse_anchor(fields["child_anchor"], model.child)) return std::nullopt;
    model.target_cgroup_uuid = fields["target_cgroup_uuid"];
    model.marker_path = fields["marker_path"];
    model.ack_endpoint = fields["ack_endpoint"];
    model.independent_witness = fields["independent_witness"];
    uint64_t number = 0;
    auto assign = [&](const char* name, uint32_t& target) {
        if (!parse_u64(fields[name], number) || number > UINT32_MAX) return false;
        target = static_cast<uint32_t>(number); return true;
    };
    if (model.parent.cgroup_uuid != model.child.cgroup_uuid ||
        model.target_cgroup_uuid != model.child.cgroup_uuid || model.independent_witness.empty() ||
        model.marker_path.empty() || model.marker_path.front() != '/' ||
        !fields["ack_endpoint"].starts_with("endpoint:net:127.0.0.1:") ||
        fields["current_members"] != model.parent.id() + "|" + model.child.id() ||
        fields["witness_scope"] != "cgroup:" + model.target_cgroup_uuid ||
        !assign("arrivals", model.arrivals) || !assign("queue", model.queue) ||
        !assign("retries", model.retries) || !assign("service_rps", model.service_rps) ||
        !assign("queue_capacity", model.queue_capacity) || !assign("horizon_ms", model.horizon_ms) ||
        !assign("freeze_ms", model.freeze_ms) || model.arrivals != 0 || model.queue != 0 ||
        model.retries != 0 || model.service_rps != 8 || model.queue_capacity != 2 ||
        model.horizon_ms != 500 || model.freeze_ms != 100) return std::nullopt;
    model.digest = digest(bytes);
    error.clear();
    return model;
}

void ControlledLiveJoin::observe(const ParsedFileOpen& event, uint64_t now) {
    if (!event_matches(event, model_.child) || event.file_path != model_.marker_path || event.is_write_intent ||
        event.is_deleted || event.is_truncated || event.is_anonymous || event.validity_time_ns <= now ||
        event.event_id.empty()) return;
    file_ = event;
}

void ControlledLiveJoin::observe(const ParsedSocketConnect& event, uint64_t now) {
    if (!event_matches(event, model_.child) || event.remote_ip != "127.0.0.1" || event.protocol != 6 ||
        model_.ack_endpoint != "endpoint:net:127.0.0.1:" + std::to_string(event.remote_port) ||
        event.is_truncated || event.is_zero_endpoint || event.validity_time_ns <= now || event.event_id.empty()) return;
    socket_ = event;
}

std::optional<ActionProposalObject> ControlledLiveJoin::proposal(
    uint64_t now, const std::vector<ControlledLiveAnchor>& members, bool graph_complete,
    bool target_critical) const {
    if (now == 0 || now >= model_.valid_until_boottime_ns || model_.valid_until_boottime_ns - now > kMaxModelLifetimeNs ||
        !graph_complete || target_critical || members.size() != 2 ||
        std::find(members.begin(), members.end(), model_.parent) == members.end() ||
        std::find(members.begin(), members.end(), model_.child) == members.end() ||
        !file_ || !socket_ || file_->validity_time_ns <= now || socket_->validity_time_ns <= now ||
        file_->event_id == socket_->event_id || model_.child.host_pid == 1 || model_.parent.host_pid == 1 ||
        !event_matches(*file_, model_.child) || !event_matches(*socket_, model_.child)) return std::nullopt;
    const auto horizon = model_.horizon_ms / 1000.0;
    const auto hold = FluidQueueSimulator::solve_exact_piecewise_linear(
        model_.arrivals, model_.service_rps, model_.queue, model_.queue_capacity, horizon);
    const auto freeze = FluidQueueSimulator::solve_exact_piecewise_linear(
        model_.arrivals, 0, model_.queue, model_.queue_capacity, horizon);
    if (hold.final_queue_depth != 0 || hold.dropped_requests != 0 ||
        freeze.final_queue_depth != 0 || freeze.dropped_requests != 0) return std::nullopt;
    ActionProposalObject p;
    p.action_type = 1;
    p.rule_id = "D17-CONTROLLED-LIVE-FREEZE";
    p.target_entity_id = model_.child.id();
    p.estimated_availability_impact = 0.0;
    // Structural controlled-scenario value, never a probability estimate.
    p.estimated_security_benefit = 1.0;
    p.observation_rule_confidence = 1.0;
    p.consequence_complete = true;
    p.supporting_evidence_ids = {file_->event_id, socket_->event_id};
    std::sort(p.supporting_evidence_ids.begin(), p.supporting_evidence_ids.end());
    p.proposal_time_ns = now;
    p.analytical_model_version = "d17-controlled-live-v1;model=" + model_.digest +
        ";graph=" + digest(model_.parent.id() + "|" + model_.child.id()) +
        ";basis=" + digest(p.supporting_evidence_ids[0] + "|" + p.supporting_evidence_ids[1]) +
        ";scope=" + digest("cgroup:" + model_.target_cgroup_uuid + ";members=" + model_.parent.id() + "|" + model_.child.id()) +
        ";witness=" + model_.independent_witness + ";arrivals=0;queue=0;retries=0;service-rps=8;queue-capacity=2;horizon-ms=500;freeze-ms=100";
    const auto proposal_digest = digest(p.analytical_model_version + ";target=" + p.target_entity_id +
        ";evidence=" + p.supporting_evidence_ids[0] + "|" + p.supporting_evidence_ids[1]);
    p.proposal_id = "d17:" + proposal_digest.substr(7);
    return p;
}

} // namespace kargus::assess
