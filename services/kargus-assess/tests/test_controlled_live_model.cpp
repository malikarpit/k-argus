#include "kargus/assess/controlled_live_model.hpp"

#include <cassert>
#include <cstdio>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

using namespace kargus::assess;

namespace {
constexpr uint64_t now = 1'000'000'000ULL;
const std::string parent_id = "proc:v1:boot:cgroup-7:100:40:900";
const std::string child_id = "proc:v1:boot:cgroup-7:200:41:900";

std::string model_text(uint64_t expiry = now + 10'000'000'000ULL) {
    return "KARGUS-CONTROLLED-LIVE-MODEL-V1\n"
        "model_id=d17-smoke-01\nvalid_until_boottime_ns=" + std::to_string(expiry) +
        "\nparent_anchor=" + parent_id + "\nchild_anchor=" + child_id +
        "\ntarget_cgroup_uuid=cgroup-7\nmarker_path=/tmp/kargus-marker\n"
        "ack_endpoint=endpoint:net:127.0.0.1:43123\ncurrent_members=" + parent_id + "|" + child_id +
        "\nindependent_witness=root-witness-01\nwitness_scope=cgroup:cgroup-7\n"
        "arrivals=0\nqueue=0\nretries=0\nservice_rps=8\nqueue_capacity=2\nhorizon_ms=500\nfreeze_ms=100\n"
        "schema=kargus.controlled-live-model.v1\n";
}

std::optional<ControlledLiveModel> load_text(const std::string& text) {
    char path[] = "/tmp/kargus-controlled-live-model-test-XXXXXX";
    const int fd = ::mkstemp(path);
    assert(fd >= 0);
    ::close(fd);
    { std::ofstream out(path, std::ios::binary | std::ios::trunc); out << text; }
    ::chmod(path, 0444);
    std::string error;
    auto result = load_controlled_live_model(path, now, error);
    ::unlink(path);
    return result;
}

ParsedFileOpen marker() {
    ParsedFileOpen e;
    e.event_id = "evidence-marker"; e.host_boot_uuid = "boot"; e.cgroup_uuid = "cgroup-7";
    e.birth_time_ns = 200; e.host_pid = 41; e.mnt_ns_id = 900;
    e.file_path = "/tmp/kargus-marker"; e.validity_time_ns = now + 2'000'000'000ULL;
    return e;
}
ParsedSocketConnect ack() {
    ParsedSocketConnect e;
    e.event_id = "evidence-ack"; e.host_boot_uuid = "boot"; e.cgroup_uuid = "cgroup-7";
    e.birth_time_ns = 200; e.host_pid = 41; e.mnt_ns_id = 900;
    e.remote_ip = "127.0.0.1"; e.remote_port = 43123; e.protocol = 6;
    e.validity_time_ns = now + 2'000'000'000ULL;
    return e;
}
}

int main() {
    auto model = load_text(model_text());
    assert(model);
    ControlledLiveJoin join(*model);
    join.observe(marker(), now);
    join.observe(ack(), now);
    const ControlledLiveAnchor p{"boot", "cgroup-7", 100, 40, 900};
    const ControlledLiveAnchor c{"boot", "cgroup-7", 200, 41, 900};
    auto proposal = join.proposal(now + 1, {p, c}, true, false);
    assert(proposal && proposal->action_type == 1 && proposal->consequence_complete);
    assert(proposal->estimated_availability_impact == 0.0 && proposal->estimated_security_benefit == 1.0);
    assert(proposal->supporting_evidence_ids.size() == 2);
    assert(proposal->analytical_model_version.find(";freeze-ms=100") != std::string::npos);

    assert(!load_text(model_text(now)));
    std::string nonzero = model_text();
    nonzero.replace(nonzero.find("queue=0"), 7, "queue=1");
    assert(!load_text(nonzero));

    assert(!join.proposal(now + 1, {p}, true, false)); // incomplete current membership
    assert(!join.proposal(now + 1, {p, c}, true, true)); // protected target
    assert(!join.proposal(now + 1, {p, c}, false, false)); // incomplete graph

    auto foreign = marker(); foreign.host_pid++;
    ControlledLiveJoin foreign_join(*model);
    foreign_join.observe(foreign, now); foreign_join.observe(ack(), now);
    assert(!foreign_join.proposal(now + 1, {p, c}, true, false));

    auto expired_ack = ack(); expired_ack.validity_time_ns = now;
    ControlledLiveJoin expired_join(*model);
    expired_join.observe(marker(), now); expired_join.observe(expired_ack, now);
    assert(!expired_join.proposal(now + 1, {p, c}, true, false));
}
