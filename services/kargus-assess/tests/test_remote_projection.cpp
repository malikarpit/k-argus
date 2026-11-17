#include "kargus/assess/remote_projection.hpp"
#include <cassert>
#include <filesystem>
#include <unistd.h>

using namespace kargus::assess;
int main() {
    const auto path = std::filesystem::canonical(std::filesystem::temp_directory_path()) /
        ("kargus-remote-lease-" + std::to_string(getpid()));
    std::filesystem::create_directory(path);
    std::filesystem::permissions(path, std::filesystem::perms::owner_all);
    ParsedOriginTimingV2 origin;
    origin.origin_boot_uuid="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    origin.origin_clock_domain=1;origin.sample_origin_ns=1000;origin.sample_utc_ns=100000;
    origin.clock_uncertainty_ns=10;origin.sample_span_ns=5;
    origin.valid_until_utc_ns=109000;origin.clock_quality=1;
    RemoteClockSample sample{2000,2000,101000,20,5,true};
    std::array<uint8_t,16> boot{};boot[0]=1;
    std::array<uint8_t,32> work{};work[0]=1;
    {
        RemoteLeaseStore leases((path/"lease.archive").string(),boot);
        assert(leases.check(work,origin,origin.origin_boot_uuid,10000,sample));
        // Conservative first deadline is 2000+109000-101000-15-25=9960.
        sample.boottime_ns=9960;sample.monotonic_ns=9960;
        assert(!leases.check(work,origin,origin.origin_boot_uuid,10000,sample));
    }
    {
        RemoteLeaseStore leases((path/"lease.archive").string(),boot);
        sample={2001,2001,101001,20,5,true};
        assert(!leases.check(work,origin,origin.origin_boot_uuid,10000,sample));
        work[0]=2;sample.boottime_ns=9961;sample.monotonic_ns=9961;sample.synchronized=false;
        assert(!leases.check(work,origin,origin.origin_boot_uuid,10000,sample));
        sample.synchronized=true;origin.origin_clock_domain=2;
        assert(leases.check(work,origin,origin.origin_boot_uuid,10000,sample));
    }
    // A backward UTC sample permanently invalidates a previously admitted lease.
    {
        RemoteLeaseStore leases((path/"rollback.archive").string(),boot);
        work[0]=3; origin.origin_clock_domain=1;
        sample={2000,2000,101000,20,5,true};
        assert(leases.check(work,origin,origin.origin_boot_uuid,10000,sample));
        sample={2001,2001,100999,20,5,true};
        assert(!leases.check(work,origin,origin.origin_boot_uuid,10000,sample));
    }
    {
        RemoteLeaseStore leases((path/"rollback.archive").string(),boot);
        sample={2002,2002,101002,20,5,true};
        assert(!leases.check(work,origin,origin.origin_boot_uuid,10000,sample));
    }
    // Projection journals live beside, never inside, the strictly inventoried
    // custody directory; a real custody store can restart after projection starts.
    {
        const auto custody=path/"custody";
        const auto projection=path/"custody-remote-projection";
        std::filesystem::create_directory(custody);
        std::filesystem::create_directory(projection);
        std::filesystem::permissions(custody,std::filesystem::perms::owner_all);
        std::filesystem::permissions(projection,std::filesystem::perms::owner_all);
        auto config=MeshReceivingStore::directory_config(custody.string(),boot);
        assert(config);
        { MeshReceivingStore store(*config);assert(store.status()==MeshReceivingStore::Status::Ready); }
        { RemoteProjectionOwner owner(projection.string(),boot);assert(owner.write_checkpoints(projection.string())); }
        config=MeshReceivingStore::directory_config(custody.string(),boot);
        assert(config);
        { MeshReceivingStore store(*config);assert(store.status()==MeshReceivingStore::Status::Ready); }
    }
    std::filesystem::remove_all(path);
}
