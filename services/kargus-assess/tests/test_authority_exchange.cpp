// Include the daemon entry implementation so the regression uses its actual connect/send path.
#ifndef KARGUS_ASSESS_SOURCE
#define KARGUS_ASSESS_SOURCE "../src/main.cpp"
#endif
#define main kargus_assess_daemon_entry_for_test
#include KARGUS_ASSESS_SOURCE
#undef main

#include <thread>
#include <stdexcept>
#include <filesystem>

namespace {
void require(bool condition, const char* reason) {
    if (!condition) throw std::runtime_error(reason);
}

struct Authority {
    std::string directory, path;
    int listener{-1};
    std::thread server;
    std::vector<uint8_t> received;
    size_t connections{};

    Authority() {
        char temporary[] = "/tmp/kargus-authority-XXXXXX";
        const auto name = ::mkdtemp(temporary);
        require(name, "temporary directory");
        directory = name;
        path = directory + "/socket";
        listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
        require(listener >= 0, "listener socket");
        struct sockaddr_un address {};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        require(::bind(listener, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) == 0,
                "listener bind");
        require(::listen(listener, 4) == 0, "listener listen");
    }

    ~Authority() {
        if (server.joinable()) server.join();
        if (listener >= 0) ::close(listener);
        std::filesystem::remove_all(directory);
    }

    static bool read_all(int fd, uint8_t* bytes, size_t count) {
        size_t offset = 0;
        while (offset < count) {
            const auto got = ::read(fd, bytes + offset, count - offset);
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) return false;
            offset += static_cast<size_t>(got);
        }
        return true;
    }

    void start(const std::vector<uint8_t>& reply, bool fragmented, bool stall = false) {
        server = std::thread([this, reply, fragmented, stall] {
            struct pollfd pending {listener, POLLIN, 0};
            if (::poll(&pending, 1, 2000) <= 0) return;
            const int client = ::accept(listener, nullptr, nullptr);
            if (client < 0) return;
            ++connections;
            struct timeval timeout {2, 0};
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#ifdef SO_NOSIGPIPE
            const int enabled = 1;
            ::setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif
            std::array<uint8_t, 4> header {};
            if (read_all(client, header.data(), header.size())) {
                uint32_t size = 0;
                for (const auto value : header) size = (size << 8) | value;
                if (size && size <= (1U << 20)) {
                    received.resize(size);
                    if (!read_all(client, received.data(), received.size())) received.clear();
                }
            }
            if (stall) std::this_thread::sleep_for(std::chrono::milliseconds(250));
            for (size_t offset = 0; offset < reply.size();) {
                const auto count = fragmented ? size_t{1} : reply.size() - offset;
                const auto sent = ::send(client, reply.data() + offset, count, MSG_NOSIGNAL);
                if (sent < 0 && errno == EINTR) continue;
                if (sent <= 0) break;
                offset += static_cast<size_t>(sent);
                if (fragmented) std::this_thread::sleep_for(std::chrono::milliseconds(3));
            }
            ::close(client);
            // A timeout or ambiguous result must not cause a second request.
            pending.revents = 0;
            if (::poll(&pending, 1, 30) > 0) ++connections;
        });
    }
};
} // namespace

int main() {
    try {
        {
            ProcessAnchorInfo anchor {"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "100", 10, 20, 30};
            const std::string target = "proc:v1:" + anchor.host_boot_uuid + ":100:10:20:30";
            struct timespec stamp {};
            require(::clock_gettime(CLOCK_MONOTONIC, &stamp) == 0, "configuration clock");
            const auto now = static_cast<uint64_t>(stamp.tv_sec) * 1'000'000'000ULL + stamp.tv_nsec;
            kargus::assess::RetainedConsequenceBinding binding;
            binding.target_anchor = target;
            binding.certificate_blake3 = std::string(64, 'a');
            binding.model_blake3 = std::string(64, 'b');
            binding.graph_blake3 = std::string(64, 'c');
            binding.basis_blake3 = std::string(64, 'd');
            binding.scope_blake3 = std::string(64, 'e');
            binding.cut_boottime_ns = 100;
            binding.valid_from_monotonic_ns = now;
            binding.valid_until_monotonic_ns = now + 1'000'000'000ULL;
            binding.assessed_action_type = 1;
            kargus::assess::ActionProposalObject proposal;
            proposal.proposal_id = "retained";
            proposal.target_entity_id = target;
            proposal.action_type = 6;
            proposal.retained_consequence = binding;
            const auto encoded = serialize_proposal_proto(proposal, anchor);
            require(!encoded.empty(), "valid retained proposal refused");
            const std::string wire(encoded.begin(), encoded.end());
            require(wire.find(";consequence=UNKNOWN") != std::string::npos &&
                    wire.find(binding.certificate_blake3) != std::string::npos, "native certificate not bound");
            auto other_proposal = proposal;
            other_proposal.proposal_id = "other-proposal";
            const auto other_bytes = serialize_proposal_proto(other_proposal, anchor);
            const std::string other_wire(other_bytes.begin(), other_bytes.end());
            const auto binding_position = wire.find(";proposal-binding=");
            require(binding_position != std::string::npos, "proposal commitment absent");
            const auto commitment = wire.substr(binding_position, std::string(";proposal-binding=blake3:").size() + 64);
            require(other_wire.find(commitment) == std::string::npos, "proposal ID absent from commitment");
            auto changed = anchor;
            ++changed.host_pid;
            require(serialize_proposal_proto(proposal, changed).empty(), "target substitution accepted");
            proposal.action_type = 1;
            require(serialize_proposal_proto(proposal, anchor).empty(), "historical action became executable");
            proposal.action_type = 6;
            proposal.retained_consequence->valid_until_monotonic_ns = now;
            require(serialize_proposal_proto(proposal, anchor).empty(), "expired binding accepted");
            proposal.retained_consequence = binding;
            proposal.retained_consequence->basis_blake3 = "unknown";
            require(serialize_proposal_proto(proposal, anchor).empty(), "missing basis accepted");
        }
        const std::vector<uint8_t> request {0xaa, 0xbb, 0xcc};
        {
            Authority authority;
            authority.start({0, 0, 0, 3, 1, 2, 3}, true);
            const auto response = send_proposal_to_authority(authority.path, request, 1000);
            authority.server.join();
            require(response == std::vector<uint8_t>({1, 2, 3}), "fragmented header/body failed");
            require(authority.received == request && authority.connections == 1, "request altered or resubmitted");
        }
        for (const auto& reply : std::vector<std::vector<uint8_t>>{
                {0, 0}, {0, 0, 0, 3, 1}, {0, 0, 0, 0}, {0, 16, 0, 1}}) {
            Authority authority;
            authority.start(reply, false);
            const auto response = send_proposal_to_authority(authority.path, request, 200);
            authority.server.join();
            require(response.empty(), "incomplete or invalid frame yielded authority bytes");
            require(authority.connections == 1, "failed exchange resubmitted");
        }
        {
            Authority authority;
            authority.start({0, 0, 0, 1, 1}, false, true);
            const auto begin = std::chrono::steady_clock::now();
            const auto response = send_proposal_to_authority(authority.path, request, 60);
            const auto elapsed = std::chrono::steady_clock::now() - begin;
            authority.server.join();
            require(response.empty() && elapsed < std::chrono::milliseconds(220), "absolute deadline failed");
            require(authority.connections == 1, "ambiguous exchange retried");
        }
        require(send_proposal_to_authority(std::string(200, 'x'), request).empty(), "truncated socket path used");
        require(send_proposal_to_authority("/unused", std::vector<uint8_t>((1U << 20) + 1)).empty(),
                "oversize request accepted");
        std::cout << "PASS actual daemon authority framing, bounds, fragmentation, deadline and no resubmit\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
