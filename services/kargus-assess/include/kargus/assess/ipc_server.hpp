#pragma once
#include "kargus/assess/local_ipc_v2.hpp"
#include "kargus/assess/mesh_ingress.hpp"
#include <variant>

#include <cstdint>
#include <cstddef>
#include <chrono>
#include <string>
#include <vector>
#include <functional>
#include <optional>

namespace kargus::assess {

enum class IngressChannel : uint8_t {
    LOCAL_OBSERVATION = 0,
    PEER_MESH = 1
};

using FrameCallback = std::function<void(const uint8_t* data, size_t length)>;
using ChannelFrameCallback = std::function<void(IngressChannel channel, const uint8_t* data, size_t length)>;
using IngressReceipt = std::variant<LocalReceipt,MeshReceipt>;
using ReceiptFrameCallback = std::function<IngressReceipt(IngressChannel channel, const uint8_t* data, size_t length)>;

/**
 * High-performance Unix Domain Socket (SOCK_STREAM) multi-channel listener.
 * Ingests uniform 4-byte big-endian length-prefixed frames (ADR-0006).
 * Enforces the 64 KB frame ceiling (INV-E07) and validates peer UID (SO_PEERCRED).
 * Supports dual independent channels:
 * - Local Observation Ingress (e.g. /run/kargus-assess/obs.sock from kargus-obs)
 * - Peer Mesh Ingress (e.g. /run/kargus-assess/peer.sock from kargus-mesh)
 */
class UdsStreamListener {
public:
    static constexpr size_t MAX_FRAME_SIZE = 65536; // 64 KB (INV-E07)

    explicit UdsStreamListener(std::string socket_path, std::string peer_socket_path = "");
    ~UdsStreamListener();

    UdsStreamListener(const UdsStreamListener&) = delete;
    UdsStreamListener& operator=(const UdsStreamListener&) = delete;
    UdsStreamListener(UdsStreamListener&&) noexcept;
    UdsStreamListener& operator=(UdsStreamListener&&) noexcept;

    /**
     * Binds and listens on configured Unix Domain Socket paths.
     * Requires an explicit allowed peer UID and trusted, non-writable parents.
     * @return true on success, false on failure.
     */
    bool start();

    /**
     * Polls both local and peer server and client sockets using standard POSIX poll().
     * Accepts incoming connections and extracts complete 4-byte length-delimited frames.
     * Dispatches complete frames to callback.
     * @param timeout_ms Poll timeout in milliseconds
     * @param callback Function invoked for each complete frame
     * @return Number of complete frames dispatched, or -1 on error.
     */
    int poll_and_dispatch(int timeout_ms, const FrameCallback& callback);

    /**
     * Channel-aware poll and dispatch.
     * @param timeout_ms Poll timeout in milliseconds
     * @param callback Function invoked with IngressChannel indicator and complete frame
     * @return Number of complete frames dispatched, or -1 on error.
     */
    int poll_and_dispatch(int timeout_ms, const ChannelFrameCallback& callback);

    /**
     * Shuts down connected clients and server sockets, and unlinks socket files.
     */
    void stop();
    bool set_local_protocol_version(uint16_t version) noexcept;
    int poll_and_dispatch_receipts(int timeout_ms, const ReceiptFrameCallback& callback);

    [[nodiscard]] bool is_listening() const noexcept;
    [[nodiscard]] bool has_client() const noexcept;
    [[nodiscard]] const std::string& socket_path() const noexcept { return local_channel_.path; }
    [[nodiscard]] const std::string& peer_socket_path() const noexcept { return peer_channel_.path; }

    /**
     * Sets the allowed peer UID for local observation socket (e.g. _kargus-obs).
     */
    void set_allowed_peer_uid(uint32_t uid) noexcept {
        local_channel_.allowed_uid = uid;
    }
    [[nodiscard]] std::optional<uint32_t> allowed_peer_uid() const noexcept { return local_channel_.allowed_uid; }

    /**
     * Sets the allowed peer UID for peer mesh socket (e.g. _kargus-mesh).
     */
    void set_allowed_peer_mesh_uid(uint32_t uid) noexcept { peer_channel_.allowed_uid = uid; }
    [[nodiscard]] std::optional<uint32_t> allowed_peer_mesh_uid() const noexcept { return peer_channel_.allowed_uid; }

private:
    struct Channel {
        std::string path;
        int server_fd{-1};
        int client_fd{-1};
        std::vector<uint8_t> rx_buffer;
        size_t rx_offset{0};
        uint16_t protocol_version{1};
        uint16_t negotiated_window{1};
        bool negotiated{false};
        bool close_after_tx{false};
        std::array<uint8_t,8+64*local_receipt_bytes> tx_buffer{};
        size_t tx_size{0},tx_offset{0};
        std::optional<uint32_t> allowed_uid{std::nullopt};
        std::chrono::steady_clock::time_point last_client_activity{};
        std::chrono::steady_clock::time_point current_frame_started{};

        Channel() = default;
        ~Channel() { stop(); }
        Channel(const Channel&) = delete;
        Channel& operator=(const Channel&) = delete;
        Channel(Channel&& other) noexcept;
        Channel& operator=(Channel&& other) noexcept;

        void reset_client();
        void stop();
    };

    [[nodiscard]] static bool bind_channel(Channel& ch);
    [[nodiscard]] static bool authenticate_peer(int fd, uint32_t expected_uid);
    int poll_channel_client(Channel& ch, short revents, IngressChannel channel_type, const ReceiptFrameCallback& callback, bool transport_only);
    int poll_and_dispatch_impl(int timeout_ms, const ReceiptFrameCallback& callback, bool transport_only);

    Channel local_channel_;
    Channel peer_channel_;
};

} // namespace kargus::assess
