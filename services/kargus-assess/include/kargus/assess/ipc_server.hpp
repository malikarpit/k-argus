#pragma once

#include <cstdint>
#include <cstddef>
#include <chrono>
#include <string>
#include <vector>
#include <functional>
#include <optional>

namespace kargus::assess {

using FrameCallback = std::function<void(const uint8_t* data, size_t length)>;

/**
 * High-performance Unix Domain Socket (SOCK_STREAM) listener.
 * Ingests uniform 4-byte big-endian length-prefixed frames (ADR-0006).
 * Enforces the 64 KB frame ceiling (INV-E07) and validates peer UID (SO_PEERCRED).
 */
class UdsStreamListener {
public:
    static constexpr size_t MAX_FRAME_SIZE = 65536; // 64 KB (INV-E07)

    explicit UdsStreamListener(std::string socket_path);
    ~UdsStreamListener();

    UdsStreamListener(const UdsStreamListener&) = delete;
    UdsStreamListener& operator=(const UdsStreamListener&) = delete;
    UdsStreamListener(UdsStreamListener&&) noexcept;
    UdsStreamListener& operator=(UdsStreamListener&&) noexcept;

    /**
     * Binds and listens on the Unix Domain Socket path.
     * Requires an explicit allowed peer UID and a trusted, non-writable parent.
     * Refuses all pre-existing paths; the service manager owns runtime cleanup.
     * @return true on success, false on failure.
     */
    bool start();

    /**
     * Polls the server and client sockets using standard POSIX poll().
     * Accepts incoming connections and extracts complete 4-byte length-delimited frames.
     * Dispatches complete frames to callback.
     * @param timeout_ms Poll timeout in milliseconds
     * @param callback Function invoked for each complete frame
     * @return Number of complete frames dispatched, or -1 on error.
     */
    int poll_and_dispatch(int timeout_ms, const FrameCallback& callback);

    /**
     * Shuts down connected client and server socket, and unlinks socket file.
     */
    void stop();

    [[nodiscard]] bool is_listening() const noexcept { return server_fd_ >= 0; }
    [[nodiscard]] bool has_client() const noexcept { return client_fd_ >= 0; }
    [[nodiscard]] const std::string& socket_path() const noexcept { return socket_path_; }

    /**
     * Sets the allowed peer UID for peer credential verification (SO_PEERCRED / getpeereid).
     * Incoming connections are rejected unless this exact UID is configured.
     */
    void set_allowed_peer_uid(uint32_t uid) noexcept { allowed_peer_uid_ = uid; }
    [[nodiscard]] std::optional<uint32_t> allowed_peer_uid() const noexcept { return allowed_peer_uid_; }

private:
    [[nodiscard]] bool authenticate_peer(int fd) const;

    std::string socket_path_;
    int server_fd_{-1};
    int client_fd_{-1};
    std::vector<uint8_t> rx_buffer_;
    size_t rx_offset_{0};
    std::optional<uint32_t> allowed_peer_uid_{std::nullopt};
    std::chrono::steady_clock::time_point last_client_activity_{};
    std::chrono::steady_clock::time_point current_frame_started_{};
};

} // namespace kargus::assess
