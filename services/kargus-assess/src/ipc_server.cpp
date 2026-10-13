#include "kargus/assess/ipc_server.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <algorithm>
#include <cstring>
#include <cerrno>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

namespace kargus::assess {

UdsStreamListener::UdsStreamListener(std::string socket_path)
    : socket_path_(std::move(socket_path)), server_fd_(-1), client_fd_(-1), rx_offset_(0) {
    rx_buffer_.reserve(MAX_FRAME_SIZE + 4);
}

UdsStreamListener::~UdsStreamListener() {
    stop();
}

UdsStreamListener::UdsStreamListener(UdsStreamListener&& other) noexcept
    : socket_path_(std::move(other.socket_path_)),
      server_fd_(other.server_fd_),
      client_fd_(other.client_fd_),
      rx_buffer_(std::move(other.rx_buffer_)),
      rx_offset_(other.rx_offset_),
      allowed_peer_uid_(other.allowed_peer_uid_),
      last_client_activity_(other.last_client_activity_),
      current_frame_started_(other.current_frame_started_) {
    other.server_fd_ = -1;
    other.client_fd_ = -1;
    other.rx_offset_ = 0;
    other.allowed_peer_uid_ = std::nullopt;
    other.last_client_activity_ = {};
    other.current_frame_started_ = {};
}

UdsStreamListener& UdsStreamListener::operator=(UdsStreamListener&& other) noexcept {
    if (this != &other) {
        stop();
        socket_path_ = std::move(other.socket_path_);
        server_fd_ = other.server_fd_;
        client_fd_ = other.client_fd_;
        rx_buffer_ = std::move(other.rx_buffer_);
        rx_offset_ = other.rx_offset_;
        allowed_peer_uid_ = other.allowed_peer_uid_;
        last_client_activity_ = other.last_client_activity_;
        current_frame_started_ = other.current_frame_started_;
        other.server_fd_ = -1;
        other.client_fd_ = -1;
        other.rx_offset_ = 0;
        other.allowed_peer_uid_ = std::nullopt;
        other.last_client_activity_ = {};
        other.current_frame_started_ = {};
    }
    return *this;
}

bool UdsStreamListener::start() {
    if (server_fd_ >= 0) return true;
    if (!allowed_peer_uid_.has_value() || socket_path_.empty()) return false;

    sockaddr_un addr{};
    if (socket_path_.size() >= sizeof(addr.sun_path)) return false;

    const auto slash = socket_path_.find_last_of('/');
    const std::string parent = slash == std::string::npos ? "." :
        (slash == 0 ? "/" : socket_path_.substr(0, slash));
    struct stat parent_stat{};
    if (::lstat(parent.c_str(), &parent_stat) != 0 || !S_ISDIR(parent_stat.st_mode)
        || (parent_stat.st_uid != 0 && parent_stat.st_uid != ::geteuid())
        || (parent_stat.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return false;
    }

    struct stat existing{};
    if (::lstat(socket_path_.c_str(), &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode) || (existing.st_uid != 0 && existing.st_uid != ::geteuid())) {
            // Not a socket or not owner/root-controlled: fail closed
            return false;
        }
        // Verify if another live process is actively listening
        int test_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (test_fd < 0) return false;
        sockaddr_un test_addr{};
        test_addr.sun_family = AF_UNIX;
        std::memcpy(test_addr.sun_path, socket_path_.c_str(), socket_path_.size() + 1);
        if (::connect(test_fd, reinterpret_cast<struct sockaddr*>(&test_addr), sizeof(test_addr)) == 0) {
            // Another live instance is actively serving requests
            ::close(test_fd);
            return false;
        }
        const int connect_err = errno;
        ::close(test_fd);
        if (connect_err != ECONNREFUSED && connect_err != ENOENT) {
            return false;
        }
        // Dead orphan socket from prior ungraceful crash: safe to unlink
        if (::unlink(socket_path_.c_str()) != 0) {
            return false;
        }
    } else if (errno != ENOENT) {
        return false;
    }

    server_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (server_fd_ < 0) return false;

    int flags = ::fcntl(server_fd_, F_GETFL, 0);
    int descriptor_flags = ::fcntl(server_fd_, F_GETFD, 0);
    if (flags < 0 || descriptor_flags < 0 ||
        ::fcntl(server_fd_, F_SETFL, flags | O_NONBLOCK) < 0 ||
        ::fcntl(server_fd_, F_SETFD, descriptor_flags | FD_CLOEXEC) < 0) {
        ::close(server_fd_);
        server_fd_ = -1;
        return false;
    }

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, socket_path_.c_str(), socket_path_.size() + 1);

    if (::bind(server_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(server_fd_);
        server_fd_ = -1;
        return false;
    }

    // Grant read/write access to group members (ADR-0007 IPC security)
    if (::chmod(socket_path_.c_str(), 0660) < 0) {
        if (errno != EPERM && errno != ENOTSUP) {
            ::close(server_fd_);
            server_fd_ = -1;
            ::unlink(socket_path_.c_str());
            return false;
        }
    }

    if (::listen(server_fd_, 5) < 0) {
        ::close(server_fd_);
        server_fd_ = -1;
        ::unlink(socket_path_.c_str());
        return false;
    }

    return true;
}

bool UdsStreamListener::authenticate_peer(int fd) const {
    if (!allowed_peer_uid_.has_value()) {
        return false;
    }
#if defined(__linux__)
    struct ucred cred{};
    socklen_t len = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) {
        return false;
    }
    return cred.uid == *allowed_peer_uid_;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    uid_t euid = 0;
    gid_t egid = 0;
    if (::getpeereid(fd, &euid, &egid) < 0) {
        return false;
    }
    return static_cast<uint32_t>(euid) == *allowed_peer_uid_;
#else
    return false;
#endif
}

int UdsStreamListener::poll_and_dispatch(int timeout_ms, const FrameCallback& callback) {
    if (server_fd_ < 0) return -1;

    constexpr auto kClientIdleTimeout = std::chrono::seconds(2);
    constexpr auto kFrameTotalTimeout = std::chrono::seconds(5);
    if (client_fd_ >= 0) {
        const auto now = std::chrono::steady_clock::now();
        const bool idle_expired = now - last_client_activity_ >= kClientIdleTimeout;
        const bool frame_expired = !rx_buffer_.empty() &&
                                   now - current_frame_started_ >= kFrameTotalTimeout;
        if (idle_expired || frame_expired) {
            ::close(client_fd_);
            client_fd_ = -1;
            rx_buffer_.clear();
            rx_offset_ = 0;
            last_client_activity_ = {};
            current_frame_started_ = {};
        }
    }

    struct pollfd pfds[2];
    pfds[0].fd = server_fd_;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;

    nfds_t nfds = 1;
    if (client_fd_ >= 0) {
        pfds[1].fd = client_fd_;
        pfds[1].events = static_cast<short>(POLLIN | POLLHUP | POLLERR);
        pfds[1].revents = 0;
        nfds = 2;
    }

    int poll_ret = ::poll(pfds, nfds, timeout_ms);
    if (poll_ret <= 0) {
        if (poll_ret < 0 && errno != EINTR) return -1;
        return 0;
    }

    bool newly_accepted = false;
    if ((pfds[0].revents & POLLIN) != 0) {
        int new_fd = ::accept(server_fd_, nullptr, nullptr);
        if (new_fd >= 0) {
            if (!authenticate_peer(new_fd)) {
                // Reject unauthorized peer UID immediately
                ::close(new_fd);
            } else if (client_fd_ >= 0) {
                // DoS hardening: If a verified client is already active, reject new connection
                // to prevent malicious local processes from terminating the broker stream
                ::close(new_fd);
            } else {
                const int client_flags = ::fcntl(new_fd, F_GETFL, 0);
                const int descriptor_flags = ::fcntl(new_fd, F_GETFD, 0);
                if (client_flags < 0 || descriptor_flags < 0 ||
                    ::fcntl(new_fd, F_SETFL, client_flags | O_NONBLOCK) < 0 ||
                    ::fcntl(new_fd, F_SETFD, descriptor_flags | FD_CLOEXEC) < 0) {
                    ::close(new_fd);
                } else {
                    client_fd_ = new_fd;
                    rx_buffer_.clear();
                    rx_offset_ = 0;
                    last_client_activity_ = std::chrono::steady_clock::now();
                    current_frame_started_ = last_client_activity_;
                    newly_accepted = true;
                }
            }
        }
    }

    int frames_dispatched = 0;
    if (client_fd_ < 0 || nfds != 2 || newly_accepted) return 0;

    const short client_events = pfds[1].revents;
    bool close_after_dispatch = (client_events & (POLLERR | POLLNVAL)) != 0;
    const bool peer_hung_up = (client_events & POLLHUP) != 0;
    if ((client_events & POLLIN) != 0 || peer_hung_up) {
        // Read exactly to the next framing boundary. The retained buffer is
        // therefore bounded by MAX_FRAME_SIZE + 4 even for a peer that sends
        // an incomplete header or a slow, never-ending body.
        constexpr int kMaxFramesPerPoll = 64;
        while (!close_after_dispatch && frames_dispatched < kMaxFramesPerPoll) {
            size_t bytes_needed = 0;
            if (rx_buffer_.size() < 4) {
                bytes_needed = 4 - rx_buffer_.size();
            } else {
                const uint8_t* header = rx_buffer_.data();
                const uint32_t frame_len = (static_cast<uint32_t>(header[0]) << 24) |
                                           (static_cast<uint32_t>(header[1]) << 16) |
                                           (static_cast<uint32_t>(header[2]) << 8) |
                                           static_cast<uint32_t>(header[3]);
                if (frame_len == 0 || frame_len > MAX_FRAME_SIZE) {
                    close_after_dispatch = true;
                    break;
                }
                const size_t frame_size = 4 + static_cast<size_t>(frame_len);
                if (rx_buffer_.size() == frame_size) {
                    callback(rx_buffer_.data() + 4, frame_len);
                    // Send 4-byte receiver receipt ACK_OK (0x00000000) for end-to-end delivery proof (R-05)
                    uint8_t ack_payload[4] = {0, 0, 0, 0};
                    ::send(client_fd_, ack_payload, sizeof(ack_payload), MSG_NOSIGNAL);
                    rx_buffer_.clear();
                    current_frame_started_ = std::chrono::steady_clock::now();
                    frames_dispatched++;
                    continue;
                }
                if (rx_buffer_.size() > frame_size) {
                    close_after_dispatch = true;
                    break;
                }
                bytes_needed = frame_size - rx_buffer_.size();
            }

            uint8_t chunk[4096];
            const size_t read_limit = std::min(sizeof(chunk), bytes_needed);
            const ssize_t bytes_read = ::read(client_fd_, chunk, read_limit);
            if (bytes_read > 0) {
                const size_t received = static_cast<size_t>(bytes_read);
                if (received > MAX_FRAME_SIZE + 4 - rx_buffer_.size()) {
                    close_after_dispatch = true;
                    break;
                }
                rx_buffer_.insert(rx_buffer_.end(), chunk, chunk + received);
                last_client_activity_ = std::chrono::steady_clock::now();
                continue;
            }
            if (bytes_read == 0) {
                close_after_dispatch = true;
                break;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (peer_hung_up) close_after_dispatch = true;
                break;
            }
            close_after_dispatch = true;
        }
    }

    if (close_after_dispatch) {
        ::close(client_fd_);
        client_fd_ = -1;
        rx_buffer_.clear();
        rx_offset_ = 0;
        last_client_activity_ = {};
        current_frame_started_ = {};
    }
    return frames_dispatched;
}

void UdsStreamListener::stop() {
    if (client_fd_ >= 0) {
        ::close(client_fd_);
        client_fd_ = -1;
    }
    if (server_fd_ >= 0) {
        ::close(server_fd_);
        server_fd_ = -1;
        if (!socket_path_.empty()) {
            ::unlink(socket_path_.c_str());
        }
    }
    rx_buffer_.clear();
    rx_offset_ = 0;
    last_client_activity_ = {};
    current_frame_started_ = {};
}

} // namespace kargus::assess
