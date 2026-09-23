#include "kargus/assess/ipc_server.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <cstring>
#include <cerrno>

namespace kargus::assess {

UdsStreamListener::UdsStreamListener(std::string socket_path)
    : socket_path_(std::move(socket_path)), server_fd_(-1), client_fd_(-1), rx_offset_(0) {
    rx_buffer_.reserve(MAX_FRAME_SIZE);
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
      allowed_peer_uid_(other.allowed_peer_uid_) {
    other.server_fd_ = -1;
    other.client_fd_ = -1;
    other.rx_offset_ = 0;
    other.allowed_peer_uid_ = std::nullopt;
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
        other.server_fd_ = -1;
        other.client_fd_ = -1;
        other.rx_offset_ = 0;
        other.allowed_peer_uid_ = std::nullopt;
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
        if (!S_ISSOCK(existing.st_mode) || existing.st_uid != ::geteuid()) return false;
        if (::unlink(socket_path_.c_str()) != 0) return false;
    } else if (errno != ENOENT) {
        return false;
    }

    server_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (server_fd_ < 0) return false;

    int flags = ::fcntl(server_fd_, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(server_fd_, F_SETFL, flags | O_NONBLOCK);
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
                client_fd_ = new_fd;
                int client_flags = ::fcntl(client_fd_, F_GETFL, 0);
                if (client_flags >= 0) {
                    ::fcntl(client_fd_, F_SETFL, client_flags | O_NONBLOCK);
                }
                rx_buffer_.clear();
                rx_offset_ = 0;
                newly_accepted = true;
            }
        }
    }

    int frames_dispatched = 0;
    if (client_fd_ >= 0 && nfds == 2 && !newly_accepted) {
        if ((pfds[1].revents & (POLLHUP | POLLERR)) != 0) {
            ::close(client_fd_);
            client_fd_ = -1;
            rx_buffer_.clear();
            rx_offset_ = 0;
            return 0;
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            uint8_t chunk[4096];
            ssize_t bytes_read = ::read(client_fd_, chunk, sizeof(chunk));
            if (bytes_read > 0) {
                size_t u_read = static_cast<size_t>(bytes_read);
                rx_buffer_.insert(rx_buffer_.end(), chunk, chunk + u_read);

                while (rx_buffer_.size() - rx_offset_ >= 4) {
                    const uint8_t* ptr = rx_buffer_.data() + rx_offset_;
                    uint32_t frame_len = (static_cast<uint32_t>(ptr[0]) << 24) |
                                         (static_cast<uint32_t>(ptr[1]) << 16) |
                                         (static_cast<uint32_t>(ptr[2]) << 8)  |
                                          static_cast<uint32_t>(ptr[3]);

                    if (frame_len > MAX_FRAME_SIZE) {
                        ::close(client_fd_);
                        client_fd_ = -1;
                        rx_buffer_.clear();
                        rx_offset_ = 0;
                        break;
                    }

                    size_t needed = 4 + static_cast<size_t>(frame_len);
                    if (rx_buffer_.size() - rx_offset_ >= needed) {
                        callback(ptr + 4, static_cast<size_t>(frame_len));
                        rx_offset_ += needed;
                        frames_dispatched++;
                    } else {
                        break;
                    }
                }

                // Compact buffer if fully drained or consumed offset exceeds 16 KB
                if (rx_offset_ > 0) {
                    if (rx_offset_ >= rx_buffer_.size()) {
                        rx_buffer_.clear();
                        rx_offset_ = 0;
                    } else if (rx_offset_ > 16384) {
                        rx_buffer_.erase(rx_buffer_.begin(), rx_buffer_.begin() + static_cast<ptrdiff_t>(rx_offset_));
                        rx_offset_ = 0;
                    }
                }
            } else if (bytes_read == 0 || (bytes_read < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                ::close(client_fd_);
                client_fd_ = -1;
                rx_buffer_.clear();
                rx_offset_ = 0;
            }
        }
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
}

} // namespace kargus::assess
