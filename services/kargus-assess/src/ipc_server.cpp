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

UdsStreamListener::Channel::Channel(Channel&& other) noexcept
    : path(std::move(other.path)),
      server_fd(other.server_fd),
      client_fd(other.client_fd),
      rx_buffer(std::move(other.rx_buffer)),
      rx_offset(other.rx_offset),
      protocol_version(other.protocol_version),
      negotiated_window(other.negotiated_window),
      negotiated(other.negotiated),close_after_tx(other.close_after_tx),
      tx_buffer(other.tx_buffer),
      tx_size(other.tx_size),tx_offset(other.tx_offset),
      allowed_uid(other.allowed_uid),
      last_client_activity(other.last_client_activity),
      current_frame_started(other.current_frame_started) {
    other.server_fd = -1;
    other.client_fd = -1;
    other.rx_offset = 0;
    other.allowed_uid = std::nullopt;
    other.last_client_activity = {};
    other.current_frame_started = {};
}

UdsStreamListener::Channel& UdsStreamListener::Channel::operator=(Channel&& other) noexcept {
    if (this != &other) {
        stop();
        path = std::move(other.path);
        server_fd = other.server_fd;
        client_fd = other.client_fd;
        rx_buffer = std::move(other.rx_buffer);
        rx_offset = other.rx_offset;
        protocol_version=other.protocol_version;
        negotiated_window=other.negotiated_window;
        negotiated=other.negotiated;close_after_tx=other.close_after_tx;
        tx_buffer=other.tx_buffer;tx_size=other.tx_size;tx_offset=other.tx_offset;
        allowed_uid = other.allowed_uid;
        last_client_activity = other.last_client_activity;
        current_frame_started = other.current_frame_started;
        other.server_fd = -1;
        other.client_fd = -1;
        other.rx_offset = 0;
        other.allowed_uid = std::nullopt;
        other.last_client_activity = {};
        other.current_frame_started = {};
    }
    return *this;
}

void UdsStreamListener::Channel::reset_client() {
    if (client_fd >= 0) {
        ::close(client_fd);
        client_fd = -1;
    }
    rx_buffer.clear();
    rx_offset = 0;
    tx_size=tx_offset=0;negotiated=false;negotiated_window=1;close_after_tx=false;
    last_client_activity = {};
    current_frame_started = {};
}

void UdsStreamListener::Channel::stop() {
    reset_client();
    if (server_fd >= 0) {
        ::close(server_fd);
        server_fd = -1;
        if (!path.empty()) {
            ::unlink(path.c_str());
        }
    }
}

UdsStreamListener::UdsStreamListener(std::string socket_path, std::string peer_socket_path) {
    local_channel_.path = std::move(socket_path);
    peer_channel_.path = std::move(peer_socket_path);
}

UdsStreamListener::~UdsStreamListener() {
    stop();
}

UdsStreamListener::UdsStreamListener(UdsStreamListener&& other) noexcept
    : local_channel_(std::move(other.local_channel_)),
      peer_channel_(std::move(other.peer_channel_)) {
}

UdsStreamListener& UdsStreamListener::operator=(UdsStreamListener&& other) noexcept {
    if (this != &other) {
        stop();
        local_channel_ = std::move(other.local_channel_);
        peer_channel_ = std::move(other.peer_channel_);
    }
    return *this;
}

bool UdsStreamListener::bind_channel(Channel& ch) {
    if (ch.server_fd >= 0) return true;
    if (ch.path.empty() || !ch.allowed_uid.has_value()) return false;

    sockaddr_un addr{};
    if (ch.path.size() >= sizeof(addr.sun_path)) return false;

    const auto slash = ch.path.find_last_of('/');
    const std::string parent = slash == std::string::npos ? "." :
        (slash == 0 ? "/" : ch.path.substr(0, slash));
    struct stat parent_stat{};
    if (::lstat(parent.c_str(), &parent_stat) != 0 || !S_ISDIR(parent_stat.st_mode)
        || (parent_stat.st_uid != 0 && parent_stat.st_uid != ::geteuid())
        || (parent_stat.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return false;
    }

    struct stat existing{};
    if (::lstat(ch.path.c_str(), &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode) || (existing.st_uid != 0 && existing.st_uid != ::geteuid())) {
            // Not a socket or not owner/root-controlled: fail closed
            return false;
        }
        // Verify if another live process is actively listening
        int test_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (test_fd < 0) return false;
        sockaddr_un test_addr{};
        test_addr.sun_family = AF_UNIX;
        std::memcpy(test_addr.sun_path, ch.path.c_str(), ch.path.size() + 1);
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
        if (::unlink(ch.path.c_str()) != 0) {
            return false;
        }
    } else if (errno != ENOENT) {
        return false;
    }

    ch.server_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (ch.server_fd < 0) return false;

    int flags = ::fcntl(ch.server_fd, F_GETFL, 0);
    int descriptor_flags = ::fcntl(ch.server_fd, F_GETFD, 0);
    if (flags < 0 || descriptor_flags < 0 ||
        ::fcntl(ch.server_fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        ::fcntl(ch.server_fd, F_SETFD, descriptor_flags | FD_CLOEXEC) < 0) {
        ::close(ch.server_fd);
        ch.server_fd = -1;
        return false;
    }

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, ch.path.c_str(), ch.path.size() + 1);

    if (::bind(ch.server_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(ch.server_fd);
        ch.server_fd = -1;
        return false;
    }

    // Grant read/write access to group members (ADR-0007 IPC security)
    if (::chmod(ch.path.c_str(), 0660) < 0) {
        if (errno != EPERM && errno != ENOTSUP) {
            ::close(ch.server_fd);
            ch.server_fd = -1;
            ::unlink(ch.path.c_str());
            return false;
        }
    }

    if (::listen(ch.server_fd, 5) < 0) {
        ::close(ch.server_fd);
        ch.server_fd = -1;
        ::unlink(ch.path.c_str());
        return false;
    }

    ch.rx_buffer.reserve(MAX_FRAME_SIZE + 4);
    return true;
}

bool UdsStreamListener::authenticate_peer(int fd, uint32_t expected_uid) {
#if defined(__linux__)
    struct ucred cred{};
    socklen_t len = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) {
        return false;
    }
    return cred.uid == expected_uid;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    uid_t euid = 0;
    gid_t egid = 0;
    if (::getpeereid(fd, &euid, &egid) < 0) {
        return false;
    }
    return static_cast<uint32_t>(euid) == expected_uid;
#else
    (void)fd;
    (void)expected_uid;
    return false;
#endif
}

bool UdsStreamListener::start() {
    if (!bind_channel(local_channel_)) {
        return false;
    }
    if (!peer_channel_.path.empty()) {
        if (!bind_channel(peer_channel_)) {
            local_channel_.stop();
            return false;
        }
    }
    return true;
}

bool UdsStreamListener::is_listening() const noexcept {
    return local_channel_.server_fd >= 0 || peer_channel_.server_fd >= 0;
}

bool UdsStreamListener::has_client() const noexcept {
    return local_channel_.client_fd >= 0 || peer_channel_.client_fd >= 0;
}

void UdsStreamListener::stop() {
    local_channel_.stop();
    peer_channel_.stop();
}

int UdsStreamListener::poll_channel_client(Channel& ch, short revents, IngressChannel channel_type, const ReceiptFrameCallback& callback, bool transport_only) {
    if (ch.client_fd < 0) return 0;
    auto flush = [&]() {
        while(ch.tx_offset<ch.tx_size) {
            const auto count=::send(ch.client_fd,ch.tx_buffer.data()+ch.tx_offset,ch.tx_size-ch.tx_offset,MSG_NOSIGNAL);
            if(count>0) {ch.tx_offset+=static_cast<size_t>(count);continue;}
            if(count<0&&errno==EINTR) continue;
            if(count<0&&(errno==EAGAIN||errno==EWOULDBLOCK)) return true;
            return false;
        }
        ch.tx_size=ch.tx_offset=0;
        return true;
    };
    if(!flush()) {ch.reset_client();return 0;}
    if(ch.tx_size!=0) return 0;
    if(ch.close_after_tx) {ch.reset_client();return 0;}
    if(ch.protocol_version==1) ch.negotiated=true;

    bool close_after_dispatch = (revents & (POLLERR | POLLNVAL)) != 0;
    const bool peer_hung_up = (revents & POLLHUP) != 0;
    int frames_dispatched = 0;

    if ((revents & POLLIN) != 0 || peer_hung_up) {
        constexpr int kMaxFramesPerPoll = 64;
        while (!close_after_dispatch && frames_dispatched < std::min(kMaxFramesPerPoll,static_cast<int>(ch.protocol_version==2?ch.negotiated_window:64))) {
            size_t bytes_needed = 0;
            if(!ch.negotiated) {
                if(ch.rx_buffer.size()==8) {
                    std::array<uint8_t,8> hello{};
                    std::copy_n(ch.rx_buffer.begin(),8,hello.begin());
                    const auto window=local_v2_window(hello);
                    if(!window) {close_after_dispatch=true;break;}
                    ch.negotiated_window=*window;ch.negotiated=true;
                    std::copy(hello.begin(),hello.end(),ch.tx_buffer.begin());ch.tx_size=8;
                    ch.rx_buffer.clear();
                    if(!flush()) {close_after_dispatch=true;break;}
                    if(ch.tx_size!=0) break;
                    continue;
                }
                bytes_needed=8-ch.rx_buffer.size();
            } else if (ch.rx_buffer.size() < 4) {
                bytes_needed = 4 - ch.rx_buffer.size();
            } else {
                const uint8_t* header = ch.rx_buffer.data();
                const uint32_t frame_len = (static_cast<uint32_t>(header[0]) << 24) |
                                           (static_cast<uint32_t>(header[1]) << 16) |
                                           (static_cast<uint32_t>(header[2]) << 8) |
                                           static_cast<uint32_t>(header[3]);
                if (frame_len == 0 || frame_len > MAX_FRAME_SIZE) {
                    close_after_dispatch = true;
                    break;
                }
                const size_t frame_size = 4 + static_cast<size_t>(frame_len);
                if (ch.rx_buffer.size() == frame_size) {
                    const auto receipt=callback(channel_type, ch.rx_buffer.data() + 4, frame_len);
                    const bool mesh=channel_type==IngressChannel::PEER_MESH;
                    if(mesh!=std::holds_alternative<MeshReceipt>(receipt)) {close_after_dispatch=true;break;}
                    // Legacy ACK_OK remains a transport receipt, not admission.
                    // V2 encodes the application's actual typed admission result.
                    // A known rejection maps to v1 NACK; v1 Unknown closes without a receipt.
                    // Only the older void callback lacks an application outcome.
                    const auto encoded=std::visit([](const auto& value){return value.encode();},receipt);
                    const size_t count=mesh||ch.protocol_version==2?encoded.size():4;
                    if(ch.tx_size+count>ch.tx_buffer.size()) {close_after_dispatch=true;break;}
                    if(mesh||ch.protocol_version==2) std::copy(encoded.begin(),encoded.end(),ch.tx_buffer.begin()+ch.tx_size);
                    else {
                        const auto outcome=std::get<LocalReceipt>(receipt).outcome;
                        if(!transport_only&&outcome!=LocalOutcome::Admitted&&
                           outcome!=LocalOutcome::AlreadyCommitted&&outcome!=LocalOutcome::Rejected) {
                            // V1 has no wire value for Unknown. Closing without a receipt
                            // preserves sender uncertainty; a NACK would falsely claim rejection.
                            ch.rx_buffer.clear();
                            close_after_dispatch=true;
                            frames_dispatched++;
                            break;
                        }
                        std::fill_n(ch.tx_buffer.begin()+ch.tx_size,4,0);
                        if(!transport_only&&outcome==LocalOutcome::Rejected)
                            ch.tx_buffer[ch.tx_size+3]=1;
                    }
                    ch.tx_size+=count;
                    ch.rx_buffer.clear();
                    ch.current_frame_started = std::chrono::steady_clock::now();
                    frames_dispatched++;
                    continue;
                }
                if (ch.rx_buffer.size() > frame_size) {
                    close_after_dispatch = true;
                    break;
                }
                bytes_needed = frame_size - ch.rx_buffer.size();
            }

            uint8_t chunk[4096];
            const size_t read_limit = std::min(sizeof(chunk), bytes_needed);
            const ssize_t bytes_read = ::read(ch.client_fd, chunk, read_limit);
            if (bytes_read > 0) {
                const size_t received = static_cast<size_t>(bytes_read);
                if (received > MAX_FRAME_SIZE + 4 - ch.rx_buffer.size()) {
                    close_after_dispatch = true;
                    break;
                }
                ch.rx_buffer.insert(ch.rx_buffer.end(), chunk, chunk + received);
                ch.last_client_activity = std::chrono::steady_clock::now();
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

    if(!flush()) {
        ch.reset_client();
    } else if(close_after_dispatch) {
        if(ch.tx_size==0) ch.reset_client();
        else ch.close_after_tx=true;
    }
    return frames_dispatched;
}

int UdsStreamListener::poll_and_dispatch(int timeout_ms, const FrameCallback& callback) {
    return poll_and_dispatch(timeout_ms, [&](IngressChannel /*channel*/, const uint8_t* data, size_t len) {
        callback(data, len);
    });
}

bool UdsStreamListener::set_local_protocol_version(uint16_t version) noexcept {
    if(local_channel_.server_fd>=0||(version!=1&&version!=2))return false;
    local_channel_.protocol_version=version;return true;
}

int UdsStreamListener::poll_and_dispatch(int timeout_ms, const ChannelFrameCallback& callback) {
    return poll_and_dispatch_impl(timeout_ms,[&](IngressChannel channel,const uint8_t* data,size_t len) {
        callback(channel,data,len);
        return LocalReceipt{};
    },true);
}

int UdsStreamListener::poll_and_dispatch_receipts(int timeout_ms, const ReceiptFrameCallback& callback) {
    return poll_and_dispatch_impl(timeout_ms,callback,false);
}

int UdsStreamListener::poll_and_dispatch_impl(int timeout_ms, const ReceiptFrameCallback& callback, bool transport_only) {
    if (local_channel_.server_fd < 0 && peer_channel_.server_fd < 0) return -1;

    constexpr auto kClientIdleTimeout = std::chrono::seconds(2);
    constexpr auto kFrameTotalTimeout = std::chrono::seconds(5);
    const auto now = std::chrono::steady_clock::now();

    auto check_timeout = [&](Channel& ch) {
        if (ch.client_fd >= 0) {
            const bool idle_expired = now - ch.last_client_activity >= kClientIdleTimeout;
            const bool frame_expired = !ch.rx_buffer.empty() &&
                                       now - ch.current_frame_started >= kFrameTotalTimeout;
            if (idle_expired || frame_expired) {
                ch.reset_client();
            }
        }
    };
    check_timeout(local_channel_);
    check_timeout(peer_channel_);

    struct pollfd pfds[4];
    nfds_t nfds = 0;
    int local_srv_idx = -1;
    int local_cli_idx = -1;
    int peer_srv_idx = -1;
    int peer_cli_idx = -1;

    if (local_channel_.server_fd >= 0) {
        local_srv_idx = static_cast<int>(nfds);
        pfds[nfds].fd = local_channel_.server_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (local_channel_.client_fd >= 0) {
        local_cli_idx = static_cast<int>(nfds);
        pfds[nfds].fd = local_channel_.client_fd;
        pfds[nfds].events = static_cast<short>(POLLIN | POLLHUP | POLLERR | (local_channel_.tx_size?POLLOUT:0));
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (peer_channel_.server_fd >= 0) {
        peer_srv_idx = static_cast<int>(nfds);
        pfds[nfds].fd = peer_channel_.server_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (peer_channel_.client_fd >= 0) {
        peer_cli_idx = static_cast<int>(nfds);
        pfds[nfds].fd = peer_channel_.client_fd;
        pfds[nfds].events = static_cast<short>(POLLIN | POLLHUP | POLLERR | (peer_channel_.tx_size?POLLOUT:0));
        pfds[nfds].revents = 0;
        nfds++;
    }

    if (nfds == 0) return 0;

    int poll_ret = ::poll(pfds, nfds, timeout_ms);
    if (poll_ret <= 0) {
        if (poll_ret < 0 && errno != EINTR) return -1;
        return 0;
    }

    auto accept_connection = [&](Channel& ch, int srv_idx) {
        if (srv_idx >= 0 && (pfds[srv_idx].revents & POLLIN) != 0) {
            int new_fd = ::accept(ch.server_fd, nullptr, nullptr);
            if (new_fd >= 0) {
                if (!ch.allowed_uid.has_value() || !authenticate_peer(new_fd, *ch.allowed_uid)) {
                    // Reject unauthorized peer UID immediately
                    ::close(new_fd);
                } else if (ch.client_fd >= 0) {
                    // DoS hardening: If a verified client is already active, reject new connection
                    ::close(new_fd);
                } else {
                    const int client_flags = ::fcntl(new_fd, F_GETFL, 0);
                    const int descriptor_flags = ::fcntl(new_fd, F_GETFD, 0);
                    if (client_flags < 0 || descriptor_flags < 0 ||
                        ::fcntl(new_fd, F_SETFL, client_flags | O_NONBLOCK) < 0 ||
                        ::fcntl(new_fd, F_SETFD, descriptor_flags | FD_CLOEXEC) < 0) {
                        ::close(new_fd);
                    } else {
                        ch.client_fd = new_fd;
                        ch.rx_buffer.clear();
                        ch.rx_offset = 0;
                        ch.last_client_activity = std::chrono::steady_clock::now();
                        ch.current_frame_started = ch.last_client_activity;
                    }
                }
            }
        }
    };

    // Dispatch existing descriptors first so an EOF frees the slot before a same-poll reconnect.
    int total_frames = 0;
    if (local_cli_idx >= 0 && local_channel_.client_fd >= 0) {
        total_frames += poll_channel_client(local_channel_, pfds[local_cli_idx].revents, IngressChannel::LOCAL_OBSERVATION, callback, transport_only);
    }
    if (peer_cli_idx >= 0 && peer_channel_.client_fd >= 0) {
        total_frames += poll_channel_client(peer_channel_, pfds[peer_cli_idx].revents, IngressChannel::PEER_MESH, callback, transport_only);
    }
    accept_connection(local_channel_, local_srv_idx);
    accept_connection(peer_channel_, peer_srv_idx);
    return total_frames;
}

} // namespace kargus::assess
