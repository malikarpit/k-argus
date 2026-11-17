#include "kargus/assess/framed_exchange.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <chrono>
#include <cstdint>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kargus::assess::framed_exchange {
namespace {

using Clock = std::chrono::steady_clock;

bool expired(Clock::time_point deadline) noexcept { return Clock::now() >= deadline; }

int poll_timeout_ms(Clock::time_point deadline) noexcept {
  const auto now = Clock::now();
  if (now >= deadline) return 0;
  const auto remaining = deadline - now;
  auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
  if (milliseconds < remaining) ++milliseconds;
  if (milliseconds.count() > INT_MAX) return INT_MAX;
  return static_cast<int>(milliseconds.count());
}

ExchangeStatus wait_ready(int fd, short events, Clock::time_point deadline) noexcept {
  for (;;) {
    const int timeout = poll_timeout_ms(deadline);
    if (timeout == 0) return ExchangeStatus::Timeout;
    struct pollfd descriptor {};
    descriptor.fd = fd;
    descriptor.events = events;
    const int result = ::poll(&descriptor, 1, timeout);
    if (result > 0) {
      if (expired(deadline)) return ExchangeStatus::Timeout;
      if ((descriptor.revents & (events | POLLERR | POLLHUP)) != 0) {
        return ExchangeStatus::Ok;
      }
      if ((descriptor.revents & POLLNVAL) != 0) return ExchangeStatus::IoError;
      continue;
    }
    if (result == 0) continue;
    if (errno == EINTR) continue;
    return ExchangeStatus::IoError;
  }
}

ExchangeStatus write_exact(int fd, std::span<const std::uint8_t> bytes,
                           Clock::time_point deadline) noexcept {
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    if (expired(deadline)) return ExchangeStatus::Timeout;
#if defined(MSG_NOSIGNAL)
    constexpr int send_flags = MSG_DONTWAIT | MSG_NOSIGNAL;
#else
    constexpr int send_flags = MSG_DONTWAIT;
#endif
    const ssize_t written = ::send(fd, bytes.data() + offset, bytes.size() - offset,
                                   send_flags);
    if (written > 0) {
      offset += static_cast<std::size_t>(written);
      continue;
    }
    if (written == 0) return ExchangeStatus::IoError;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      const auto status = wait_ready(fd, POLLOUT, deadline);
      if (status != ExchangeStatus::Ok) return status;
      continue;
    }
    return ExchangeStatus::IoError;
  }
  return expired(deadline) ? ExchangeStatus::Timeout : ExchangeStatus::Ok;
}

ExchangeStatus read_exact(int fd, std::span<std::uint8_t> bytes,
                          Clock::time_point deadline) noexcept {
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    if (expired(deadline)) return ExchangeStatus::Timeout;
    const ssize_t received = ::recv(fd, bytes.data() + offset, bytes.size() - offset,
                                    MSG_DONTWAIT);
    if (received > 0) {
      offset += static_cast<std::size_t>(received);
      continue;
    }
    if (received == 0) return ExchangeStatus::Truncated;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      const auto status = wait_ready(fd, POLLIN, deadline);
      if (status != ExchangeStatus::Ok) return status;
      continue;
    }
    return ExchangeStatus::IoError;
  }
  return expired(deadline) ? ExchangeStatus::Timeout : ExchangeStatus::Ok;
}

std::array<std::uint8_t, 4> encode_length(std::uint32_t length) noexcept {
  return {static_cast<std::uint8_t>((length >> 24) & 0xff),
          static_cast<std::uint8_t>((length >> 16) & 0xff),
          static_cast<std::uint8_t>((length >> 8) & 0xff),
          static_cast<std::uint8_t>(length & 0xff)};
}

std::uint32_t decode_length(const std::array<std::uint8_t, 4>& bytes) noexcept {
  return (static_cast<std::uint32_t>(bytes[0]) << 24) |
         (static_cast<std::uint32_t>(bytes[1]) << 16) |
         (static_cast<std::uint32_t>(bytes[2]) << 8) |
         static_cast<std::uint32_t>(bytes[3]);
}

bool suppress_sigpipe(int fd) noexcept {
#if !defined(MSG_NOSIGNAL) && defined(SO_NOSIGPIPE)
  const int enabled = 1;
  return ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0;
#elif defined(MSG_NOSIGNAL)
  (void)fd;
  return true;
#else
  (void)fd;
  return false;
#endif
}

}  // namespace

ExchangeStatus exchange(int connected_fd, std::span<const std::uint8_t> request,
                        Clock::time_point absolute_deadline,
                        std::vector<std::uint8_t>& response) noexcept {
  response.clear();
  if (connected_fd < 0 || request.empty()) return ExchangeStatus::InvalidRequest;
  if (request.size() > kMaxFrameBytes) return ExchangeStatus::TooLarge;
  if (expired(absolute_deadline)) return ExchangeStatus::Timeout;
  if (!suppress_sigpipe(connected_fd)) return ExchangeStatus::IoError;

  const int original_flags = ::fcntl(connected_fd, F_GETFL);
  if (original_flags < 0) return ExchangeStatus::IoError;
  const bool restore_flags = (original_flags & O_NONBLOCK) == 0;
  if (restore_flags && ::fcntl(connected_fd, F_SETFL, original_flags | O_NONBLOCK) != 0) {
    return ExchangeStatus::IoError;
  }

  auto status = [&]() noexcept {
    const auto request_header = encode_length(static_cast<std::uint32_t>(request.size()));
    auto result = write_exact(connected_fd, request_header, absolute_deadline);
    if (result == ExchangeStatus::Ok) {
      result = write_exact(connected_fd, request, absolute_deadline);
    }
    if (result != ExchangeStatus::Ok) return result;

    std::array<std::uint8_t, 4> response_header{};
    result = read_exact(connected_fd, response_header, absolute_deadline);
    if (result != ExchangeStatus::Ok) return result;
    const std::uint32_t response_size = decode_length(response_header);
    if (response_size == 0 || response_size > kMaxFrameBytes) {
      return ExchangeStatus::InvalidResponse;
    }

    try {
      response.resize(response_size);
    } catch (...) {
      response.clear();
      return ExchangeStatus::IoError;
    }
    result = read_exact(connected_fd, response, absolute_deadline);
    if (result != ExchangeStatus::Ok) response.clear();
    return result;
  }();

  if (restore_flags && ::fcntl(connected_fd, F_SETFL, original_flags) != 0) {
    response.clear();
    return ExchangeStatus::IoError;
  }
  if (status != ExchangeStatus::Ok) response.clear();
  return status;
}

}  // namespace kargus::assess::framed_exchange
