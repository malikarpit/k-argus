#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace kargus::assess::framed_exchange {

inline constexpr std::size_t kMaxFrameBytes = 1U << 20;

enum class ExchangeStatus : std::uint8_t {
  Ok,
  InvalidRequest,
  TooLarge,
  Timeout,
  IoError,
  Truncated,
  InvalidResponse,
};

// Exchanges one non-empty, length-prefixed frame over an already-connected fd.
// The caller retains fd ownership and must not use the fd or any dup alias concurrently
// during this call; O_NONBLOCK is temporarily set and the original status flags are
// restored before return.
// The absolute deadline covers the whole exchange.
ExchangeStatus exchange(int connected_fd, std::span<const std::uint8_t> request,
                        std::chrono::steady_clock::time_point absolute_deadline,
                        std::vector<std::uint8_t>& response) noexcept;

}  // namespace kargus::assess::framed_exchange
