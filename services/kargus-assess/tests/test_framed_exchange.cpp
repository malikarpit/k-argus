#include "kargus/assess/framed_exchange.hpp"

#include <arpa/inet.h>
#include <array>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <iostream>
#include <utility>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <poll.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

using namespace std::chrono_literals;
using kargus::assess::framed_exchange::ExchangeStatus;
using kargus::assess::framed_exchange::exchange;
using kargus::assess::framed_exchange::kMaxFrameBytes;

class SocketPair {
 public:
  SocketPair() {
    int sockets[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
      throw std::runtime_error("socketpair failed");
    }
    first_ = sockets[0];
    second_ = sockets[1];
  }
  SocketPair(const SocketPair&) = delete;
  SocketPair& operator=(const SocketPair&) = delete;
  ~SocketPair() {
    if (first_ >= 0) ::close(first_);
    if (second_ >= 0) ::close(second_);
  }
  int first() const { return first_; }
  int second() const { return second_; }
  void close_second() {
    if (second_ >= 0) {
      ::close(second_);
      second_ = -1;
    }
  }

 private:
  int first_ = -1;
  int second_ = -1;
};

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

void write_all(int fd, std::span<const std::uint8_t> bytes) {
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const ssize_t written = ::send(fd, bytes.data() + offset, bytes.size() - offset, 0);
    if (written > 0) {
      offset += static_cast<std::size_t>(written);
    } else if (written < 0 && errno == EINTR) {
      continue;
    } else {
      throw std::runtime_error("peer write failed");
    }
  }
}

void read_all(int fd, std::span<std::uint8_t> bytes) {
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const ssize_t received = ::recv(fd, bytes.data() + offset, bytes.size() - offset, 0);
    if (received > 0) {
      offset += static_cast<std::size_t>(received);
    } else if (received < 0 && errno == EINTR) {
      continue;
    } else {
      throw std::runtime_error("peer read failed");
    }
  }
}

std::array<std::uint8_t, 4> frame_header(std::uint32_t length) {
  const std::uint32_t be = htonl(length);
  std::array<std::uint8_t, 4> result{};
  std::memcpy(result.data(), &be, result.size());
  return result;
}

void read_request(int fd, std::span<const std::uint8_t> expected) {
  std::array<std::uint8_t, 4> header{};
  read_all(fd, header);
  std::uint32_t be = 0;
  std::memcpy(&be, header.data(), header.size());
  const std::uint32_t length = ntohl(be);
  require(length == expected.size(), "request frame length mismatch");
  std::vector<std::uint8_t> body(length);
  read_all(fd, body);
  require(std::equal(body.begin(), body.end(), expected.begin(), expected.end()),
          "request body mismatch");
}

void send_response(int fd, std::span<const std::uint8_t> response) {
  const auto header = frame_header(static_cast<std::uint32_t>(response.size()));
  write_all(fd, header);
  write_all(fd, response);
}

void run_peer(std::thread& peer, std::exception_ptr& error,
              const std::function<void()>& body) {
  peer = std::thread([&error, body] {
    try {
      body();
    } catch (...) {
      error = std::current_exception();
    }
  });
}

void join_peer(std::thread& peer, std::exception_ptr& error) {
  if (peer.joinable()) peer.join();
  if (error) std::rethrow_exception(error);
}

void test_fragmented_header_and_body() {
  SocketPair sockets;
  const int original_flags = ::fcntl(sockets.first(), F_GETFL);
  require(original_flags >= 0, "F_GETFL before success failed");
  const std::vector<std::uint8_t> request{1, 2, 3};
  const std::vector<std::uint8_t> expected{9, 8, 7, 6, 5};
  std::exception_ptr peer_error;
  std::thread peer;
  run_peer(peer, peer_error, [&] {
    read_request(sockets.second(), request);
    const auto header = frame_header(static_cast<std::uint32_t>(expected.size()));
    for (const auto byte : header) {
      write_all(sockets.second(), std::span<const std::uint8_t>(&byte, 1));
      std::this_thread::sleep_for(3ms);
    }
    for (const auto byte : expected) {
      write_all(sockets.second(), std::span<const std::uint8_t>(&byte, 1));
      std::this_thread::sleep_for(3ms);
    }
  });
  std::vector<std::uint8_t> response;
  const auto status = exchange(sockets.first(), request,
                               std::chrono::steady_clock::now() + 2s, response);
  join_peer(peer, peer_error);
  require(status == ExchangeStatus::Ok, "fragmented response was not accepted");
  require(response == expected, "fragmented response body mismatch");
  require(::fcntl(sockets.first(), F_GETFL) == original_flags,
          "success did not restore original fd flags");
}

void test_preserves_preexisting_nonblocking_flag() {
  SocketPair sockets;
  const int original_flags = ::fcntl(sockets.first(), F_GETFL);
  require(original_flags >= 0, "F_GETFL before preexisting nonblocking test failed");
  require(::fcntl(sockets.first(), F_SETFL, original_flags | O_NONBLOCK) == 0,
          "setting initial O_NONBLOCK failed");
  const int expected_flags = ::fcntl(sockets.first(), F_GETFL);
  require(expected_flags >= 0, "F_GETFL after setting O_NONBLOCK failed");
  const std::vector<std::uint8_t> request{0x51};
  const std::vector<std::uint8_t> expected{0x61};
  std::exception_ptr peer_error;
  std::thread peer;
  run_peer(peer, peer_error, [&] {
    read_request(sockets.second(), request);
    send_response(sockets.second(), expected);
  });
  std::vector<std::uint8_t> response;
  const auto status = exchange(sockets.first(), request,
                               std::chrono::steady_clock::now() + 1s, response);
  join_peer(peer, peer_error);
  require(status == ExchangeStatus::Ok, "preexisting nonblocking exchange failed");
  require(response == expected, "preexisting nonblocking response mismatch");
  require(::fcntl(sockets.first(), F_GETFL) == expected_flags,
          "exchange changed preexisting O_NONBLOCK flags");
}

void test_large_request_short_writes() {
  SocketPair sockets;
  int send_buffer = 4096;
  require(::setsockopt(sockets.first(), SOL_SOCKET, SO_SNDBUF, &send_buffer,
                       sizeof(send_buffer)) == 0,
          "setsockopt SO_SNDBUF failed");
  std::vector<std::uint8_t> request(kMaxFrameBytes, 0x5a);
  const std::vector<std::uint8_t> response_body{0xa5};
  std::exception_ptr peer_error;
  std::thread peer;
  run_peer(peer, peer_error, [&] {
    read_request(sockets.second(), request);
    send_response(sockets.second(), response_body);
  });
  std::vector<std::uint8_t> response;
  const auto status = exchange(sockets.first(), request,
                               std::chrono::steady_clock::now() + 5s, response);
  join_peer(peer, peer_error);
  require(status == ExchangeStatus::Ok, "large request exchange failed");
  require(response == response_body, "large request response mismatch");
}

void test_request_write_uses_absolute_deadline() {
  SocketPair sockets;
  const int original_flags = ::fcntl(sockets.first(), F_GETFL);
  require(original_flags >= 0, "F_GETFL before timeout failed");
  int send_buffer = 4096;
  require(::setsockopt(sockets.first(), SOL_SOCKET, SO_SNDBUF, &send_buffer,
                       sizeof(send_buffer)) == 0,
          "setsockopt SO_SNDBUF failed");
  std::vector<std::uint8_t> request(kMaxFrameBytes, 0x6b);
  std::exception_ptr peer_error;
  std::thread peer;
  run_peer(peer, peer_error, [&] { std::this_thread::sleep_for(280ms); });
  std::vector<std::uint8_t> response{0xaa};
  const auto start = std::chrono::steady_clock::now();
  const auto status = exchange(sockets.first(), request, start + 120ms, response);
  const auto elapsed = std::chrono::steady_clock::now() - start;
  join_peer(peer, peer_error);
  require(status == ExchangeStatus::Timeout, "blocked request did not hit deadline");
  require(elapsed < 240ms, "blocked request exceeded absolute deadline excessively");
  require(response.empty(), "request timeout left usable output");
  require(::fcntl(sockets.first(), F_GETFL) == original_flags,
          "timeout did not restore original fd flags");
}

volatile std::sig_atomic_t signal_count = 0;
extern "C" void interrupt_handler(int) { signal_count = signal_count + 1; }

void test_eintr_during_wait() {
  struct sigaction action {};
  struct sigaction old_action {};
  action.sa_handler = interrupt_handler;
  sigemptyset(&action.sa_mask);
  action.sa_flags = 0;
  require(::sigaction(SIGUSR1, &action, &old_action) == 0, "sigaction install failed");
  SocketPair sockets;
  const std::vector<std::uint8_t> request{0x11};
  const std::vector<std::uint8_t> expected{0x22};
  std::atomic<bool> request_received{false};
  std::exception_ptr peer_error;
  std::thread peer;
  run_peer(peer, peer_error, [&] {
    read_request(sockets.second(), request);
    request_received.store(true, std::memory_order_release);
    std::this_thread::sleep_for(180ms);
    send_response(sockets.second(), expected);
  });
  std::vector<std::uint8_t> response;
  ExchangeStatus status = ExchangeStatus::IoError;
  std::thread client([&] {
    status = exchange(sockets.first(), request,
                      std::chrono::steady_clock::now() + 2s, response);
  });
  const auto synchronization_deadline = std::chrono::steady_clock::now() + 1s;
  while (!request_received.load(std::memory_order_acquire) &&
         std::chrono::steady_clock::now() < synchronization_deadline) {
    std::this_thread::sleep_for(1ms);
  }
  require(request_received.load(std::memory_order_acquire),
          "peer did not receive request before EINTR injection");
  std::this_thread::sleep_for(20ms);
  require(::pthread_kill(client.native_handle(), SIGUSR1) == 0, "pthread_kill failed");
  client.join();
  join_peer(peer, peer_error);
  ::sigaction(SIGUSR1, &old_action, nullptr);
  require(signal_count > 0, "test signal handler did not run");
  require(status == ExchangeStatus::Ok, "exchange failed after interrupted wait");
  require(response == expected, "EINTR response mismatch");
}

void test_sigpipe_is_suppressed_without_global_handler_change() {
  struct sigaction action {};
  struct sigaction old_action {};
  action.sa_handler = interrupt_handler;
  sigemptyset(&action.sa_mask);
  action.sa_flags = 0;
  signal_count = 0;
  require(::sigaction(SIGPIPE, &action, &old_action) == 0,
          "SIGPIPE test handler install failed");
  SocketPair sockets;
  sockets.close_second();
  const std::vector<std::uint8_t> request{0x71};
  std::vector<std::uint8_t> response{0xaa};
  const auto status = exchange(sockets.first(), request,
                               std::chrono::steady_clock::now() + 1s, response);
  struct sigaction observed {};
  const int inspect_result = ::sigaction(SIGPIPE, nullptr, &observed);
  ::sigaction(SIGPIPE, &old_action, nullptr);
  require(inspect_result == 0, "SIGPIPE handler inspection failed");
  require(observed.sa_handler == interrupt_handler,
          "helper changed process-wide SIGPIPE handler");
  require(signal_count == 0, "closed-peer send raised SIGPIPE");
  require(status == ExchangeStatus::IoError, "closed-peer send was not reported as I/O error");
  require(response.empty(), "closed-peer send left usable output");
}

void test_truncated_and_closed_response() {
  {
    SocketPair sockets;
    const int original_flags = ::fcntl(sockets.first(), F_GETFL);
    require(original_flags >= 0, "F_GETFL before truncated response failed");
    const std::vector<std::uint8_t> request{0};
    std::exception_ptr peer_error;
    std::thread peer;
    run_peer(peer, peer_error, [&] {
      read_request(sockets.second(), request);
      const std::array<std::uint8_t, 2> partial_header{0, 0};
      write_all(sockets.second(), partial_header);
      ::shutdown(sockets.second(), SHUT_RDWR);
    });
    std::vector<std::uint8_t> response{0xaa};
    const auto status = exchange(sockets.first(), request,
                                 std::chrono::steady_clock::now() + 1s, response);
    join_peer(peer, peer_error);
    require(status == ExchangeStatus::Truncated, "partial response header was not truncated");
    require(response.empty(), "partial header left usable output");
    require(::fcntl(sockets.first(), F_GETFL) == original_flags,
            "truncated response did not restore original fd flags");
  }
  {
    SocketPair sockets;
    const std::vector<std::uint8_t> request{1};
    std::exception_ptr peer_error;
    std::thread peer;
    run_peer(peer, peer_error, [&] {
      read_request(sockets.second(), request);
      const auto header = frame_header(3);
      write_all(sockets.second(), header);
      const std::array<std::uint8_t, 1> partial{7};
      write_all(sockets.second(), partial);
      ::shutdown(sockets.second(), SHUT_RDWR);
    });
    std::vector<std::uint8_t> response{0xaa};
    const auto status = exchange(sockets.first(), request,
                                 std::chrono::steady_clock::now() + 1s, response);
    join_peer(peer, peer_error);
    require(status == ExchangeStatus::Truncated, "partial response was not truncated");
    require(response.empty(), "truncated response left usable output");
  }
  {
    SocketPair sockets;
    const std::vector<std::uint8_t> request{2};
    std::exception_ptr peer_error;
    std::thread peer;
    run_peer(peer, peer_error, [&] {
      read_request(sockets.second(), request);
      ::shutdown(sockets.second(), SHUT_RDWR);
    });
    std::vector<std::uint8_t> response{0xaa};
    const auto status = exchange(sockets.first(), request,
                                 std::chrono::steady_clock::now() + 1s, response);
    join_peer(peer, peer_error);
    require(status == ExchangeStatus::Truncated, "closed response was not truncated");
    require(response.empty(), "closed response left usable output");
  }
}

void test_absolute_deadline_under_trickle() {
  SocketPair sockets;
  const std::vector<std::uint8_t> request{3};
  std::exception_ptr peer_error;
  std::thread peer;
  run_peer(peer, peer_error, [&] {
    read_request(sockets.second(), request);
    const auto header = frame_header(4);
    write_all(sockets.second(), header);
    for (std::uint8_t byte : {1, 2, 3, 4}) {
      std::this_thread::sleep_for(90ms);
      write_all(sockets.second(), std::span<const std::uint8_t>(&byte, 1));
    }
  });
  std::vector<std::uint8_t> response{0xaa};
  const auto start = std::chrono::steady_clock::now();
  const auto status = exchange(sockets.first(), request, start + 260ms, response);
  const auto elapsed = std::chrono::steady_clock::now() - start;
  join_peer(peer, peer_error);
  require(status == ExchangeStatus::Timeout, "trickle response did not hit shared deadline");
  require(elapsed < 650ms, "trickle response exceeded absolute deadline excessively");
  require(response.empty(), "timeout left usable output");
}

void test_invalid_lengths_and_requests_send_nothing() {
  for (const std::uint32_t length : {0U, static_cast<std::uint32_t>(kMaxFrameBytes + 1)}) {
    SocketPair sockets;
    const int original_flags = ::fcntl(sockets.first(), F_GETFL);
    require(original_flags >= 0, "F_GETFL before malformed response failed");
    const std::vector<std::uint8_t> request{4};
    std::exception_ptr peer_error;
    std::thread peer;
    run_peer(peer, peer_error, [&] {
      read_request(sockets.second(), request);
      const auto header = frame_header(length);
      write_all(sockets.second(), header);
    });
    std::vector<std::uint8_t> response{0xaa};
    const auto status = exchange(sockets.first(), request,
                                 std::chrono::steady_clock::now() + 1s, response);
    join_peer(peer, peer_error);
    require(status == ExchangeStatus::InvalidResponse,
            "invalid response length was not rejected");
    require(response.empty(), "invalid response length left output");
    require(::fcntl(sockets.first(), F_GETFL) == original_flags,
            "malformed response did not restore original fd flags");
  }

  {
    SocketPair sockets;
    std::vector<std::uint8_t> response{0xaa};
    const std::span<const std::uint8_t> empty;
    const auto status = exchange(sockets.first(), empty,
                                 std::chrono::steady_clock::now() + 1s, response);
    require(status == ExchangeStatus::InvalidRequest, "empty request was not rejected");
    require(response.empty(), "empty request left output");
    std::uint8_t byte = 0;
    require(::recv(sockets.second(), &byte, sizeof(byte), MSG_DONTWAIT) < 0 &&
                (errno == EAGAIN || errno == EWOULDBLOCK),
            "empty request wrote bytes");
  }

  {
    SocketPair sockets;
    std::vector<std::uint8_t> oversized(kMaxFrameBytes + 1, 0x44);
    std::vector<std::uint8_t> response{0xaa};
    const auto status = exchange(sockets.first(), oversized,
                                 std::chrono::steady_clock::now() + 1s, response);
    require(status == ExchangeStatus::TooLarge, "oversized request was not rejected");
    require(response.empty(), "oversized request left output");
    std::uint8_t byte = 0;
    require(::recv(sockets.second(), &byte, sizeof(byte), MSG_DONTWAIT) < 0 &&
                (errno == EAGAIN || errno == EWOULDBLOCK),
            "oversized request wrote bytes");
  }
}

void test_one_request_frame_only() {
  SocketPair sockets;
  const std::vector<std::uint8_t> request{0x31, 0x32};
  const std::vector<std::uint8_t> expected{0x41};
  std::exception_ptr peer_error;
  std::thread peer;
  run_peer(peer, peer_error, [&] {
    read_request(sockets.second(), request);
    std::this_thread::sleep_for(30ms);
    std::uint8_t extra = 0;
    const ssize_t count = ::recv(sockets.second(), &extra, sizeof(extra), MSG_DONTWAIT);
    require(count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK),
            "more than one request frame was sent");
    send_response(sockets.second(), expected);
  });
  std::vector<std::uint8_t> response;
  const auto status = exchange(sockets.first(), request,
                               std::chrono::steady_clock::now() + 1s, response);
  join_peer(peer, peer_error);
  require(status == ExchangeStatus::Ok, "single request exchange failed");
}

}  // namespace

int main() {
  const std::array<std::pair<const char*, void (*)()>, 10> tests{{
      {"fragmented_header_and_body", test_fragmented_header_and_body},
      {"preserves_preexisting_nonblocking_flag", test_preserves_preexisting_nonblocking_flag},
      {"large_request_short_writes", test_large_request_short_writes},
      {"request_write_uses_absolute_deadline", test_request_write_uses_absolute_deadline},
      {"eintr_during_wait", test_eintr_during_wait},
      {"sigpipe_is_suppressed_without_global_handler_change",
       test_sigpipe_is_suppressed_without_global_handler_change},
      {"truncated_and_closed_response", test_truncated_and_closed_response},
      {"absolute_deadline_under_trickle", test_absolute_deadline_under_trickle},
      {"invalid_lengths_and_requests_send_nothing", test_invalid_lengths_and_requests_send_nothing},
      {"one_request_frame_only", test_one_request_frame_only},
  }};
  std::size_t passed = 0;
  for (const auto& [name, test] : tests) {
    try {
      std::cout << "RUN " << name << std::endl;
      test();
      ++passed;
      std::cout << "PASS " << name << '\n';
    } catch (const std::exception& error) {
      std::cerr << "FAIL " << name << ": " << error.what() << '\n';
      return 1;
    }
  }
  std::cout << "PASS " << passed << " framed exchange cases\n";
  return 0;
}
