# Solution Document: Zone 2 UDS Peer Authentication & DoS Hardening

**Problem Statement:**  
In [`services/kargus-assess/src/ipc_server.cpp`](file:///Users/arpit/projects/k-mesh/services/kargus-assess/src/ipc_server.cpp), the `UdsStreamListener` manages local IPC on `/run/kargus/assess.sock`. Two significant vulnerabilities were identified during the security audit:
1. **Missing Peer Credential Validation:** When a client connects via `::accept()`, the server performs no identity or UID checks, accepting data from any local process with filesystem access to the socket file.
2. **Single-Client Disconnect Denial-of-Service:** If a second connection arrives while a client is already active, `ipc_server.cpp` unconditionally executes `::close(client_fd_)`, allowing an unprivileged local attacker to continuously disconnect `kargus-obs` and blind Zone 2 from observing kernel events.

---

## 1. Deep Research & Threat Mechanics

### 1.1 Local Privilege & Telemetry Poisoning Threat Model
In the K-ARGUS zero-trust architecture (ADR-0007), each daemon runs in a dedicated trust zone with dropped Linux capabilities and isolated UIDs:
- **Zone 1 (`kargus-obs`):** Minimal privilege ingestion daemon (`CAP_BPF` / `CAP_NET_ADMIN`, UID 10001).
- **Zone 2 (`kargus-assess`):** Zero privilege analytical daemon (`nobody`, UID 65534).

Because Unix Domain Sockets pass through the kernel VFS layer, the operating system kernel maintains the authentic process credentials of both endpoints. 
- On Linux, the kernel provides `SO_PEERCRED` on `SOL_SOCKET`, populating `struct ucred { pid_t pid; uid_t uid; gid_t gid; }`. This credential retrieval is handled atomically inside the Linux kernel and cannot be spoofed by userspace processes.
- On POSIX / macOS systems, `getpeereid(int fd, uid_t *euid, gid_t *egid)` performs the equivalent authenticated query.

### 1.2 Disconnect Race & DoS Analysis
In the original implementation:
```cpp
int new_fd = ::accept(server_fd_, nullptr, nullptr);
if (new_fd >= 0) {
    if (client_fd_ >= 0) ::close(client_fd_); // <-- VULNERABILITY
    client_fd_ = new_fd;
    ...
```
Because the server unblocks on `POLLIN` and replaces `client_fd_`, an attacker on the host who executes:
```bash
while true; do nc -U /run/kargus/assess.sock & sleep 0.05; done
```
will cause `client_fd_` to be dropped repeatedly. `kargus-obs` receives `EPIPE` or `ECONNRESET`, disrupting telemetry delivery.

---

## 2. Technical Solution Specification

### 2.1 Peer Credential Authentication Helper
Implement `bool authenticate_peer(int fd, std::optional<uid_t> allowed_uid)`:
1. On Linux:
   - Call `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &ucred, &len)`.
   - If `allowed_uid` is specified, assert `ucred.uid == *allowed_uid` or `ucred.uid == 0` (root).
   - If no specific `allowed_uid` is specified, verify `ucred.uid == ::geteuid()` or `ucred.uid == 0`.
2. On macOS/BSD:
   - Call `getpeereid(fd, &euid, &egid)`.
   - Verify against `allowed_uid` or current `geteuid()` / root.
3. If verification fails, immediately log a security warning and `::close(fd)`.

### 2.2 Rejection of Unauthorized or Surplus Concurrent Connections
When a new connection arrives:
1. First verify peer credentials.
2. If `client_fd_ >= 0`:
   - Check if the existing `client_fd_` is still alive and responsive.
   - If the active client is valid, **reject the new connection immediately** (`::close(new_fd)`) and log a rate-limited notice.
   - Do **NOT** terminate the existing active broker connection.

---

## 3. Implementation Plan & Verification Target
1. Modify [`services/kargus-assess/include/kargus/assess/ipc_server.hpp`](file:///Users/arpit/projects/k-mesh/services/kargus-assess/include/kargus/assess/ipc_server.hpp) to add `allowed_uid_` configuration and getter/setter.
2. Update [`services/kargus-assess/src/ipc_server.cpp`](file:///Users/arpit/projects/k-mesh/services/kargus-assess/src/ipc_server.cpp) with credential verification and DoS-resistant connection admission.
3. Add a unit test verifying unauthorized UIDs are rejected and active connections are preserved.
4. Execute `make test-cpp` on host and within `kargus-vm` to verify zero regression.
