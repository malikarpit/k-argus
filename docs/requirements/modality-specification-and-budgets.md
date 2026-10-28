# K-ARGUS Modality Specification & Collection Budget Allocation

**Classification & Status:** 🔒 **PROPRIETARY & CONFIDENTIAL** — Canonical Technical Contract (`v1.0.0-C05-B01`).  
**Phase & Roadmap Alignment:** `C05 — Add observation modalities as complete slices` (`C05-B01`).  
**Controlling Architecture Decision Records:** `ADR-0003`, `ADR-0004`, `ADR-0006`, `ADR-0010`, `ADR-0015`, `ADR-0017`, `ADR-0025`.  
**Invariants Bound:** `INV-E01`, `INV-E03`, `INV-E07`, `P6.7`, `P6.8`, `ADR-0017`, `ADR-0020`.

---

## 1. Executive Summary & Core Doctrine

The primary objective of Phase C05 is to extend K-ARGUS kernel telemetry beyond binary execution (`bprm_check_security`) into complete, typed vertical slices for:
1. **Network Socket Connect** (`socket_connect`, `KARGUS_EVENT_CONNECT`).
2. **Filesystem Access** (`file_open`, `KARGUS_EVENT_FILE`).
3. **Task Lifecycle & Privilege Transitions** (`sched_process_fork`, `sched_process_exit`, `bprm_committed_creds`, `KARGUS_EVENT_LIFECYCLE`).

### 1.1 Non-Compensatory Engineering Mandates
To prevent telemetry explosion, memory denial-of-service, and false-positive security claims:
1. **Never conflate observation with consequence:** A `socket_connect` event is an observation of a syscall attempt; it does **NOT** prove network packet egress, remote reachability, TCP 3-way handshake completion, or application-level transfer.
2. **Never claim `file_open` covers all file mutations:** `file_open` intercepts the opening of a file descriptor. It does **NOT** observe subsequent writes on pre-existing open file descriptors, inherited descriptors, or memory-mapped writes (`mmap`/`msync`).
3. **Volume plan precedes capture expansion:** High-frequency modalities (especially `file_open`) can exceed 100,000 events/second during package installation or compilation. An explicit collection budget, ring buffer partition, and in-kernel fast-path filter are mandatory prerequisites before enabling capture.
4. **Old-reader backward compatibility:** In accordance with `ADR-0004`, an old reader (e.g. an un-upgraded Zone 2 analytical engine expecting only execution events) must safely reject or skip new modalities without crashing, panicking, or corrupting its causal graph.
5. **Disabled by default until complete slice delivery:** In accordance with the roadmap dependency rule, new modalities remain disabled at the producer/broker until complete end-to-end reader support exists (delivered in `C05-B02` for connect, `C05-B03` for file, and `C05-B04` for lifecycle).

---

## 2. Modality Specifications, Raw ABI & Sensor Bindings

### 2.1 Modality 1: Outbound Socket Connect (`KARGUS_EVENT_CONNECT`)

- **Event Type Code:** `KARGUS_EVENT_CONNECT = 2`
- **Syscall Hook / Sensor:** Linux Security Module (LSM) hook `lsm/socket_connect` (`security_socket_connect(struct socket *sock, struct sockaddr *address, int addrlen)`).
- **Rationale for Hook Selection:** LSM `socket_connect` executes inside the kernel after `sockaddr` pointer validation, eliminating user-pointer TOCTOU race conditions present in raw `sys_enter_connect` tracepoints.
- **Raw Payload Structure:** `struct kargus_connect_payload_raw` (512 bytes, natural 8-byte alignment, resides within `struct kargus_event_record.payload` at offset 128):
  ```c
  struct kargus_connect_payload_raw {
      unsigned short family;         /* 2 bytes: Address family (AF_INET=2, AF_INET6=10, AF_UNIX=1) */
      unsigned short dport;          /* 2 bytes: Destination port in host byte order (uint16_t) */
      unsigned int addrlen;          /* 4 bytes: Length of raw sockaddr passed to connect(2) */
      unsigned int connect_flags;    /* 4 bytes: KARGUS_CONNECT_FLAG_* */
      unsigned int protocol;         /* 4 bytes: IP protocol (IPPROTO_TCP=6, IPPROTO_UDP=17) */
      unsigned char dst_ip[16];      /* 16 bytes: IPv4 (first 4 bytes) or IPv6 (16 bytes) */
      char unix_path[108];           /* 108 bytes: UNIX domain socket path if AF_UNIX */
      unsigned char _reserved[372];  /* 372 bytes: Padding to exact 512 bytes */
  } __attribute__((aligned(8)));
  ```
- **Modality Flags:**
  - `KARGUS_CONNECT_FLAG_TRUNCATED (1 << 0)`: Raw `sockaddr` length was shorter than address family requirement.
  - `KARGUS_CONNECT_FLAG_NON_IP (1 << 1)`: Non-IPv4/IPv6 family (e.g., `AF_UNIX`, `AF_NETLINK`).
  - `KARGUS_CONNECT_FLAG_UNSPEC (1 << 2)`: `AF_UNSPEC` (used to disconnect UDP sockets).
  - `KARGUS_CONNECT_FLAG_ZERO_ENDPOINT (1 << 3)`: Target IP is `0.0.0.0` or `::` or port is 0.
- **Documented Blind Spots & Non-Observables:**
  1. *Connection State:* Does not observe TCP handshake outcome (ACK/RST, timeout, connection refused).
  2. *Connectionless Traffic:* Does not observe `sendto(2)` / `sendmsg(2)` on unconnected UDP sockets.
  3. *Inbound Traffic:* Does not observe incoming connections accepted via `accept(2)` / `accept4(2)`.
  4. *Descriptor Passing:* Does not observe established sockets passed across process boundaries via UNIX domain socket `SCM_RIGHTS` or child process inheritance.
  5. *Zero Endpoints:* Connects to `0.0.0.0:0` or `127.0.0.1:0` must never be classified as external C2 or exfiltration.
  6. *Payload Inspection:* No packet payload or application TLS plaintext is inspected.

---

### 2.2 Modality 2: Filesystem Access (`KARGUS_EVENT_FILE`)

- **Event Type Code:** `KARGUS_EVENT_FILE = 3`
- **Syscall Hook / Sensor:** LSM hook `lsm/file_open` (`security_file_open(struct file *file)`).
- **Rationale for Hook Selection:** LSM `file_open` provides access to the fully resolved `struct path` (`dentry` + `vfsmount`) and sanitized `file->f_flags`, avoiding path-string reconstruction vulnerabilities.
- **Raw Payload Structure:** `struct kargus_file_payload_raw` (512 bytes, natural 8-byte alignment, offset 128):
  ```c
  struct kargus_file_payload_raw {
      unsigned int open_flags;       /* 4 bytes: Kernel file->f_flags (O_RDONLY, O_WRONLY, O_CREAT, etc.) */
      unsigned int mode;             /* 4 bytes: File mode / permissions */
      unsigned int file_flags;       /* 4 bytes: KARGUS_FILE_FLAG_* */
      unsigned int path_len;         /* 4 bytes: Length of null-terminated path in path buffer */
      unsigned long long inode;      /* 8 bytes: Target file inode number */
      unsigned long long dev;        /* 8 bytes: Target file device ID */
      unsigned char _reserved[16];   /* 16 bytes: Header padding to 48 bytes */
      char path[464];                /* 464 bytes: Null-terminated resolved file path */
  } __attribute__((aligned(8)));
  ```
- **Modality Flags:**
  - `KARGUS_FILE_FLAG_PATH_TRUNCATED (1 << 0)`: Path exceeded 464-byte buffer; tail was truncated.
  - `KARGUS_FILE_FLAG_DELETED (1 << 1)`: File was unlinked prior to open (`(deleted)` dentry).
  - `KARGUS_FILE_FLAG_ANONYMOUS (1 << 2)`: Anonymous inode (pipe, socketpair, `memfd_create`).
  - `KARGUS_FILE_FLAG_DIRECTORY (1 << 3)`: Target opened is a directory (`O_DIRECTORY`).
  - `KARGUS_FILE_FLAG_WRITE_INTENT (1 << 4)`: Opened with `O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND`.
- **Documented Blind Spots & Non-Observables:**
  1. *Subsequent Write Isolation:* `file_open` observes intent at descriptor creation; it does **NOT** observe individual `write(2)`, `pwrite(2)`, `writev(2)`, or `sendfile(2)` operations.
  2. *Inherited & Long-Lived FDs:* Daemons with open file descriptors (e.g. system loggers, database workers) perform writes without re-triggering `file_open`.
  3. *Memory-Mapped Mutation:* Memory mappings (`mmap(2)` with `PROT_WRITE` and `MAP_SHARED`) mutate filesystem bytes through page faults and `msync(2)` without invoking `file_open`.
  4. *Filesystem Metadata Operations:* `rename(2)`, `unlink(2)`, `link(2)`, `truncate(2)`, `chmod(2)`, `chown(2)` do not invoke `file_open`.
  5. *Path Aliasing & Mount Namespace Shadows:* A path string without `inode` + `dev` + `mnt_ns_id` is ambiguous. All file evidence must bind the canonical tuple $\langle \text{mnt\_ns\_id}, \text{dev}, \text{inode} \rangle$.

---

### 2.3 Modality 3: Task Lifecycle & Privilege Transitions (`KARGUS_EVENT_LIFECYCLE`)

- **Event Type Code:** `KARGUS_EVENT_LIFECYCLE = 4`
- **Sensors:**
  - `KARGUS_LIFECYCLE_FORK = 1`: `sched_process_fork` tracepoint (captures parent $\to$ child lineage birth).
  - `KARGUS_LIFECYCLE_EXIT = 2`: `sched_process_exit` tracepoint (captures task death and exit status).
  - `KARGUS_LIFECYCLE_CRED = 3`: `bprm_committed_creds` / `security_task_fix_setuid` (captures UID/GID privilege escalation).
- **Raw Payload Structure:** `struct kargus_lifecycle_payload_raw` (512 bytes, natural 8-byte alignment, offset 128):
  ```c
  struct kargus_lifecycle_payload_raw {
      unsigned int lifecycle_subtype;          /* 4 bytes: KARGUS_LIFECYCLE_* (FORK=1, EXIT=2, CRED=3) */
      unsigned int child_pid;                  /* 4 bytes: Target/child host PID */
      unsigned int exit_code;                  /* 4 bytes: Process exit code / termination signal */
      unsigned int new_uid;                    /* 4 bytes: New effective UID on cred transition */
      unsigned int new_gid;                    /* 4 bytes: New effective GID on cred transition */
      unsigned int _pad;                       /* 4 bytes: Padding for 8-byte alignment */
      struct kargus_process_anchor_raw child_anchor; /* 56 bytes: Child canonical 5-tuple anchor */
      unsigned char _reserved[432];            /* 432 bytes: Padding to exact 512 bytes */
  } __attribute__((aligned(8)));
  ```
- **Documented Blind Spots & Non-Observables:**
  1. *Threads within Thread Groups:* Lightweight thread creation (`clone` with `CLONE_THREAD`) shares PID/tgid and is excluded to protect volume budgets.
  2. *Asynchronous Unobserved Termination:* Hard power cuts, VM resets, or kernel panics do not emit clean `sched_process_exit` telemetry.
  3. *PID Reuse Window:* Rapid PID reuse before garbage collection requires generational monotonic epoch verification (`pidfd_birth_nsec`).

---

## 3. Collection Budget Allocation & Volume Plan

### 3.1 Datapath Memory & Buffer Partitioning
The in-kernel unified lock-free ring buffer is sized at **4 MB** (`KARGUS_RINGBUF_SIZE = 4,194,304` bytes).  
Each event record has a fixed, cache-line aligned footprint of **640 bytes** (10 $\times$ 64-byte cache lines).  
The maximum queue capacity is:
$$C_{\text{ringbuf}} = \left\lfloor \frac{4{,}194{,}304}{640} \right\rfloor = 6{,}553 \text{ records}$$

To ensure high-frequency modalities cannot starve execution security telemetry, the 6,553 event slots are budgeted across modalities:

| Modality | Event Type | Target Hook | Slot Budget | Byte Budget | Nominal Rate | Peak Burst Budget |
|---|---|---|---|---|---|---|
| **Binary Exec** | `EXEC` (1) | `bprm_check_security` | 1,000 slots | 640 KB (15.2%) | 50 / s | 1,000 / s |
| **Socket Connect** | `CONNECT` (2) | `socket_connect` | 2,500 slots | 1.60 MB (38.1%) | 1,000 / s | 10,000 / s |
| **File Access** | `FILE` (3) | `file_open` | 2,500 slots | 1.60 MB (38.1%) | 2,000 / s | 15,000 / s |
| **Task Lifecycle** | `LIFECYCLE` (4) | `sched_process_*` | 553 slots | 354 KB (8.4%) | 200 / s | 2,000 / s |
| **Total** | — | — | **6,553 slots** | **4.00 MB (100%)** | — | — |

### 3.2 Volume Plan for File-Open Filtering
Without filtering, compilation and package installation produce $\ge 100{,}000$ opens/sec, exhausting the 4 MB ring buffer in $<40\text{ ms}$.  
The K-ARGUS volume plan enforces:
1. **Default Read-Only Suppression on Trusted Mounts:** Opens with `O_RDONLY` (and neither `O_CREAT` nor `O_TRUNC`) targeting system paths (`/usr`, `/lib`, `/lib64`, `/etc`) are dropped in the BPF hook unless the cgroup is enrolled in High-Assurance Audit Mode.
2. **Mandatory Write-Intent Capture:** All opens with `O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND` are captured unconditionally.
3. **Drop Accounting Invariant:** When drop occurs under burst saturation, the per-CPU drop counter (`kargus_drop_stats.total_drops`) is atomically updated without taking cross-core locks.

---

## 4. Protobuf Wire Contracts & Old-Reader Behavior

### 4.1 Wire Schema Layout (`proto/kargus/v1/observation.proto`)
```protobuf
syntax = "proto3";
package kargus.v1;

enum SyscallType {
  SYSCALL_TYPE_UNSPECIFIED = 0;
  SYSCALL_TYPE_BPRM_EXEC = 1;
  SYSCALL_TYPE_SOCKET_CONNECT = 2;
  SYSCALL_TYPE_FILE_OPEN = 3;
  SYSCALL_TYPE_PROCESS_LIFECYCLE = 4;
}

message ObservationEvent {
  string event_id = 1;
  TemporalCoordinate temporal = 2;
  SyscallType syscall_type = 3;
  uint64 kernel_sequence = 4;
  oneof payload {
    ProcessExecutionEvent exec = 5;
    SocketConnectEvent connect = 6;
    FileOpenEvent file = 7;
    ProcessLifecycleEvent lifecycle = 8;
  }
}
```

### 4.2 Old-Reader Compatibility Guarantees
In accordance with `ADR-0004` and forward-compatibility rules:
1. **Unrecognized Tag Skipping:** Old Zone 2 consumers encountering tags 6 (`connect`), 7 (`file`), 8 (`lifecycle`), or higher skip the length-delimited wire slice via `skip_field` without allocation or parsing failure.
2. **Deterministic Rejection Without Crash:** The exec-only analytical engine returns `std::nullopt` for envelopes containing only non-exec payloads, logging an epistemic security warning (`[SECURITY_WARN] Unknown payload type or unhandled exec payload`) and continuing its event loop.
3. **Envelope Ceiling Requirement (`REQ-PROTO-001`):** Every serialized message conforms strictly to the $64\text{ KB}$ maximum wire frame ceiling.

---

## 5. Workload & Compatibility Fixture Catalog

The test suite in `contracts/fixtures/modality_compatibility_catalog.json` covers 14 distinct scenarios:

| ID | Scenario | Modality | Input Condition | Expected Normalizer / Decoder Outcome |
|---|---|---|---|---|
| `MOD-01` | `connect_ipv4_valid` | `CONNECT` | AF_INET, 127.0.0.1:8080, TCP | Valid `SocketConnectEvent`, `remote_ip="127.0.0.1"`, `remote_port=8080` |
| `MOD-02` | `connect_ipv6_valid` | `CONNECT` | AF_INET6, ::1:443, TCP | Valid `SocketConnectEvent`, `remote_ip="::1"`, `remote_port=443` |
| `MOD-03` | `connect_unix_socket` | `CONNECT` | AF_UNIX, `/run/kargus/ipc.sock` | Valid `SocketConnectEvent`, `family=1`, `unix_path="/run/kargus/ipc.sock"` |
| `MOD-04` | `connect_short_sockaddr` | `CONNECT` | `addrlen = 4` (< `sizeof(sockaddr_in)`) | Sets `KARGUS_CONNECT_FLAG_TRUNCATED`, fails closed on IP extraction |
| `MOD-05` | `connect_non_ip` | `CONNECT` | AF_NETLINK (`family=16`) | Sets `KARGUS_CONNECT_FLAG_NON_IP`, `remote_ip="<non-ip>"` |
| `MOD-06` | `connect_zero_endpoint` | `CONNECT` | `0.0.0.0:0`, flag `ZERO_ENDPOINT` | Sets `KARGUS_CONNECT_FLAG_ZERO_ENDPOINT`, `is_zero_endpoint()=true` |
| `MOD-07` | `file_open_readonly` | `FILE` | `/etc/passwd`, `O_RDONLY` | `open_flags=0`, `is_write_intent()=false` |
| `MOD-08` | `file_open_write_trunc` | `FILE` | `/var/log/app.log`, `O_WRONLY\|O_CREAT\|O_TRUNC` | `open_flags=0o1001`, `is_write_intent()=true` |
| `MOD-09` | `file_open_truncated_path` | `FILE` | Path $> 464$ bytes | Sets `KARGUS_FILE_FLAG_PATH_TRUNCATED`, bounded path length |
| `MOD-10` | `file_open_deleted` | `FILE` | `/tmp/test.sock (deleted)` | Sets `KARGUS_FILE_FLAG_DELETED`, `is_deleted()=true` |
| `MOD-11` | `file_open_unobserved_write` | `FILE` | Pre-held FD write (blind spot) | Documents non-observability: `file_open` does not capture held FD writes |
| `MOD-12` | `lifecycle_fork` | `LIFECYCLE` | Parent PID 1000 $\to$ Child PID 2000 | `lifecycle_subtype=1`, binds `child_anchor.host_pid=2000` |
| `MOD-13` | `lifecycle_exit` | `LIFECYCLE` | Process exit with code 0 | `lifecycle_subtype=2`, `exit_code=0` |
| `MOD-14` | `unknown_modality_type` | `UNKNOWN` | `event_type = 99` | Normalizer yields `SyscallType::Unspecified`, old reader safely rejects |

---

## 6. Verification Oracle & Gate C05 Mapping

The test harness [`testbed/scripts/test_c05_b01_modality_contracts.py`](file:///Users/arpit/projects/k-mesh/testbed/scripts/test_c05_b01_modality_contracts.py) independently evaluates:
1. Exact struct size and field offset parity across C and Rust ABIs.
2. All 14 fixture catalog scenarios with expected outcomes.
3. Old-reader backward compatibility (zero crashes under novel modality injection).
4. Volume budgets and drop accounting limits.
5. Strict adherence to non-compensatory blind-spot documentation.
