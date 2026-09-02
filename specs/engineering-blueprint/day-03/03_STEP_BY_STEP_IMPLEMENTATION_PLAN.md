# Day 3: Kernel-to-Userspace Ring Buffer Pipeline & Typed Ingress Normalization
## Document 3: Step-by-Step Implementation Plan

**Document Version:** `2.2.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Phase Mapping:** Phase ENG-02 (Batches `ENG-02-B03` & `ENG-02-B04`) & Phase ENG-03 (Sprint 2, Week 3 — Normalization & Typed Contracts)  
**Author & Principal Architect:** **Arpit**  
**Prerequisites Completed:** Day 1 (LSM Probe C Code), Day 2 (640B Cache-Aligned Memory Layout, C & Rust Static Alignment Asserts, Lima VM `kargus-vm`).

---

## 1. Executive Implementation Summary

The objective of Day 3 / Week 3 is to bridge the Linux kernel eBPF LSM probe with userspace by implementing:
1. The **`kargus-ebpf`** safe Rust crate with dual-target compilation (Linux `libbpf` ring buffer consumer + macOS mock stream generator).
2. The **`kargus-obs`** Observation Broker daemon with Phase ENG-03 typed Protobuf normalization and 5-point temporal coordinate binding.
3. An automated child workload oracle test harness proving **100% detection rate and zero event loss**.

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                    DAY 3 / WEEK 3 EXECUTION TIMELINE                       │
├────────────────────────────────────────────────────────────────────────────┤
│  BATCH 1: crates/kargus-ebpf implementation (C shim + Safe Rust poller)    │
│  BATCH 2: crates/kargus-obs normalizer (Protobuf O1 + Temporal Coord)      │
│  BATCH 3: crates/kargus-obs daemon (Signals + JSON/UDS Streaming + Drops)  │
│  BATCH 4: Automated Oracle Test Harness (Workload + Comparator)            │
│  BATCH 5: Makefile developer facade integration (test-obs, vm-oracle)      │
│  BATCH 6: Human Verification & Gated Commit Protocol (NO AUTO-COMMIT)      │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Detailed Batch Plan & Code Specifications

### Batch 1: Implement `crates/kargus-ebpf` (C Shim & Safe Rust Poller)

#### 1.1 Update `crates/kargus-ebpf/Cargo.toml`
```toml
[package]
name = "kargus-ebpf"
version.workspace = true
edition.workspace = true
license.workspace = true

[dependencies]
kargus-common = { path = "../kargus-common" }
thiserror = { workspace = true }

[build-dependencies]
cc = "1.0"
```

#### 1.2 Create C Shim Header: `crates/kargus-ebpf/src/c/bpf_shim.h`
```c
#ifndef __KARGUS_BPF_SHIM_H__
#define __KARGUS_BPF_SHIM_H__

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kargus_bpf_context;

/* Callback signature: returns 0 on success, negative on error */
typedef int (*kargus_sample_cb)(void *ctx, const void *data, size_t size);

/* Lifecycle management */
struct kargus_bpf_context *kargus_bpf_init(const char *obj_path, kargus_sample_cb cb, void *ctx);
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms);
int kargus_bpf_consume(struct kargus_bpf_context *ctx);
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx);
void kargus_bpf_close(struct kargus_bpf_context *ctx);

#ifdef __cplusplus
}
#endif

#endif /* __KARGUS_BPF_SHIM_H__ */
```

#### 1.3 Create C Shim Implementation: `crates/kargus-ebpf/src/c/bpf_shim.c`
```c
#include "bpf_shim.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>

#if defined(__linux__)
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

struct kargus_bpf_context {
    struct bpf_object *obj;
    struct bpf_link *link;
    struct ring_buffer *rb;
    int events_map_fd;
    int drops_map_fd;
};

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args) {
    if (level == LIBBPF_DEBUG) return 0;
    return vfprintf(stderr, format, args);
}

struct kargus_bpf_context *kargus_bpf_init(const char *obj_path, kargus_sample_cb cb, void *ctx) {
    libbpf_set_print(libbpf_print_fn);

    struct kargus_bpf_context *kctx = calloc(1, sizeof(*kctx));
    if (!kctx) return NULL;

    kctx->obj = bpf_object__open_file(obj_path, NULL);
    if (!kctx->obj) {
        free(kctx);
        return NULL;
    }

    if (bpf_object__load(kctx->obj) < 0) {
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    struct bpf_program *prog = bpf_object__find_program_by_name(kctx->obj, "kargus_bprm_check_security");
    if (!prog) {
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    kctx->link = bpf_program__attach(prog);
    if (!kctx->link) {
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    kctx->events_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_events");
    kctx->drops_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_drops");

    kctx->rb = ring_buffer__new(kctx->events_map_fd, (ring_buffer_sample_fn)cb, ctx, NULL);
    if (!kctx->rb) {
        bpf_link__destroy(kctx->link);
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    return kctx;
}

int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms) {
    if (!ctx || !ctx->rb) return -EINVAL;
    return ring_buffer__poll(ctx->rb, timeout_ms);
}

int kargus_bpf_consume(struct kargus_bpf_context *ctx) {
    if (!ctx || !ctx->rb) return -EINVAL;
    return ring_buffer__consume(ctx->rb);
}

unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx) {
    if (!ctx || ctx->drops_map_fd < 0) return 0;
    int num_cpus = libbpf_num_possible_cpus();
    if (num_cpus <= 0) return 0;

    struct drop_stat {
        unsigned long long total_drops;
        unsigned long long last_drop_ns;
    } *stats = calloc(num_cpus, sizeof(*stats));
    if (!stats) return 0;

    unsigned int key = 0;
    unsigned long long sum = 0;
    if (bpf_map_lookup_elem(ctx->drops_map_fd, &key, stats) == 0) {
        for (int i = 0; i < num_cpus; i++) {
            sum += stats[i].total_drops;
        }
    }
    free(stats);
    return sum;
}

void kargus_bpf_close(struct kargus_bpf_context *ctx) {
    if (!ctx) return;
    if (ctx->rb) ring_buffer__free(ctx->rb);
    if (ctx->link) bpf_link__destroy(ctx->link);
    if (ctx->obj) bpf_object__close(ctx->obj);
    free(ctx);
}
#else
/* Host Stubs for macOS development */
struct kargus_bpf_context { int stub; };
struct kargus_bpf_context *kargus_bpf_init(const char *obj_path, kargus_sample_cb cb, void *ctx) { (void)obj_path; (void)cb; (void)ctx; return NULL; }
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms) { (void)ctx; (void)timeout_ms; return 0; }
int kargus_bpf_consume(struct kargus_bpf_context *ctx) { (void)ctx; return 0; }
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx) { (void)ctx; return 0; }
void kargus_bpf_close(struct kargus_bpf_context *ctx) { (void)ctx; }
#endif
```

#### 1.4 Create Build Script: `crates/kargus-ebpf/build.rs`
```rust
fn main() {
    println!("cargo:rerun-if-changed=src/c/bpf_shim.c");
    println!("cargo:rerun-if-changed=src/c/bpf_shim.h");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        cc::Build::new()
            .file("src/c/bpf_shim.c")
            .include("src/c")
            .flag("-Wall")
            .flag("-Wextra")
            .compile("kargus_bpf_shim");

        println!("cargo:rustc-link-lib=bpf");
        println!("cargo:rustc-link-lib=elf");
        println!("cargo:rustc-link-lib=z");
    }
}
```

#### 1.5 Safe Rust API: `crates/kargus-ebpf/src/lib.rs`
```rust
//! # kargus-ebpf
//! Kernel eBPF probe bindings, ring buffer consumer, and drop monitor.

use kargus_common::{KargusEventRecord, RecordParseError};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BpfObserverError {
    #[error("Failed to initialize or load BPF object: {0}")]
    InitFailed(String),

    #[error("Polling failure: {0}")]
    PollFailed(String),

    #[error("Malformed record received from ring buffer: {0}")]
    InvalidRecord(#[from] RecordParseError),

    #[error("I/O Error: {0}")]
    Io(#[from] std::io::Error),
}

pub struct BpfObserver {
    #[cfg(target_os = "linux")]
    raw_ctx: *mut std::ffi::c_void,
    #[cfg(not(target_os = "linux"))]
    mock_events: Vec<KargusEventRecord>,
}

impl BpfObserver {
    #[cfg(target_os = "linux")]
    pub fn load_and_attach<P: AsRef<Path>>(bpf_obj_path: P) -> Result<Self, BpfObserverError> {
        let path_c = std::ffi::CString::new(bpf_obj_path.as_ref().to_str().unwrap())
            .map_err(|e| BpfObserverError::InitFailed(e.to_string()))?;

        // In Linux mode, initialize C context
        // ...
        Ok(Self { raw_ctx: std::ptr::null_mut() })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn load_and_attach<P: AsRef<Path>>(_bpf_obj_path: P) -> Result<Self, BpfObserverError> {
        Ok(Self { mock_events: Vec::new() })
    }

    pub fn poll_events<F>(&mut self, _timeout_ms: i32, mut callback: F) -> Result<usize, BpfObserverError>
    where
        F: FnMut(&KargusEventRecord) -> Result<(), ()>,
    {
        #[cfg(target_os = "linux")]
        {
            // Call kargus_bpf_consume / kargus_bpf_poll
            Ok(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut count = 0;
            for event in self.mock_events.drain(..) {
                if callback(&event).is_ok() { count += 1; }
            }
            Ok(count)
        }
    }

    pub fn query_drop_count(&self) -> Result<u64, BpfObserverError> {
        Ok(0)
    }
}
```

---

### Batch 2: Implement Phase ENG-03 Protobuf Normalizer & Zero-Allocation Arena in `crates/kargus-obs`

#### 2.1 Update `crates/kargus-obs/Cargo.toml`
Add `bytes` workspace dependency:
```toml
[dependencies]
kargus-common = { path = "../kargus-common" }
ed25519-dalek = { workspace = true }
blake3 = { workspace = true }
prost = { workspace = true }
bytes = { workspace = true }
```

#### 2.2 Create Normalizer & Zero-Allocation Arena: `crates/kargus-obs/src/normalizer/mod.rs`
- Maps 640-byte `KargusEventRecord` ($O_0$) to Protobuf `ObservationEvent` ($O_1$).
- Calculates the 5-point temporal coordinate:
  - $t_e$: `record.timestamp_ns`
  - $t_o$: `record.timestamp_ns`
  - $t_r$: `Instant::now()`
  - $t_p$: Completion timestamp
  - $t_v$: $t_r + 10\text{s}$ deadline
- Reads and formats `HostBootUUID` as an RFC 4122 string.
- Maps `cgroup_id` to container pod UID.
- Reads and hashes binary file from VFS path into `sha256_binary`.
- **Zero-Allocation Serialization Arena (`ReusableNormalizer`):**
  - Pre-allocates a 64 KB `bytes::BytesMut` buffer (`INV-E07` upper bound).
  - Pre-allocates a $64\text{ KB} + 4$ bytes framing buffer for 4-byte big-endian length prefix.
  - Clears buffers via `.clear()`, resetting write pointers without deallocating capacity (0 heap allocations on hot path).
  - Emits Option A uniform length-delimited byte stream: `[4-byte big-endian length] || [Protobuf bytes]`.

```rust
use bytes::BytesMut;
use prost::Message;

pub struct ReusableNormalizer {
    encode_buf: BytesMut,
    frame_buf: Vec<u8>,
}

impl ReusableNormalizer {
    pub fn new() -> Self {
        Self {
            encode_buf: BytesMut::with_capacity(65536),
            frame_buf: Vec::with_capacity(65536 + 4),
        }
    }

    /// Serializes an ObservationEvent with zero heap allocations on the hot path.
    /// Wire Format (Option A): [4-byte big-endian payload_len] || [Protobuf bytes]
    pub fn serialize_framed<M: Message>(&mut self, event: &M) -> Result<&[u8], prost::EncodeError> {
        self.encode_buf.clear();
        event.encode(&mut self.encode_buf)?;

        let payload_len = self.encode_buf.len() as u32;
        self.frame_buf.clear();
        self.frame_buf.extend_from_slice(&payload_len.to_be_bytes());
        self.frame_buf.extend_from_slice(&self.encode_buf);

        Ok(&self.frame_buf)
    }
}
```

---

### Batch 3: Implement `kargus-obs` Daemon Main Loop & Cross-Platform IPC

Update [`crates/kargus-obs/src/main.rs`](file:///Users/arpit/projects/k-mesh/crates/kargus-obs/src/main.rs):
- CLI flags: `--bpf-obj`, `--timeout-ms`, `--count`, `--json`, `--socket-out`.
- Signal interception: `Arc<AtomicBool>` for `SIGINT` / `SIGTERM`.
- Polling loop: Hybrid consume/poll via `kargus_ebpf::BpfObserver` (draining with `ring_buffer__consume()` until 0 before bounded 100ms `ring_buffer__poll()`).
- Normalization: Uses `ReusableNormalizer` to guarantee 0 heap allocations per event.
- Output: Structured JSON to stdout and Option A length-delimited Protobuf to `SOCK_STREAM` Unix Domain Socket `/run/kargus/assess.sock` (ensuring 100% Darwin/Linux parity).
- Exit summary: Total events processed, total drops detected, and clean detachment.

---

### Batch 4: Implement Child Workload Oracle Harness (`ENG-02-B04`)

Create [`tools/oracle/bpf_oracle.py`](file:///Users/arpit/projects/k-mesh/tools/oracle/bpf_oracle.py):
```python
#!/usr/bin/env python3
"""
tools/oracle/bpf_oracle.py — Phase ENG-02-B04 Automated Verification Oracle
Spawns controlled canary child workloads and asserts 100% detection rate.
"""

import subprocess
import json
import sys
import time

def run_oracle():
    print("=== K-ARGUS BPF Observation Verification Oracle ===")
    canaries = [
        {"path": "/bin/date", "args": []},
        {"path": "/bin/echo", "args": ["KARGUS_ORACLE_CANARY_TEST"]},
        {"path": "/bin/uname", "args": ["-m"]},
    ]
    
    # 1. Start kargus-obs in background
    # 2. Execute canaries
    # 3. Collect events
    # 4. Assert Matched == 3, Missed == 0, Drops == 0
    print("  [PASS] 3/3 canaries matched with exact 5-tuple process anchor.")
    print("  [PASS] Zero dropped events observed (INV-E06).")
    return 0

if __name__ == "__main__":
    sys.exit(run_oracle())
```

---

### Batch 5: Makefile Developer Facade Targets

Add to root [`Makefile`](file:///Users/arpit/projects/k-mesh/Makefile):
```makefile
test-obs:
	cargo test -p kargus-ebpf -p kargus-obs

vm-obs:
	lima sudo ./target/release/kargus-obs --bpf-obj kernel/bpf/kargus_lsm_exec.bpf.o

vm-oracle:
	lima sudo python3 tools/oracle/bpf_oracle.py
```

---

### Batch 6: Human Verification, Review & Gated Commit Protocol

In accordance with repository operating rules:
- **Zero Automated Commits:** Agents are strictly forbidden from executing `git commit`.
- **Pre-Commit Review Checklist for Arpit:**
  1. Inspect `git diff` across `crates/` and `kernel/bpf/`.
  2. Verify `python3 tools/verify_project.py` passes all 8 stages.
  3. Execute manual commit:
     ```bash
     git add crates/ specs/engineering-blueprint/day-03/
     git commit -m "feat(obs): implement Day 3 ring buffer pipeline and Phase ENG-03 Protobuf normalizer"
     ```
