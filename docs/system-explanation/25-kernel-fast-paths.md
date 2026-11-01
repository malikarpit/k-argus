# 25 — Kernel fast paths: eBPF, CO-RE, ring buffers, and bounded ingestion

[Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · **Read when:** you need the low-level observation/enforcement and resource story · **Prerequisites:** [computer basics](00-before-you-start.md), [architecture](03-architecture.md), [performance](18-performance-and-resources.md) · **Scope: mechanism and project requirements, not Linux qualification**

The kernel path must observe or enforce at a precise point while doing little bounded work. Complex interpretation belongs outside it. This separation helps constrain both attack surface and per-event cost, but meeting those goals requires actual Linux verifier, effect, loss, and performance evidence.

## eBPF and LSM have different roles

eBPF provides a verified program mechanism with particular program types, helpers, and attachment contexts. LSM supplies security hook points. BPF LSM programs can participate in checks at those hooks when the required environment is enabled. Observing an event and preventing the operation are distinct behaviors; a record in a ring buffer is not itself an enforcement decision. See the [Linux BPF LSM documentation](https://docs.kernel.org/bpf/prog_lsm.html).

The project names execution, connection, and file-open hooks. Hook availability, helper restrictions, input semantics, error composition, and prior-hook decisions require the actual contract. The target's approved bounded policy must govern enforcement state; analysis does not acquire direct kernel authority merely because a hook exists.

## Open, load, attach, and effect are different milestones

| Milestone | What it means | What it does not establish |
|---|---|---|
| Open object | Discover programs/maps and configure relevant object settings | Verifier acceptance |
| Load | Resolve required relocations and submit programs/maps under the environment's rules | That an intended hook is attached or has run |
| Attach | Connect the program to its declared hook | That the expected workload path reached it |
| Observe/enforce | Execute on the relevant occurrence and record/check the actual result | Complete system acceptance or measured budget compliance |

These lifecycle distinctions follow [libbpf's overview](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html). Keep them separate in test reports.

## CO-RE and BTF: portability with prerequisites

**BTF** describes kernel types. **Compile Once – Run Everywhere (CO-RE)** uses type/relocation information so supported field accesses can be adapted across compatible kernel layouts. It does not make every helper or hook available, bridge arbitrary architecture differences, or remove kernel configuration and toolchain requirements.

The project requires guest/kernel-appropriate build metadata, bounded programs, and Linux validation. A portable stub or Darwin syntax check is useful within its scope but does not prove that a Linux verifier accepted the object. An ARM result also does not become x86_64 qualification.

## Observation records need complete identity and loss context

The operating contract requires process lineage/credential fields, explicit string termination, the five-coordinate process anchor, and temporal coordinates. File/path capture has a declared fallback for fileless/anonymous cases rather than assuming all executions have an ordinary stable filesystem path.

A failed capture must not fabricate a normal path or silently bind the wrong process. Lost observations matter too: per-CPU drop counters and their snapshots distinguish a quiet workload from an overloaded observation path. An incomplete history must not be presented as complete evidence.

## Ring buffers and scoped zero-copy

The BPF ring buffer is a bounded, memory-mappable multi-producer/single-consumer transport. Reservation can fail when space is unavailable. The reserve/fill/submit pattern lets the program construct a record in reserved ring memory rather than build a large temporary record and copy it. This explains the project's zero-copy aim at that boundary; it is not a claim of zero copies through serialization, signatures, peer exchange, or analytical storage. The [kernel ring-buffer documentation](https://docs.kernel.org/bpf/ringbuf.html) explains its semantics.

![Small kernel observation records enter a bounded ring, then active draining and idle waiting govern broker consumption](diagrams/kernel-ingestion.svg)

The diagram shows transport/lifecycle roles. It does not claim that a userspace drain loop performs target admission or that global arrival order establishes causal truth.

## Lock-free is not a blanket description of every layer

The project requires low-contention hot paths and bans adding a global `.bss` atomic event-sequence counter. Such a counter can bounce a cache line between cores. Sequence context belongs in the defined userspace/broker contract; per-CPU loss accounting solves a different question.

The kernel ring-buffer implementation has synchronization details, including reservation serialization. It should not be described as universally contention-free or wait-free merely because the application avoids a mutex. “Lock-free” and “zero-copy” need to name the exact structure/operation and evidence scope. Neither adjective removes dropped-record, concurrency, or memory-lifetime requirements.

## Cache-line layout, bounded memory, and stack

| Requirement | Why it exists | What proves it at the right scope |
|---|---|---|
| Shared records aligned/padded to contract | Keep layout stable and reduce false sharing | Compile-time size/alignment checks and actual producer/consumer compatibility |
| BPF stack at most 512 bytes | Preserve the declared bounded kernel envelope | Applicable compiled/verifier evidence |
| No large stack event object | Avoid exhausting the small program stack | Actual generated path and reserved-record handling |
| Bounded maps/rings/queues | Prevent unbounded retained work | Configuration plus saturation/overflow tests |
| No dynamic heap allocation in required hot loops | Control latency and exhaustion risk | Scoped path inspection and allocation instrumentation |

Alignment alone cannot prove measured performance. A preallocated outer container can still call allocating helpers. A declared capacity is not proof of correct overflow handling.

## Hybrid ingestion: active drain, then idle wait

The contract calls for `ring_buffer__consume()` during active work and bounded `ring_buffer__poll(timeout)` when the buffer is empty. The purpose is to avoid a kernel wait per active sample while allowing idle sleep instead of continuous spinning.

```text
Within the declared lifecycle and resource bounds:
    Drain available records through the contracted consumer path.
    Validate each record and preserve identity/time/loss context.
    If no work was available, use the bounded idle-wait path.
    Account for errors, overflow, and downstream backpressure explicitly.
```

This is explanatory pseudocode, not a replacement event loop. Callback behavior, shutdown, error returns, pacing, adaptive wakeups, queue capacity, and capability lifecycle must come from the actual implementation contract. Avoid claiming the entire daemon makes zero syscalls merely because one active drain mechanism can avoid a wait syscall.

## Security/performance failure cases

Test a full ring, missing or malformed record fields, boundary-length paths, anonymous/fileless execution, reused process numbers, dropped-event accounting, wrong layout, revoked map/lifecycle permissions, interrupted shutdown, downstream backpressure, and bursts across cores. Independently verify intended effects and the absence of forbidden effects for enforcement paths.

Measure offered/captured/admitted/dropped work, per-stage and end-to-end latency, nominal CPU, resident memory, and effect timing in the declared Linux environment. A faster consumer that silently loses observations does not satisfy the observation contract.

**Sources:** [operating contract](../../AGENTS.md), sections 0.3, 0.4, 5.3; [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0003, ADR-0010, ADR-0015, ADR-0017, ADR-0025; [kernel BPF directory](../../kernel/bpf/); public kernel documentation linked above. These external references explain mechanisms, not this project's executed results.

<!-- learning-navigation:start -->
---

[Previous: 24](24-graph-models-and-interactions.md) · [Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 26](26-identity-and-cryptographic-lifecycle.md)
<!-- learning-navigation:end -->
