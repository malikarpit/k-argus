# 18 — Performance, queues, and resource limits

[Home](README.md) · **Level: intermediate to advanced** · **Prerequisites:** [end-to-end flow](04-end-to-end-system.md), [testing/proof](10-testing-and-proof.md) · **Scope: requirements and illustrative arithmetic, not measured performance**

A security path must respond fast enough without consuming unbounded resources or disrupting the workloads it protects. A fast function is useful, but the overall chain also includes queueing, transport, validation, signing, analysis, authorization, and effects.

## The roadmap's stage budgets

| Stage | Target ceiling | Same unit: milliseconds | Owner phase |
|---|---|---|---|
| Observation | 5 microseconds | 0.005 ms | ENG-02 |
| Normalization/validation | 50 microseconds | 0.050 ms | ENG-03 |
| Evidence/signing | 200 microseconds | 0.200 ms | ENG-04 |
| Peer exchange/receiver validation | 2 milliseconds | 2.000 ms | ENG-06 |
| Assessment | 5 milliseconds | 5.000 ms | ENG-07/08 |
| Authorization | 500 microseconds | 0.500 ms | ENG-09 |
| Target validation/enforcement | 2 milliseconds | 2.000 ms | ENG-10 |
| End-to-end requirement | 10 milliseconds | 10.000 ms | Full declared path |

![Stagewise target budgets expressed on one millisecond scale](diagrams/latency-budget.svg)

These are specification targets. The seven stage ceilings sum to 9.755 ms; the separate end-to-end requirement is 10 ms. That arithmetic is not a measured latency and does not establish queueing headroom or compliance. Tiny observation/normalization segments can be hard to see on a shared scale; their exact values are retained in the table. Measurement must define where each stage starts/stops and how the complete path is timed.

## What the basic units mean

A millisecond is one thousandth of a second. A microsecond is one millionth. Throughput is work completed per unit time. Latency is how long one unit of work takes between specified points. Tail latency describes the slower part of the distribution, such as P99, where 99% of the measured observations are at or below that value under the stated method.

Average latency can look acceptable while a small fraction waits too long. The sample population, warm-up, load, measurement clock, and dropped or timed-out work must all be described. A report that excludes lost work can make a stressed system look faster than it is.

## A queue example with invented numbers

Suppose, only for illustration, 1,000 items arrive per second while the consumer completes 800 per second. With no expiry, rejection, or other changes, the backlog grows by 200 items per second. After five seconds, an initially empty queue contains 1,000 waiting items.

| Time | Arrivals since start | Completions since start | Waiting backlog |
|---|---|---|---|
| 0 seconds | 0 | 0 | 0 |
| 1 second | 1,000 | 800 | 200 |
| 2 seconds | 2,000 | 1,600 | 400 |
| 3 seconds | 3,000 | 2,400 | 600 |
| 5 seconds | 5,000 | 4,000 | 1,000 |

![Illustrative queue backlog increases by 200 items per second when arrival exceeds service](diagrams/queue-growth.svg)

This is simple arithmetic under constant rates, not a benchmark or predicted project capacity. Real queues have bounds, variable service times, bursts, drops, expiry, and scheduling effects. A bounded queue prevents unlimited growth but needs explicit behavior when full. Rejecting or expiring work is not the same as completing it.

## Retry amplification makes dependencies important

When a worker slows down, its caller may retry. Those retries create more work, increasing load on the already slow path. A response that restricts one dependency can therefore produce wider effects than the first blocked request.

This is why the project's consequence model includes fluid queue dynamics and retry behavior. The model's exact equations and assumptions belong to the [process/dependency foundation](../../specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md) and [P4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md). A graph that deletes the worker without accounting for waiting/retried work can miss the actual operational cost.

## Resource targets and hard guardrails (ADR-0027)

| Resource | Target or hard guardrail | What a measurement must state |
|---|---|---|
| Aggregate K-ARGUS resident memory | Nominal target: at most 32 MB RSS | Declared process set, units, workload, peak/steady state, and separate cgroup accounting |
| Host CPU overhead | Nominal target: at most 0.5% | Workload, sampling window, baseline, core accounting, quota throttling, and background activity |
| eBPF stack | Hard limit: at most 512 bytes per program | Actual compiled/verifier-relevant result |
| Queues/ring buffers | Hard bounded allocations with visible drop behavior | Capacity, overflow policy, burst profile, loss, retained bytes |
| Hot event loops | No dynamic heap allocation as required by the contract | Actual path and allocator instrumentation/inspection scope |

The 32 MB RSS and 0.5% CPU values were previously treated as hard ceilings. ADR-0027 changes them to nominal measured targets because RSS differs from cgroup memory charge, and `CPUQuota` throttling is not a CPU-overhead measurement. Each P12 campaign must declare its acceptable variance band before measuring; any deviation needs a report with the workload, hardware, process set, measurement method, uncertainty, effects, and rationale. An undeclared or out-of-band deviation cannot be silently counted as meeting the target. Per-service `MemoryMax`/OOM, latency and recovery gates, safety invariants, bounded queues, nominal zero-loss criteria, and declared fault-loss allowances remain binding. Sustained `MemoryHigh` pressure or quota throttling blocks acceptance when it causes one of those failures.

Do not silently substitute one process's memory for the declared aggregate process set. Do not infer zero allocation from a type declaration alone. Do not infer nominal overhead from idle operation.

## Why the broker uses active draining and idle waiting

The operating contract calls for draining active memory-mapped ring-buffer pages without a kernel wait per sample, and using bounded polling/waiting when the buffer is empty. Active draining aims to reduce per-event waiting overhead; idle waiting avoids wasting a core when there is no work.

The tradeoff is workload-dependent. Excessive spinning can violate the CPU budget, while waiting too long can increase latency or loss. The actual strategy needs measurement under defined throughput and bursts. This guide explains the intended mechanism; it does not assert a particular implementation currently meets every budget.

## Avoid a misleading experiment

| Pitfall | How it can mislead | What to record instead |
|---|---|---|
| Measuring only successful items | Dropped/expired work disappears from the distribution | Offered, admitted, completed, lost, timed-out counts |
| Using an unpaced producer | Load differs from the claimed rate | Actual arrival timing and launch lateness |
| Timing only a function | Queue/transport/effect delays are omitted | Stage boundaries and independent end-to-end timing |
| Comparing different configurations | A supposed improvement can reflect a different task | Frozen configs and equivalent workload/baselines |
| Counting one process | Other processes or retained state are excluded | Defined aggregate resource scope |
| Reusing an old binary | New source is not actually exercised | Build identity and intended test execution evidence |

## Teach it back

“Performance is a property of the whole declared workload and path. The roadmap gives stage and resource targets, but compliance needs measurements that include queueing, loss, tail latency, CPU, memory, and effect timing. Faster rejection or dropping more work is not automatically a better security system.”

**Check your understanding:** If arrivals are faster than completions, can an unbounded queue remain stable indefinitely? No. Does a bounded queue guarantee zero loss? No; its overflow/expiry behavior needs to be explicit. Does the sum of budget targets prove a measured 10 ms result? No.

**Sources:** [roadmap](../../specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md), sections 1.4–1.5 and ENG-14; [operating contract](../../AGENTS.md), sections 0.3 and 5.3; [P12](../../specs/core-problems/12_Problem_12_Performance_and_Scalability.md); [P4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md); [process/dependency foundation](../../specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md).

**Next:** [The learning map](learning-map.md) for a review route, or [the teaching kit](16-explain-the-project.md) to practice the complete explanation.

<!-- learning-navigation:start -->
---

[Previous: 17](17-limitations-and-open-questions.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Core guide complete — optional references](19-optional-advanced-reference.md)
<!-- learning-navigation:end -->
