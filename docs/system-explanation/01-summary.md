# 01 — The system in plain language

[Reading guide](README.md) · **Level: Basic** · **Scope: intended design**

K-ARGUS is a Linux-first security system designed to observe workloads, reason about suspicious behavior, and permit carefully bounded responses. It aims to coordinate information across machines while keeping each target responsible for checking whether an action is allowed.

## The problem

A security report can be incomplete, duplicated, outdated, or wrong. A machine that sends a validly signed report might itself be compromised. Acting on every report could interrupt a healthy workload. Ignoring reports could let a threat continue.

The design therefore separates four questions:

1. **What was observed?** Capture an occurrence and its source.
2. **What does it suggest?** Evaluate the evidence, dependencies, and uncertainty.
3. **What response is allowed?** Check policy and issue a narrow permission when justified.
4. **Can this target safely apply it now?** Recheck locally, act within the limits, and record the outcome.

## A small example

A workload attempts an unexpected network connection. That is an observation. The system may connect it with other activity and assess whether it is suspicious. An analytical component may propose a temporary restriction. A separate authorization component evaluates the proposal. The target independently validates any resulting permission before applying a response.

Many observations should end with no action. A denied or expired permission should not become an executed action. A failed action must remain distinguishable from a confirmed successful one.

## The shortest useful picture

```text
Observe → Create evidence → Assess → Propose → Authorize → Check at target → Record effect
```

Evidence may also arrive from other machines. Remote evidence contributes information; it does not automatically grant permission to control this machine.

## Why the separation matters

The intended protection is that a complex analytical component cannot simply authorize its own privileged action. There are additional checks between an interpretation and a real effect.

## Where it fits in a running environment

The workload is the thing being protected. The operating system supplies observation and control mechanisms. K-ARGUS supplies the evidence, reasoning, and bounded-response chain around those mechanisms. An operator needs to understand both the business purpose of the workload and the security constraints on any response.

![System context showing a managed workload, local security node, remote peers, and operator](diagrams/system-context.svg)

The arrows describe information and responsibilities in the intended architecture. The operator defines or reviews the allowed environment and policy; remote peers contribute evidence; the target remains responsible for admitting an action. A box in this picture is not proof that its process is currently deployed.

## What makes the project more than “detect and block”

| Design concern | The simple question | Why a direct trigger is insufficient |
|---|---|---|
| Evidence quality | What exactly was reported, by whom, and how? | A report can be false or lack context |
| Dependence | Are these genuinely separate sources of support? | Copies can make one observation look like many |
| Relationships | What else depends on this workload? | Restricting one process can affect another service |
| Consequences | What might this proposed response cause? | A response can create outages or amplify retries |
| Authority | Who is permitted to approve this action? | Analytical confidence is not an execution grant |
| Local safety | Can the target safely apply it now? | Conditions may change after a remote decision |
| Recovery | What remains true after a crash or partition? | A restarted process must not resurrect stale authority |
| Research integrity | What did an actual test establish? | A specification or demo is not a universal result |

## State is broader than a stream of alerts

An alert is a point-in-time notification. State describes what is currently believed, permitted, intended, and physically present, together with the supporting history and uncertainty. The design uses relationships between workloads and evidence to reason about that state.

For example, a connection attempt from a background reporting task and the same attempt from a payment-processing workload can have different meanings and different response consequences. Their identifiers, allowed roles, dependencies, and time context matter. “Unexpected” is a reason to inspect, not a sufficient verdict.

## What “autonomous” can responsibly mean

Within this design, autonomy is bounded by an allowed action catalogue, policy, evidence requirements, leases, local admission, and safety constraints. It does not mean unlimited control, automatic destructive actions, or authority derived from peer agreement. When required permission cannot be established, uncertainty must not expand high-impact authority.

The purpose of a mesh is to improve the available information under these rules. It does not remove the target's responsibility. The purpose of adaptation is to propose safe policy improvements under gates; it does not let a learning algorithm rewrite active privileged policy at will.

## Explain the project in three sentences

“K-ARGUS is designed to turn local and remote observations into traceable security reasoning. It separates the interpretation of evidence from permission to perform a bounded response, and the target checks that permission independently. The project must demonstrate the real path, failure behavior, and resource limits before claiming system or release readiness.”

Use that explanation as a starting point, then open [the worked example](12-worked-example.md) or [the teaching kit](16-explain-the-project.md) for a longer discussion. For the distinction between implemented, connected, tested, and accepted, read [testing and proof](10-testing-and-proof.md).

**Check your understanding:** Can a suspicious report directly freeze a process? No. The design requires authorization and independent target admission. Can a perfectly validly signed report still be false? Yes; signing and truth are separate questions.

**Sources:** [foundation architecture](../../specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), sections 4 and 17–20; [Problem 1 lifecycle](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), section 3.

**Next:** [Core concepts](02-core-concepts.md).

<!-- learning-navigation:start -->
---

[Previous: 00](00-before-you-start.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 02](02-core-concepts.md)
<!-- learning-navigation:end -->
