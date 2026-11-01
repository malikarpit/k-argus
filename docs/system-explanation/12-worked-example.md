# 12 — One worked example, including the uncomfortable endings

[Home](README.md) · **Level: intermediate** · **Prerequisites:** [end-to-end flow](04-end-to-end-system.md), [data flow](05-data-flow.md), [security](07-security-and-trust.md) · **Scope: fictional, unexecuted teaching example**

The earlier chapters introduce separate responsibilities. This chapter puts them into one story. All names, decisions, and conditions below are invented for explanation. There are no measured results, production thresholds, operational tokens, or claims of an executed detection.

## The environment

An organization runs a small application. A frontend accepts requests. A worker processes jobs and uses a separate storage service. The worker is the managed workload in our example. Its normal network role is defined by policy and context; the story does not invent a universal rule that all external connections are malicious.

![Fictional frontend, worker, and storage dependency graph showing a proposed worker restriction](diagrams/dependency-impact.svg)

Arrows in this diagram mean service dependence. They do not mean the worker's security event caused an attack. Restricting the worker can affect queued jobs and dependent behavior, so consequences must be evaluated before the proposed response can be considered safe.

## Scene 1: something is observed

The worker starts a child process. A later occurrence reports an unexpected connection attempt. These are separate observations. To relate them, the system needs identity and temporal context; a matching executable name is not enough.

| Item | What the fictional source reports | What we still cannot conclude |
|---|---|---|
| Process occurrence | A process started under a particular anchored context | It is malicious |
| Network occurrence | That anchored instance attempted a connection | The connection succeeded or exfiltration occurred |
| Relationship candidate | Context suggests a parent/child or workload relationship | Physical causation without appropriate supporting semantics |

The broker validates and normalizes the local records, then the evidence boundary constructs the signed statements. A malformed record is rejected rather than silently repaired into a stronger claim. The signed statement still describes what was observed, not a threat verdict.

## Scene 2: a peer adds a report

A peer reports related activity. The receiver authenticates the peer and validates the applicable statement contract. The report remains remote evidence. If the peer simply relayed our original statement, it is another delivery of the same origin rather than independent corroboration.

Imagine three copies arrive through three routes. The analyst should ask about their lineage, not count “three peers agree” as three independent confirmations. If a separate observation exists, it still needs its own provenance, scope, and relevant failure-domain context.

## Scene 3: analysis forms a hypothesis

The analytical engine considers a specific hypothesis about the worker under a defined time/context window. It relates the admitted evidence, possible contradictions, and dependence. It may conclude that support is insufficient. It may also form a supported concern while preserving uncertainty.

The output is an assessment. It cannot authorize a response. The difference matters most when analysis is wrong or compromised: the system still requires the independent authority chain.

## Scene 4: a response is considered

Suppose the planner considers a temporary scoped restriction or a reversible freeze, according to the actual allowed action catalogue. It must evaluate the proposed action's effects. Freezing the worker could delay jobs, cause retries, or affect another service. The inaction path also has potential costs if the threat remains active.

| Candidate path | Benefit to investigate | Cost/uncertainty to investigate |
|---|---|---|
| Continue observing | Additional information, lower immediate disruption | Possible continued attacker activity |
| Apply a narrow restriction | Reduce one allowed exposure surface | Legitimate requests may fail or retry |
| Temporarily freeze the group | Stop its execution under the admitted scope | Job queues and dependents may be disrupted |
| Escalate to a broader action | Might address a wider threat | Broader impact requires stronger authority and safety evidence |

This table is not a recommended policy or an action authorization. It shows why a planner needs explicit effects, constraints, and uncertainty instead of treating “block it” as a complete design.

## Scene 5: permission is evaluated

An action proposal identifies what is suggested, which target is affected, and the relevant evaluation context. The authority checks its policy and required references. If denied, no valid permission for that proposed action is issued.

If permitted, the authority produces a scoped capability under its contract. A target, action, expiry/lease, replay context, and limits must remain bound to the approved operation. A convenient downstream rewrite cannot silently widen them.

## Scene 6: the target decides now

The target checks the capability and current local context immediately before execution. It does not simply trust the issuer's previous view. The following branches are deliberately different:

| Branch | What changed or failed? | Required outcome in the teaching scenario |
|---|---|---|
| A — Exact admissible request | Required checks pass under the contract | The target may attempt the permitted operation |
| B — Expired delivery | The lease ended while the request waited | Reject use of the expired permission |
| C — Wrong process instance | The PID was reused after the original exited | Reject a mismatched target binding |
| D — Replay | The permission use is already spent under its protocol | Reject repeated unauthorized use |
| E — Unsafe current context | Local safety constraints no longer allow the operation | Exercise the target's local veto |
| F — Missing required proof | A necessary signature/reference/context cannot be validated | Do not create additional high-impact authority |

Do not assume this table is an exhaustive validator or an implementation ordering. It teaches the obligations; the canonical target contract defines the exact checks.

## Scene 7: an attempted action is not yet the whole result

Suppose the admitted adapter attempts its operation. The adapter's return status and audit event are useful, but the effect must be checked at the required scope. A freeze claim needs an appropriate observation of the group's state/behavior. A network restriction claim needs an appropriate network-effect oracle. The exact oracle must be defined for that action.

If the observed effect differs from the intended one, preserve the difference. Do not rewrite “attempted” as “confirmed.” Partial/unknown results require their own bounded handling.

## Scene 8: the awkward crash window

Now imagine the effect occurred but the process crashed before recording completion. On restart, a delivery queue alone cannot tell whether it should repeat the action. The system needs the relevant admission/execution history and reconciliation with observed state. A retry must not expand scope or resurrect expired permission.

Likewise, a restarted service is not proof that the threat was removed. Recovery of the security pipeline and recovery of the protected workload are separate questions. Both can be incomplete while some processes are running.

## An explanation you can give after reading the story

“The worker's behavior becomes attributed evidence, which is checked and interpreted in context. Analysis may propose a response after considering its consequences, but that proposal has no authority. A separate issuer may grant limited permission, the target rechecks it against current conditions, and an independent observation checks the actual effect. Duplicates, delay, restart, and uncertain effects each need explicit handling.”

## Check your understanding

1. **Three peers relay the same statement. Is that three independent observations?** No; inspect original lineage and scope.
2. **The action was signed before expiry but arrived afterwards. May the target ignore expiry?** No; it must validate use at execution under the contract.
3. **A frozen workload can be unfrozen later. Is freezing automatically harmless?** No; dependent services and queues can be affected.
4. **An adapter logs success just before a crash. Is the complete result established?** Only the evidence actually retained and independently checked can support that conclusion.
5. **The target rejects an unsafe response. Is the original threat necessarily gone?** No. Inaction risk must stay visible without waiving protected constraints.

**Sources:** [Problem 1](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), lifecycle and invariants; [Problem 4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md), action consequences; [Problem 5](../../specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md), authorization/recovery; [Problem 9](../../specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md), semantic continuity; [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0017–ADR-0024.

Continue with [the problem atlas](13-research-problem-atlas.md), or practice presenting the story using [the teaching kit](16-explain-the-project.md).

<!-- learning-navigation:start -->
---

[Previous: 11](11-glossary-and-faq.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 13](13-research-problem-atlas.md)
<!-- learning-navigation:end -->
