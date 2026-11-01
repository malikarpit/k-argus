# 20 — Algorithm contracts, pseudocode, and worked procedures

[Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · **Read when:** you need to explain how a computation works · **Prerequisites:** [data flow](05-data-flow.md), [advanced concepts](09-advanced-concepts.md) · **Scope: educational procedures grounded in the specifications**

An algorithm is an explicit procedure with input assumptions, an output meaning, and failure behavior. In a security system, those parts matter as much as the arithmetic. This page explains representative procedures without claiming their pseudocode is the complete active implementation.

## A reusable algorithm card

| Part | What to state | Example question |
|---|---|---|
| Purpose | Which narrow problem is solved? | Order a declared DAG, or calculate scoped effective support? |
| Input contract | Types, bounds, identities, context, and admissibility | Are the weights valid and the hypothesis pinned? |
| Output contract | Meaning, completeness, uncertainty, and lineage | Is this a certified result or an incomplete candidate? |
| Failure contract | Invalid input, resource exhaustion, unavailable oracle | Does it emit an explicit unknown instead of inventing certainty? |
| Cost model | Size variables, representation, and expensive subroutines | Does graph traversal hide repeated signature or solver calls? |
| Independent check | An oracle not merely repeating the output | Does the returned order satisfy every dependency? |

![Algorithm explanation links validated inputs, bounded computation, qualified output, and an independent check](diagrams/algorithm-contract.svg)

## Procedure A: topological ordering of a declared DAG

Suppose work item B depends on A, and C depends on B. A valid evaluation order puts A before B before C. The order does not itself prove that A physically caused B; edge meaning comes from the graph contract.

**Inputs:** a finite directed graph with declared edge semantics and bounded node/edge counts. **Output:** a dependency-respecting order, or an explicit cycle/incomplete result. The following is the standard queue-based topological-sort pattern, used here as a teaching algorithm:

```text
Compute each node's incoming-edge count.
Place every zero-incoming-edge node into the ready set.
While the ready set is nonempty and the budget permits:
    Remove one ready node and append it to the order.
    For each outgoing edge, decrement the destination's count.
    When a destination reaches zero, add it to the ready set.
If every node was emitted:
    Return the order.
Otherwise:
    Distinguish cycle detection from budget exhaustion.
```

With adjacency lists, counting and processing each node/edge once takes `O(V + E)` traversal work. Incoming counts and the ready/output collections use `O(V)` additional space beyond the graph. Tie-breaking may add cost; a priority queue is not the same cost model as a FIFO queue. Callback work is excluded from this bound.

**Worked case:** edges `A -> C` and `B -> C` permit both `A, B, C` and `B, A, C`. The independent oracle checks that the order contains each required node exactly once and every prerequisite appears before its consumer. Adding `C -> A` creates a cycle; silently dropping that edge is not a correct success result.

## Procedure B: scoped effective support

The P2 quantitative layer uses nonnegative weights `a_i` and a semantic redundancy matrix `R`. The hypothesis, target, context, time window, provenance, and admissibility of the inputs must be established first. Missing relationship knowledge must follow the conservative contract; it is not automatically zero redundancy.

```text
weight_sum = sum(a_i)
denominator = sum(a_i * a_i)
              + 2 * sum over i < j of (a_i * a_j * R_ij)
N_eff = weight_sum * weight_sum / denominator
```

The equal-weight case uses every active `a_i = 1`. The formula is not a universal trust score or an actuation threshold.

| Assumed input | Denominator | Result | Interpretation under these assumptions |
|---|---|---|---|
| Two equal items, redundancy 0 | 2 | 2 | Two units of nonredundant support in this simplified model |
| Two equal items, redundancy 0.5 | 3 | 4/3 | Partial overlap reduces effective support |
| Two equal items, redundancy 1 | 4 | 1 | Fully repeated support |
| Weights 2 and 1, redundancy 0 | 5 | 9/5 | Unequal weighting does not behave like counting two equal items |
| Four equal items; three mutually redundant and fourth separate | 10 | 16/10 | Repeating the correlated group still changes the weighted distribution; the formula is not a deduplicated group count |

**Why the bounds make sense:** for a nonempty positive-weight set, `R_ii = 1`, symmetric pair values in `[0,1]`, and nonnegative weights, the denominator lies between `sum(a_i²)` and `weight_sum²`. Together with the usual sum-of-squares inequality, this explains `1 <= N_eff <= n` for `n` active items. This is an explanatory bound sketch under the stated assumptions, not a new accepted proof artifact.

**Educational procedure:**

```text
Pin the hypothesis, scope, model version, and validity context.
Validate weights and matrix/domain constraints before arithmetic.
If there is no usable positive-weight support, return its explicit status.
Evaluate the contracted conservative pair values and denominator.
Reject non-finite or invalid arithmetic; do not repair the matrix silently.
Return effective support with the input digest and validity assumptions.
```

Dense pair evaluation is `O(n²)` arithmetic and a dense stored matrix is `O(n²)` space. A streamed pair calculation need not store that full matrix, but cannot assume unknown pairs are absent. Sparse projection, conservative bounds, pair budgets, and denominator identities require the P3 contract; they are not licensed by this simple loop. A pair oracle or signature verification can dominate arithmetic cost.

**Negative cases:** all-zero weights; negative or non-finite weights; an out-of-range pair value; a mismatched hypothesis; stale source context; missing semantic lineage; and an implementation that clips eigenvalues or applies Higham projection contrary to ADR-0018. Passing the numerical examples does not establish the qualitative assurance layer.

## Procedure C: dependency-based invalidation

Suppose claims X and Y depend on source item E, while claim Z has another complete support path. If E is revoked or becomes inadmissible, X/Y's affected derivations must be re-evaluated. Z must not disappear merely because it shares a display group with them.

```text
Identify the exact invalidated basis item and generation.
Traverse reverse material-dependency links within the declared context.
Mark affected current derivations unusable or pending revalidation.
Preserve their immutable historical records.
Re-evaluate alternative supports; retain unknown/conflict status.
Invalidate downstream permissions or cached evaluations as their contracts require.
```

For a stored reverse adjacency graph, visiting the affected cone costs `O(V_cone + E_cone)` traversal work. Revalidation can require expensive proof, policy, model, and effect oracles; the traversal bound is not a bound on the whole operation. [ATMS support](21-atms-support-and-proof-bases.md) explains alternative derivations and partial enumeration.

## Procedure D: multi-objective dominance filtering

Among already admissible candidates, A dominates B when A is no worse in every aligned objective and strictly better in at least one. A candidate that failed a safety gate must not re-enter merely because it has a good score.

The following numbers are invented learning values, not project parameters or measured results:

| Candidate | Security benefit: larger is better | Availability cost: smaller is better | Recovery time: smaller is better |
|---|---|---|---|
| A | 8 | 1 | 2 seconds |
| B | 7 | 2 | 3 seconds |
| C | 9 | 3 | 4 seconds |

A dominates B. Neither A nor C dominates the other: C offers more benefit but has greater costs. The frontier is `{A,C}` under these three dimensions. Choosing one still needs the declared policy and priority rules.

Naive all-pairs comparison of `m` candidates across `d` objectives costs `O(m² d)`. It excludes the cost of deriving conservative objective bounds. Faster frontier algorithms have additional assumptions; this handbook does not claim the active implementation uses one. [CRHC and safety shields](22-crhc-and-safety-shields.md) explains where filtering belongs.

## What a complete algorithm explanation still needs at implementation time

Bind each procedure to the current source and exact owning contract. Record concurrency, allocation, replay/recovery ownership, malformed inputs, and resource limits. Test the result using independent properties: edge-order validity, independently calculated formula cases, preserved alternative support, and explicit safety-veto behavior. Do not relabel these educational procedures as runtime or formal acceptance evidence.

**Sources:** [P2](../../specs/core-problems/02_Problem_2_Independence_Definition.md), sections 3–5; [P3](../../specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md); [P4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md), section 11.4; [P7 detailed](../../specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md), sections 2.8 and 2.11; [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0014, ADR-0018, ADR-0021.

<!-- learning-navigation:start -->
---

[Previous: 19](19-optional-advanced-reference.md) · [Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 21](21-atms-support-and-proof-bases.md)
<!-- learning-navigation:end -->
