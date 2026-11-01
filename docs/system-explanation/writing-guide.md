# How we write clear explanations

**Audience:** our team, from a reader new to the project to someone ready to inspect contracts and tests. **Research checked:** 30 October 2026. **Purpose:** keep this local explanation collection useful as it grows.

## The approach

There is no single best documentation format for every reader. For this folder, use a gradual path: purpose → terms → system picture → one event → interfaces → trust and failures → advanced reasoning → proof. Introduce necessary detail when the reader has enough context to understand it.

## What the online research contributes

| Primary source | Guidance it provides | How this folder applies it |
|---|---|---|
| [Diátaxis: documentation needs](https://diataxis.fr/) and [explanation](https://diataxis.fr/explanation/) | Understanding, task instructions, learning exercises, and lookup material serve different reader needs | Most chapters explain why/how the system fits together; exact contracts and runbooks stay linked in their own locations |
| [C4 model: diagrams](https://c4model.com/diagrams) | Use levels of zoom suited to the audience; include only useful levels | Start with a small system picture, then show responsibilities and boundaries before implementation details |
| [arc42: runtime view](https://docs.arc42.org/section-6/) | Explain representative scenarios, interactions, and relevant error cases | Carry one event through the components and show where the path can stop |
| [Google Technical Writing: audience](https://developers.google.com/tech-writing/one/audience) | Fill the gap between what readers know and what they need | Define unfamiliar terms at first use and offer advanced references after the simple explanation |
| [Google style-guide highlights](https://developers.google.com/style/highlights) | Prefer active voice, accessible language, descriptive links, and ordered steps for sequences | Name the actor, use plain sentences, and number flows |

This is an adaptation of those approaches, not a claim that we fully implement each framework. Online searches used generic documentation topics. Proprietary project content stays local.

## A useful chapter pattern

1. **Answer the main question immediately.** Begin with two or three sentences a new reader can understand.
2. **Give one concrete example.** Identify the actor, input, decision, and result.
3. **Show the relevant structure or sequence.** Use a small table, numbered flow, or diagram when it helps.
4. **Explain the boundary or failure.** Say what is checked and what happens when it cannot pass.
5. **Offer deeper detail separately.** Put formulas, exact schema fields, and implementation references after the explanation or behind links.
6. **State the evidence scope.** Label intended design, illustrative example, source inspection, or executed test accurately.
7. **Link the source and the next topic.** Make it easy to continue without searching the repository.

The [template](templates/explanation-template.md) is a starting point. Remove sections that do not help explain the topic.

## Keep the language simple and the meaning exact

Use one main topic per page. Explain a term before relying on it. Prefer “the target checks whether the permission has expired” to “perform temporal authorization validation.” Keep exact technical names next to the plain explanation when readers will need them in source or specifications.

Use an analogy only if it clarifies the idea, and explain where it stops applying. A signed statement is not automatically truthful; a reversible restriction is not automatically harmless. Keep those boundaries intact even in the simplest chapter.

Default to a few minutes of reading per chapter. Split a chapter when it answers several independent questions. Length is a local editing guideline, not a rule from the research sources.

## Diagrams

Use Mermaid or text diagrams that remain local and editable. Give each diagram a plain-language explanation. Label arrows with what crosses the boundary. Separate a picture of responsibilities from a sequence of events. Title conceptual diagrams as design views; use execution evidence for runtime claims. Do not require a remote renderer.

## Keep documents accurate over time

Link to one canonical definition instead of copying a full schema into several chapters. Follow accepted ADRs before older design summaries. Date changing status claims and identify their source revision or record. If source and design differ, describe the difference explicitly rather than quietly updating one to match the other.

When adding a chapter, update the reading guide, glossary as needed, and source map. Run local link checks and the required repository checks. Keep examples fictional and credential-free. Avoid executable operational steps unless they belong to a separately verified how-to guide.

## Reader review

A reader should be able to answer: What is this for? Who does the work? What enters and leaves? What can be rejected? Where is the authority boundary? What is intended versus demonstrated? Where do I read more?

Check whether the chapter can be understood using only its listed prerequisites. A reader review can find ambiguity; it does not establish implementation correctness or replace runtime tests.

## Use visual forms for different questions

| Question | Appropriate form | What to label |
|---|---|---|
| Who interacts with the system? | Context diagram | Actors, system boundary, information exchanged |
| Where are privileges separated? | Trust-zone or deployment diagram | Process/zone responsibility and the crossing contract |
| What happens first and next? | Sequence diagram or numbered flow | Actors, messages, order, rejection/unknown outcomes |
| What information changes? | Object lifecycle or field table | Producer, consumer, preserved meaning, validation |
| What can be rejected? | Decision tree | Preconditions, denial path, allowed scope |
| What changes during interruption? | State-transition view | Transition trigger, recovery validation, unresolved state |
| What shares a source or dependency? | Directed graph | Exact edge meaning; derivation is not physical causation |
| How do requirements compare? | Numeric table plus chart | Units, specification source, requirement/measurement label |
| What can a result prove? | Evidence ladder or matrix | Scope, oracle, environment, explicit exclusions |

Make every image understandable without color alone. Keep a text explanation and table values available. Keep SVGs and editable source together so readers can inspect or reuse a diagram without a hosted service.

## Skills and plugin use for this edition

The documentation coauthoring skill supplies context/structure and fresh-reader checking. The local Graphify skill supplies navigation only; important definitions are checked in canonical documents, and selected source pointers remain source-inspection evidence. The PDF skill supplies local generation and visual verification of the printable artifact.

The Context7 plugin was used only for public [Mermaid documentation](https://mermaid.js.org/intro/) and diagram syntax references. Project text and diagram content were not sent to a remote diagram-generation board. Installed local rendering dependencies produce the visual assets without CDN fonts or runtime network requests. Codex's local workspace tools locate bundled dependencies and open the finished artifact.

## Keep every page connected

Each chapter needs home, previous/next, glossary, source-map, and relevant topic links. The learning map groups the chapters by reader goal. The diagram catalogue links each asset back to the chapter that explains it. Generated HTML maps Markdown links to chapter anchors while keeping canonical source links available.

The editable template remains clearly marked as a template, so its prompts are not mistaken for unfinished chapter content. Add a chapter to the index and navigation at the same time as its text.

## Rebuild and validate artifacts

The local build scripts under [tools](tools/) use the installed Codex dependency bundle. They do not install packages, fetch content, or publish anything. Run the documented commands in [the tools guide](tools/README.md), then inspect the generated handbook and representative PDF pages.

The artifact checks should cover: every local link and chapter anchor, all diagram renders, search/navigation behavior, the fictional admission example, readable wide tables, narrow layouts, printable output, and absence of runtime network requests. Run the required repository verification and recorder tests separately. Keep full-system/kernel/performance checks labelled `NOT_RUN` for a documentation-only task.

## Editing for depth without unnecessary complexity

Depth comes from answering the next natural question, not from adding more acronyms. Explain the simple idea, then its mechanism, example, failure, and limits. Use tables where items are parallel and prose where the reasoning is connected. Preserve technical distinctions even when the sentence becomes shorter.

For each chapter, ask a beginner to explain it back, then ask a skeptical reader for a counterexample. If the beginner cannot follow the actor/input/result, add a concrete example. If the skeptical reader can turn the prose into an overclaim, tighten its scope and source. The [teaching kit](16-explain-the-project.md) supplies prompts and an assessment rubric.
