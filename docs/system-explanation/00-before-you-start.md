# 00 — Before you start: the computer and security basics

[Home](README.md) · **Level: no prior knowledge required** · **Scope: introductory concepts and intended project design**

You do not need to know Linux, cryptography, or distributed systems to begin. This chapter explains the ideas the rest of the guide builds on. Read slowly the first time; use the glossary when you meet a word again.

## What a computer is doing while a service runs

A program is stored instructions. A **process** is a running instance of a program, with memory, an identity, and operating-system resources. Running the same program twice can create two different processes. A **service** is a program kept running to provide a function, such as handling orders. A **workload** is the program or group of programs we want to manage and protect.

The **operating system**, or OS, manages the machine. Its central privileged part is the **kernel**. Programs normally ask the kernel to do sensitive work, such as open a file or create a network connection. Such a request is called a **system call**, often shortened to syscall. A request can fail, so an attempted operation and a completed operation are different facts.

| Everyday question | Technical word | Why it matters here |
|---|---|---|
| What is running? | Process or workload | The system needs a precise target |
| Who manages access to the machine? | Kernel | Observation and enforcement meet OS mechanisms |
| What did the program ask to do? | System call | An attempted connection can become an observation |
| Which running instance is it? | Process identity | A reused number must not refer to the wrong process |
| What is happening on another machine? | Remote evidence | Information crosses an additional trust boundary |

## Privilege is permission, not intelligence

A privileged process can perform operations an ordinary process cannot. A program being sophisticated does not mean it should receive more privilege. In K-ARGUS, the analytical component does difficult reasoning while remaining unprivileged. Small, constrained components handle the sensitive boundaries.

An **operating-system identity** is the user/group context a process runs under. A Linux capability is a limited unit of OS privilege. This differs from the project's **capability token**, which is a signed application-level permission for a particular action. The shared word does not make them interchangeable.

## What “network” means

A network lets computers exchange messages. A **node** is a participating machine; a **peer** is another participant it communicates with. A **socket** is a communication endpoint. A Unix domain socket, or UDS, is normally used between local processes. A network socket can connect machines.

Sending a message does not mean the other machine received it. Receiving bytes does not mean the message was accepted. Acceptance does not mean analysis finished. Finishing analysis does not mean an action happened. These distinctions become important in [mesh and recovery](08-mesh-and-recovery.md).

## What a security system can observe

A **threat** is a potential source of harm to protected goals. **Malicious** behavior is behavior intended to cause harm or violate the allowed rules. A **compromise** means that an attacker has obtained unauthorized control or access within a stated scope, such as a workload, credential, or host. A suspicious occurrence can be a clue without establishing any of those conclusions.

**Linux** is the operating-system family targeted by this project's kernel mechanisms. A **hook** is a defined place in an execution path where the OS lets a mechanism observe an operation or apply a check. Different hooks expose different facts and authority. eBPF programs run only under the supported attachment and verifier rules; a hook is not a promise of unlimited observation or control.

A sensor has a particular view. For example, an OS hook may see that a process attempted a connection. It does not thereby know the operator's intent, whether every byte was delivered, or whether a compromise occurred. The meaning of the observation depends on the hook, fields, event result, and surrounding context.

**Telemetry** is information collected about activity. A **security event** is an occurrence relevant to security analysis. Neither term means that the event is an attack. Normal programs also start processes, read files, and connect to servers.

## Security has several goals

| Goal | Plain meaning | Example concern |
|---|---|---|
| Confidentiality | Keep sensitive information within its allowed audience | Do not expose signing keys or proprietary evidence |
| Integrity | Detect or prevent unauthorized alteration | A signed statement must not silently change |
| Availability | Keep required functions usable | Containment must consider dependent services |
| Authenticity | Check a claimed identity or origin | Verify the expected sender's signature |
| Accountability | Retain an attributable record | Explain why a proposal was denied or an action attempted |
| Safety | Keep effects within protected constraints | A security response must not waive critical operational limits |

A system can improve one goal while damaging another. Blocking every connection might stop some attacks but also stop the business. This project requires explicit safety and availability constraints alongside security reasoning.

## Cryptography in three steps

**A hash** produces a fixed-size digest of bytes. It helps detect changes when compared against a trusted digest. A hash alone does not identify a trustworthy sender.

**A digital signature** uses a private signing key and can be checked using the corresponding public verification key. It supports a claim about the signed bytes and signing identity. It does not independently establish that the signer told the truth. The private key must stay private; public verification material can be distributed according to policy.

**Encryption** protects confidentiality in transit or storage under its protocol. A secure transport and a signed evidence statement solve related but different problems. A message can be securely transported and still contain a false report.

For this project, cryptographic primitives come from approved libraries and contracts. The guide explains their roles; it does not teach you to invent new algorithms.

## Data, information, interpretation, permission, effect

Imagine a building with a sensor, an analyst, an authorization desk, and a guarded door. The sensor reports a door opening. The analyst interprets the event. The authorization desk may approve a limited response. The guard checks the approval and current conditions at that particular door. Afterwards someone checks what actually happened.

The analogy explains separation of responsibilities. It does not imply that a signature proves a physical observation, that every response is safe, or that a remote desk can force the guard to act. The exact digital rules are stricter than the analogy.

![Learning dependencies from basic computer concepts to a defensible project explanation](diagrams/learning-path.svg)

Read this map as prerequisites rather than a deployment diagram. The first concepts make the later boundaries understandable. Return to [the full learning map](learning-map.md) when choosing a route.

## A few distinctions to keep in your own explanations

- A program file and a running process are different things.
- An attempted operation and a successful effect are different facts.
- A message sender and the workload described by the message are different identities.
- A report and an assessment are different objects.
- An authorization and an executed action are different milestones.
- A design requirement and a demonstrated result are different claims.

## Teach it back

**Prompt:** “Why do we need several components when one program could observe and react?”

**Answer to aim for:** “Separate components reduce the authority given to the part that interprets complicated, potentially hostile information. Observation becomes evidence; analysis produces a proposal; permission and target checks come separately. Each boundary has its own checks and failure rules.”

## Further reading

Continue with [01 — Summary](01-summary.md), then [02 — Core concepts](02-core-concepts.md). Technical readers can use the [source map](source-map.md). Project-specific grounding: [foundation architecture](../../specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), sections 4–9 and 17–18; [security foundation](../../specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md), sections 0–4; [operating contract](../../AGENTS.md), sections 0 and 5.

<!-- learning-navigation:start -->
---

[Start here](README.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 01](01-summary.md)
<!-- learning-navigation:end -->
