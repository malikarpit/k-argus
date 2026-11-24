# Verification record

## ARM64 mesh receipts after cold reboot · 22 November 2026

The pinned debug package stalled in instruction page-fault reclaim before listener readiness on a fresh cold-boot repeat. Replacing only the mesh executable with an optimized build opened the listener after reboot. The next frame entered the WAL as pending, and the sender timed out before a transport ACK. Process memory inspection attributed 12 MiB to anonymous transparent huge pages, equal to the service's soft memory threshold.

The mesh now disables transparent huge pages for its Linux process before Tokio starts. A fresh internal ARM64 candidate replaced only that executable in the optimized package. In an isolated Ubuntu 26.04.1 guest, it kept the shipped 12 MiB `MemoryHigh`, 16 MiB `MemoryMax` and 10% CPU quota. The old journal and archive hashes matched across the reboot. A new signed observation received an Accepted ACK. Independent verification joined the exact signed frame to the durable WAL, assessor archive and both checkpoints on the actual console API. The new service invocation returned an empty receipt sample before the observation arrived.

The first successful guest used a RAM-backed disk. A second clean lifecycle with the exact same candidate passed on host-backed storage, matching the failure controls. Across 35 post-reboot samples per run, current cgroup usage peaked at 6,819,840 bytes on RAM-backed storage and 6,799,360 bytes on host-backed storage. Both samples reported zero `MemoryHigh` events, direct scans and OOM kills. CPU throttling still occurred. The internal package combines retained ARM64 artifacts with the rebuilt mesh. Release qualification, fleet behavior and formal performance testing remain open. [ARM64 cold-boot evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-mesh-cold-boot-pressure.json)

## ARM64 persistent package and reboot · 22 November 2026

The historical ARM64 package contained Mach-O executables and predated the receipt-enabled mesh unit. The package builder and verifier now require each executable to have a compatible ELF64 header and machine type. The verifier rejected the historical package and passed an internal candidate built from pinned native artifacts. The candidate combined retained ARM64 builds and was installed with `dpkg` in a disposable Ubuntu 26.04.1 guest without package repository access.

Before reboot, the actual console API displayed both receiver checkpoints for one benign synthetic observation. The sender accepted the transport ACK. Independent readback matched the exact receiver journal frame and assessor archive. The kernel boot identity changed across a stop and boot cycle. The package remained installed, the enabled mesh unit started automatically, the prior WAL and archive hashes matched, and the unprivileged API returned an empty feed for the new invocation.

The second observation completed mutual TLS and stalled before a transport ACK. There was no new custody record. Two mesh workers were in `mem_cgroup_handle_over_high` and the mesh cgroup held 13,602,816 bytes against the shipped 12 MiB `MemoryHigh` and 16 MiB `MemoryMax`. Memory pressure and CPU throttling were observed during the stall. The cause remains open. Service limits stayed at their shipped values. The sender and services were stopped, test private keys were removed, and the disposable guest was retained in the stopped state. [ARM64 package and reboot evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-package-reboot.json)

## Shipped mesh unit startup and restart on ARM64 · 22 November 2026

The ARM64 guest ran the byte-identical shipped mesh unit and the pinned native binary at their standard paths. The check used temporary enrollment, a runtime account, and a systemd drop-in for loopback-only networking and time limits. The process ran with the shipped user's identity, filesystem protections and resource limits. Independent kernel listener inspection matched both TCP and observer ingress to the service PID before and after restart.

Two distinct benign synthetic observations received authenticated transport ACKs. The independent verifier matched each DSSE signature, exact receiver journal frame and committed assessor request. Restart kept the same durable state directory and created a new PID and systemd invocation. The unprivileged API returned two receipt checkpoints for the first frame, an empty sample for the new invocation while the old sample was still within its time-to-live, and two checkpoints for the new frame. The API withdrew the feed when the service stopped and returned offline when the guest stopped.

Chrome replayed the five captured API responses at 320 px and confirmed the old digest disappeared, the new digest appeared and the retained index stayed available. Cleanup initially found private assessor housekeeping files in the test runtime directory. Ownership and listener readback verified they belonged to the stopped test process before removal. The standard paths and runtime account were restored, and both ARM64 guests were stopped. Persistent packaging, reboot and fleet behavior were outside this check. [Shipped unit restart evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-shipped-mesh-restart.json)

## Live mesh receipt feed on ARM64 · 22 November 2026

Evidence displays three checkpoint types from the local mesh service. A peer ACK means the sender accepted and journaled an authenticated ACK. Durable mesh custody means the receiver committed the exact frame. Assessor custody means the receiver checked a KMR2 receipt against the exact request, work identity and receiver boot. A BLAKE3 digest identifies the exact frame at each checkpoint. These rows carry no authorization, target effect or graph projection claim.

The mesh service publishes an allowlisted JSON sample about every two seconds in a dedicated runtime directory. The collector checks file ownership, rejects symlinks and binds the snapshot to the active mesh PID and systemd invocation. The API expires each checkpoint after 30 seconds and withdraws an expired or unavailable source. A sample holds up to 16 checkpoints and can omit earlier or contended observations. The retained Evidence index remains available offline.

A two-kernel ARM64 trace matched six sampled frame digests across all three checkpoints to raw Accepted ACKs, the receiver journal, assessor archives and KMR2 receipts. The controlled workload marker also passed the durable custody oracle. Its receiver display rows were outside the bounded sample. Both guest configurations were restored and both guests stopped. A separate ARM64 loopback run delivered the receiver's live custody and assessor receipt to the actual console API as an unprivileged collector. Chrome replayed that API sample and verified both row and source expiry at 320 px. [Scoped live receipt evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-live-mesh-receipts.json)

## ARM64 kernel observation across two guests · 22 November 2026

One verified `/usr/bin/sleep` execution observation crossed from kargus-demo to kargus-vm through mutually authenticated TLS 1.3 over local SSH forwards. Both guests ran AArch64 Linux with distinct boot identities. The test used the pinned ARM64 artifacts from D10/M2. The sender ran the observer, assessor and mesh processes. The receiver ran the assessor and mesh processes.

The independent verifier bound the original observer-signed DSSE envelope to the outbound frame and raw Accepted peer ACK. It matched the exact frame in the receiver journal to the assessor's committed archive and the raw KMR2 Retained receipt. The verification selected the bounded workload marker by its process identity and signature. Incidental observations were outside this join. [Cross-kernel ARM64 custody evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-cross-kernel-custody.json)

The Evidence index now opens the fresh trace at `#/evidence/path/arm64-a-to-b` in both entry points. The workbench shows the signed observation, peer ACK, mesh custody and assessor receipt as separate steps. The route labels the capture as retained and shows remote graph projection as unverified. The sampled live inspector still has no receipt feed, and its API returned offline after guest shutdown.

Chrome passed 133 served and 135 standalone interaction assertions with zero runtime errors, including the ARM64 route at 320 px. Node passed 74 checks with two platform skips. Both guest configurations matched their originals after shutdown and both guests were stopped. Owned resource teardown passed. The driver returned 1 because an exact comparison found three pre-existing transient systemd program IDs gone on each guest. Neither guest had an added program, map or link ID. The reverse route, persistent installation, performance and live receipt ingestion were outside this check.

## ARM64 authenticated peer-to-assessor custody · 22 November 2026

One synthetic V1 execution observation crossed a mutually authenticated TLS 1.3 session between two test SPIFFE identities on one AArch64 Linux 6.8.0-149-generic kernel. The sender, mesh receiver, and assessor used distinct unprivileged UIDs. The run used a private loopback namespace, disposable credentials, and temporary state on the guest filesystem.

The native sender validated an Accepted ACK bound to the exact message ID and sequence dot. The offline verifier checked the DSSE signature with OpenSSL, reconstructed the assessor request from the committed receiver journal, and matched it byte for byte to the assessor archive after shutdown. The receiver recorded Downstream Owned and captured a KMR2 Retained receipt with the same work ID and request digest. The admitted observation carried zero local action authority.

The single ACK round trip was 48.655 ms against the 2 ms target. The run provides no performance qualification. Live kernel observation, graph projection, a second kernel, a persistent installation, and ingestion of this trace by the console API remain open. Both guests were stopped after the temporary paths and listener were verified absent. [ARM64 custody evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-peer-assessor-custody.json)

## ARM64 mesh, authority and PEP listener ownership · 22 November 2026

Three checksum-verified ARM64 binaries from the retained local build were staged on the existing AArch64 Linux 6.8.0-149-generic guest. Each ran in its own temporary systemd unit and private network namespace, one service at a time. The PEP used dry-run with cgroup writes unavailable. The mesh TCP bind was loopback-only inside its namespace. Test keys and state were temporary. No sender or client connected.

| Unix path | Service matched by kernel listener, main PID, systemd cgroup and socket-file UID | Unprivileged collector |
| --- | --- | --- |
| /run/kargus/mesh-ingress.sock | kargus-mesh | Unavailable |
| /run/kargus/kargus-auth.sock | kargus-auth | Unavailable |
| /run/kargus/kargus-pep.sock | kargus-pep | Unavailable |

The independent namespace-aware socket inventory saw exactly one matching listener for each path. Each sample showed an active service in the actual console inspection response. The shared runtime directory was 0750, so the collector reported all three paths under that directory as unavailable while the selected service ran. The collector did not infer listener ownership or peer authentication from filesystem metadata.

Initial cleanup stopped the services and removed the binaries, but five macOS archive metadata files remained in the temporary directory. A brief second boot removed those exact files and verified the temporary paths, credentials and units were absent. All five expected endpoints were absent after cleanup. Both Lima guests stopped normally. [Scoped ARM64 evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-mesh-authority-pep-listeners.json)

Together with the separate assessor pass, all five socket owners have been verified in scoped runs. Durable installation, concurrent operation, mTLS peer authentication and live application receipts remain unverified.

## ARM64 assessor listener ownership · 22 November 2026

The normal AArch64 Linux 6.8.0-149-generic guest ran a checksum-matched assessor build under a temporary systemd configuration. The staged service used a transient identity, private network namespace, public verification material, and no senders. Its memory ceiling was 32 MiB. The first start from /run failed with systemd 203/EXEC because /run is mounted noexec. Restaging the same binary in a new executable directory allowed startup with configuration and service state in /run.

The independent kernel inventory found one listener at each assessor path, obs.sock and mesh.sock. Both matched the same systemd main PID and cgroup. The process UID matched the owner of both socket files. The files used mode 0660 and the directory used mode 0750. The unprivileged collector reported both paths as unavailable, rather than absent. Chrome agreed with the actual console API, showing two unavailable paths and three absent paths. No active peer or delivery result was inferred.

The temporary stage was stopped and its files were removed. The last cleanup command returned an error when attempting to reset failure state for an unloaded unit. Independent readback then found the original assessor unit loaded, disabled, inactive and without a main PID, with all five paths absent. Both Lima guests were stopped at the end, and the offline API withdrew all endpoint readings. [Scoped ownership evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-assessor-listener-ownership.json)

This pass verifies the two assessor listeners for the temporary stack. Durable installation and the authority, mesh gateway, and PEP listener checks remain open. No peer sessions or receipts were exercised.

## Normal ARM64 guest endpoint baseline · 22 November 2026

The existing kargus-demo guest booted normally on AArch64 Linux 6.8.0-149-generic. The kernel listener inventory and file metadata showed all five configured paths absent. systemd loaded only the assessor among the expected socket owners. Its temporary startup failed before spawning the process because the installed unit requires /etc/kargus/kargus-assess.env, which was absent. The assessor binary and desired-state file were also absent. The authority, target PEP and mesh service units were missing.

The real console API reported the assessor as failed and all five paths as absent. Chrome displayed the same five states without intercepting the API response and kept live peer coverage unavailable. After shutdown, the API returned offline and omitted current socket readings. Both Lima guests were stopped at the end of the check. [Normal-boot evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-installed-endpoints.json)

Positive listener ownership remains blocked by the installed stack. Verification requires the intended build, configuration and service units on the ARM64 guest. Peer authentication and live receipts require their own observations.

## ARM64 Linux endpoint collector · 22 November 2026

The exact guest collector passed on AArch64 Linux 6.8.0-147-generic under UID 65534. A 512 MiB diagnostic VM booted the retained kernel directly with the existing disk attached read-only and no network devices or shared directories. The guest mounted the ext4 root read-only without journal replay and mounted /run as tmpfs. Both the guest and host launcher exited zero. Lima reported both normal guests stopped afterward. Disk metadata and control-file fingerprints matched before and after. The init shell logged a missing early /dev/null before mounting devtmpfs. The test then ran and powered off normally. [Scoped ARM64 evidence](../../docs/architecture-gap-and-evolution/display-layer/verification/2026-11-22-arm64-endpoint-collector.json)

| Scenario | Result |
| --- | --- |
| Empty fixture directories | All five paths absent |
| Listening Unix socket | Socket entry present |
| Same pathname after listener closed | Socket entry still present. The path was absent from the kernel Unix socket table |
| Leaf symlink or regular file | Unexpected file type. The file-content canary was absent from the exported sample |
| Permission-denied or symlinked parent directory | Its paths were unavailable |

The actual ARM64 sample passed the Node inspection projection and browser response validator. Chrome replayed it as a controlled API response and displayed all five expected path states. An expired replay cleared all five states. This confirms the collector against Linux filesystem behavior and the display against its captured output. A normal Lima/systemd boot, actual installed socket ownership, live peer authentication, and live receipts remain outside this diagnostic result.

## D17/M1 authorization and recovery trace · 21 November 2026

Decisions and the Overview timing panel now link to a separate recorded D17/M1 trace. It shows the four original signed frames matched to assessor custody, reconstructed approval, one fresh challenge, three authority refusals, the recorded target admission, and the matched same-lease recovery. Independent freezer samples showed unfrozen → frozen → unfrozen, with heartbeat 3 → 4 after thaw. The target reported 3.793232 ms for this run against the 2 ms stage budget. Separate grant and kernel commit receipts and independent capability signature verification remain unavailable.

The build pins the coordinator receipt and distinct verifier bytes, reconciles their run, archive and observed facts, and exposes only allowlisted values. Tests rejected changed receipt bytes, a D26 run substitution, and altered recovery data. The browser exposes no raw proposal ID, original evidence ID, or archive digest from the retained source.

Node passed 73 tests with two Linux-only skips. Chrome passed 129 served and 131 standalone interaction checks plus 107 standalone destination checks with zero runtime errors. A direct served-route check confirmed no collector API request and verified layout and expanded digest wrapping from 320 to 1440 px in both themes. Both ARM64 guests stayed stopped while the host had less than 250 MiB free, so native endpoint verification remains open.

## Exact target receipt binding · 21 November 2026

The retained D26/M1 cases now carry matching target outcomes from the accepted D25/M1 distinct verifier. The build checks the D26 packet and acceptance binding, the D25 acceptance and report digests, then matches the exact scenario, run, capture archive, hashed target anchor, and observation. Tests rejected swapped cases, changed receipt bytes, and a relabeled acceptance path. The projection excludes raw target anchors, boot IDs, and archive fingerprints.

The normal case shows D25/M1 target-reported actuation of 3.321417 ms and target status `FullyThawed`. Independent same-process recovery remains separately visible. The refusal shows its verified target outcome and sampled unfrozen window. The separate issuer, kernel and recovery authorization receipts remain unavailable. The case handoff records the verifier digest.

Node passed 72 tests with two Linux-only skips. Chrome passed 121 served and 123 offline interaction checks with zero runtime errors, plus 100 offline destination checks. The ARM64 Linux endpoint verification stayed open with both guests stopped and the host below 200 MiB free during preflight.

## Decisions and recovery · 21 November 2026

The default Decisions destination renders the two hash-bound D26/M1 cases with separate fields for target verdict, independent physical observation, and recovery. Filters open the exact native case at its target decision. The case chain and read-only handoff identify the separate recovery grant as unavailable alongside the missing issuer and kernel receipts. Event loss remains unknown. Enforcement coverage links to the retained index, and the synthetic admission checklist has a separate labeled route.

Chrome checked both entry points, exact case navigation, retained queries, focused-row return, and the explicit receipt states. The served and offline suites passed 119 and 121 interaction assertions, respectively, and each passed 100 destination assertions with zero runtime console errors. A geometry check covered four decision routes at five widths in both themes. Node passed 71 tests with two Linux-only skips.

The ARM64 Linux endpoint verification remains open. Both existing guests stayed stopped and host free space was below 500 MiB. This pass used retained evidence and host-side UI tests. Live decision, commitment and recovery feeds and D27/M4 production display acceptance remain open.

## Endpoint inspection · 21 November 2026

Coverage → Endpoints compares five paths from the shipped units with the filesystem metadata visible to the local collector. It distinguishes a socket entry, an absent path, an unexpected type, and an unavailable read. The collector uses fixed directory and leaf names with no symlink traversal or socket connections. The response contains logical IDs and typed states only. Peer and receipt panels disclose the missing live sources and link to retained cross-kernel traces.

On the ARM64 macOS host, the collector fixture created and closed a real Unix socket and independently inspected the pathname it left behind. A symlink at a leaf produced an unexpected type. A symlink replacing its parent directory produced unavailable readings. A regular file containing a marker produced an unexpected type without exporting content. Tests also checked complete response keys, invalid states, independent systemd failure, and 30-second expiry.

Chrome passed 110 served and 112 standalone interaction assertions and 86 destination assertions per entry point. A controlled collector response exercised all path states, stale and stopped transitions, and focus preservation during refresh. The endpoint layout check covered five viewport widths in both themes. Node passed 70 tests with two Linux-only skips. The test command needed temporary local socket-bind permission in the desktop sandbox.

Both ARM64 Lima guests were stopped during this pass. The path view and contract were verified on the host and against controlled browser responses. Live guest path availability, listener health, peer authentication, live receipts, and D27/M4 production display acceptance remain open.

## Retained evidence paths · 21 November 2026

The Evidence destination opens a sortable index of six retained records. Its two D12/M2 paths follow signed exec evidence through peer admission acknowledgement, verified receiver custody, and a committed remote exec revision. The two cases and two fleet runs open their own source views. The synthetic DSSE ledger has a separate labeled route. The D07/M3 fleet inspector identifies its receipt counts as aggregates.

The build validates the accepted D12/M2 report and coordinator receipt digests. Each directional path uses hashed event and process references, the verified receiver work ID and request fingerprint. Tests compare these fields with the original report, reject changed source bytes, and confirm that raw envelopes, transport frames, process paths, and boot identities are excluded. The inspector shows parent lineage, live endpoint status, and assessment/effect as unavailable or unconfirmed.

Chrome verified reference filtering, exact directional routes, evidence disclosure, focused-row return, and Browser Back. The served and standalone suites passed 105 and 107 interaction assertions and 79 destination assertions per entry point, with zero runtime errors. An independent browser geometry check covered the index and detail across five widths per theme. Node passed 68 tests with two Linux-only skips.

This is a retained evidence projection. Live endpoint and evidence sources, wider process lineage and D27/M4 production display acceptance remain open.

## Analyst Overview · 21 November 2026

The default Overview opens with a retained investigation queue and collector availability. The queue links to the burst receipt gap, presenter refusal audit, and independent freeze and thaw observation. Query and focus return with the analyst after inspecting a record. The synthetic Overview has a separate route with a visible source label.

D07/M3 supplies the burst comparison: 1,308 of 1,520 signed records had assessor receipts, with gaps on eight of ten nodes. D17/M1 supplies the retained 3.793232 ms actuation sample against a 2 ms stage budget. The refusal and physical recovery observations come from D26/M1. The screen identifies the selected source and scope for each value.

Chrome passed 90 served and 92 standalone interaction checks and 65 destination checks per entry point, with zero runtime console errors. A separate geometry check passed for five Overview widths from 320 to 1440 px in both themes. Node passed 66 tests with two Linux-only skips. The legacy browser test passed its updated Overview checks and then stopped at the pre-existing Workloads inventory expectation of 10 table rows, where the current page renders 18 across its tables.

These checks support the local read-only workbench. Live incident ingestion, production fleet coverage, runtime performance and D27/M4 display acceptance remain open.

## Console layout and interaction repair · 21 November 2026

The served console's existing Content Security Policy blocked dashboard style attributes. The console now loads the same external panel rules in the served app and standalone build. Chart widths use SVG geometry and badges use theme colors. Both entry points render the repaired layout with the served security policy intact.

The phone header has room for every navigation control, the Evidence digest wraps inside its card, and the replay inspector opens as a modal drawer with keyboard navigation and focus return. The replay slider uses the actual trace steps. The header displays the collector's status and timestamp, and policy reconciliation is explicitly a preview.

Chrome passed 76 served and 78 standalone interaction checks with zero console errors, plus 58 standalone destination checks. The layout sweep covered 12 routes at five widths from 320 px to 1440 px. The legacy browser suite already failed in the pre-edit preview because it expected three Overview rows and received five.

## Assessor tmpfs residency on ARM64 · 21 November 2026

On the same Linux `7.0.0-43-generic` guest, `/run` was tmpfs and no swap devices were active. A read-only residency probe measured the four open v1 storage files and checked their allocated block counts and the assessor cgroup's memory accounting. The probe verified that it could distinguish a sparse hole from an allocated page before sampling the assessor.

| File or cgroup measure | Before workloads | Peak shared-memory sample |
| --- | ---: | ---: |
| Three replay files combined | 13.51 MiB | 13.51 MiB |
| Current-boot custody archive | 0.004 MiB | 3.79 MiB |
| Cgroup shared file memory | 13.52 MiB | 17.30 MiB |
| Total assessor cgroup memory | 20.05 MiB | 31.93 MiB |

The four files accounted for the exact byte count of cgroup shared file memory at both samples. Each replay file held 4.50 MiB. The assessor reached 1,022 memory-high events at the sampled peak. The source zeroes entire replay mappings on creation, which matches the fixed resident footprint. The archive grew during the private phase. Linux accounts tmpfs in the cgroup's file and shared-memory counters. [Linux cgroup v2 memory accounting](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files)

All 450 initial-namespace launches matched explicit refusals. In the private namespace, 250 of 450 launches matched assessor admissions. The five-second quiesce check failed in this repeat, so the scheduled post-quiesce counter comparison could not run. After manual stop, the final observer ledger and the last independent kernel-map read agreed on 3,247 kernel drops.

The next scoped ARM64 comparison should give the replay and custody files disk-backed storage while keeping the Unix socket and service limits fixed. Measure memory pressure and acknowledgements, then verify restart and replay behavior, complete launch coverage, quiesce and live drop-counter convergence. D24/M4 remains open.

## Local egress timing and memory pressure on ARM64 · 20 November 2026

The repeated two-phase workload ran on Linux `7.0.0-43-generic` with the same service limits and 450 launches per namespace at five per second. Temporary timing builds measured the broker's wait for local egress capacity, the Unix-socket request and receipt, and the assessor's receipt handler. The instrumentation ran in the isolated guest. The production service and queue policies stayed at their shipped settings.

| Measurement during the private phase | Result |
| --- | --- |
| Broker frame-capacity waits of at least 5 ms | 105 waits totaling 70.9 s, with a 2.00 s maximum |
| Broker Unix-socket turnaround | 8,107 timed calls, 9.13 ms mean, 105 calls at least 5 ms |
| Assessor receipt handler | 8,093 timed calls, 1.72 ms mean, 13 calls at least 5 ms |

During the stalled phase, an independent kernel stack showed the assessor in `mem_cgroup_handle_over_high` while allocating a Unix-socket send buffer. The assessor cgroup had recorded 801 memory-high events and reached 31.80 MiB against its shipped 24 MiB soft threshold and 32 MiB ceiling. At that sample, it accounted for 17.0 MiB of file memory and 13.9 MiB of anonymous memory. The stack identifies a response-send stall outside the measured handler. The handler also had occasional slow calls. The run did not attribute file memory to individual files.

All 450 initial-namespace launches matched explicit refusals. Of 450 private launches, 244 matched observer exec records and 243 matched assessor admissions. The six hooks quiesced within 0.85 seconds. Four fresh post-quiesce snapshots stayed at a live lower bound of **4,724** across the eight-second wait. The stable independent kernel map and shutdown ledger both reported **4,786**, and the ledger counted **30 broker queue drops**.

Coverage and live counter convergence remain open. The next ARM64 comparison should attribute assessor file memory to its backing files and measure the socket response path under reclaim at the same limits. Keep drop sampling responsive during a full egress queue when verifying the follow-up. D24/M4 remains open.

## Bounded ring-buffer drain on ARM64 · 20 November 2026

The observer sets the 128-record limit inside the libbpf callback for both direct consumption and the idle poll path. The regression reproduced 300 callbacks in one call before the change. The repaired paths returned after 128 callbacks and resumed at the next sample. A callback error at the limit still propagated. The active path still reads memory-mapped ring pages without a per-record syscall.

On the same Linux `7.0.0-43-generic` ARM64 testbed, the re-run kept the shipped limits and two 450-launch workloads at five launches per second. All 450 initial-namespace launches matched explicit namespace refusals. In the private phase, 221 launches matched observer exec records and 215 matched assessor receipts. The scoped coverage check failed.

The native observer confirmed all six hooks quiesced **1.15 seconds** after the request, within the five-second test deadline. The live drop lower bound rose during the run and published **3,329** after the drain. The stable kernel map and final observer ledger both read **3,383**. The last live sample was taken before the final map read and still lagged it. The ledger also recorded **24 broker queue drops**, for **3,407** aggregate losses. The observer cgroup peaked at **12.42 MiB**, with no hard-limit or OOM events in the workload windows. Cleanup verified no added BPF objects.

Timed quiesce passed. Complete coverage and live counter convergence remain open. The local egress path can wait up to two seconds inside a ring callback when its frame pool or queue is full. Measure time spent waiting for a frame and assessor service time under the same load before changing queue policy or moving to D24/M4.

## Paired mount-namespace check on ARM64 · 20 November 2026

The installed observer and assessor ran on Linux `7.0.0-43-generic` ARM64 with the shipped observer limits of 12 MiB `MemoryHigh`, 16 MiB `MemoryMax` and 10% CPU quota. Two unprivileged workloads each completed 450 launches of the same executable at five launches per second. The oracle joined Linux process identity to observer records and assessor receipts using the boot ID, cgroup inode, PID, process birth time and mount namespace.

| Mount namespace | Launches | Matched observer exec records | Matched assessor admissions | Matched namespace rejections |
| --- | ---: | ---: | ---: | ---: |
| Initial (`4026531832`) | 450 | 0 | 0 | 450 |
| Private (`4026532315`) | 450 | 255 | 248 | 0 |

The initial-namespace rejections match the configured dynamic inode floor of `4026531840`. The private workload demonstrates admission in that range and exposes incomplete coverage. Seven launches had an observer exec record without a matching admission receipt, and 195 had neither match. All 248 admissions had distinct event IDs and body digests.

An independent per-CPU map read measured zero kernel drops through the initial phase and 1,739 by the end of the private phase. The observer's live drop lower bound still showed zero at that point and through the last collected sample. The timed quiesce check failed. A subsequent service stop exited cleanly and closed the ledgers, reporting 9,221 kernel drops and 40 broker queue drops across the invocation. The observer cgroup peaked at 12.35 MiB with no hard-limit or OOM events during either workload. It recorded 25 memory-high events and 25 throttled CPU periods across the two measured workload windows.

Guest cleanup restored the original BPF inventory and filesystem permissions. The scoped attribution check confirms the namespace boundary. Coverage, live loss reporting and timed quiesce remain open. Reproduce all three under the admitted workload before proceeding to the D24/M4 nominal and endurance checks.

## Three-minute ARM64 observer check · 20 November 2026

The repaired observer ran one 180-second workload on Linux `7.0.0-43-generic` ARM64. All 900 benign process launches exited successfully. At the shipped 12 MiB soft limit, 16 MiB hard limit and 10% CPU quota, the observer’s sampled workload memory averaged **10.93 MiB** and peaked at **11.44 MiB**. The run-wide peak was **12.25 MiB**. During the workload, memory pressure counters did not increase, no hard-limit or OOM events occurred, and none of 1,568 CPU quota periods were throttled. The observer used 1.67 CPU seconds during the measured window.

The first run exposed an interrupted-poll bug when `SIGUSR1` arrived before the observer checked the quiesce request. The observer now returns to its loop to quiesce the producer. The repeated run detached all six hooks, drained, and closed its broker and egress ledgers. The independent per-CPU map and the shutdown ledger both reported zero kernel drops. Queue and egress drop counts were also zero.

Over the complete observer invocation, the kernel delivered 23,193 records. The broker validated 1,139 and rejected 22,054. The journal attributed 21,607 rejections to the mount-namespace range check and 419 to zero process-birth timestamps. The guest and workload used initial mount namespace `4026531832`, below the validator’s dynamic range. Concurrent logging prevented parsing 28 reason codes. The broker’s 1,139 local egress acknowledgements confirm transport delivery. The workload run did not prove per-process attribution, full-stack throughput, or the 30-minute D24 endurance requirement.

## ARM64 observer workload and restart after repair · 20 November 2026

On the disposable Linux `7.0.0-43-generic` ARM64 guest, the packaged observer and loader ran with 12 MiB `MemoryHigh`, 16 MiB `MemoryMax` and 10% CPU quota. The allocation trace measured roughly 8 MiB in glibc arenas at the start of ingestion and roughly 4 MiB in use. The unit now limits glibc arenas and gives the larger buffers a lower mmap threshold. The final test peaked at **12.50 MiB**, recorded reclaim pressure, and recorded zero hard-limit and OOM events.

The loader provisioned the private bpffs mount for service-group traversal. The observer repinned its own links inside the designated directory. An independent kernel query confirmed that the primary exec link referenced the current deny map with the expected schema. A service-group account could read the pair. An unrelated account could not read either pin, and the other sampled link retained owner-only access.

The Chrome counter rose from zero to 6,249 across the test workload and background guest activity. The API and browser hid the retained snapshot after stop. The restarted observer published a new PID and generation to the API in **5.26 seconds**, and Chrome showed the fresh series. The test established aggregate counter advancement. Per-process attribution and longer-run resource qualification remain open. Both observer instances emitted clean ownership receipts, and the cleanup audit found no added BPF objects.

## ARM64 observer on a BTF-mapping kernel · 20 November 2026

The disposable Ubuntu 26.04 ARM64 guest ran Linux `7.0.0-43-generic` and its packaged libbpf 1.6.3. A direct read-only mapping confirmed the 8,150,518-byte kernel BTF, and the independent sampler saw that file mapped in the observer process. The checksum-matched observer and service units ran at 12 MiB `MemoryHigh`, 16 MiB `MemoryMax` and a 10% CPU quota. After correcting a test installer’s directory mode, the first run connected to the assessor in **0.64 seconds** and produced a metrics file within **2.7 seconds**. Chromium displayed the live observer.

The observer reached the hard ceiling on two runs and the kernel OOM-killed it after roughly 13 and 15 seconds. Before the first kill, the sampler recorded 11.3 MiB of anonymous memory and 4.7 MiB of kernel memory charged to the service. The test stopped before proving counter advancement or a clean restart. On automatic restart, the observer refused the unfinished collector receipt. The API and Chromium withheld the old metrics file while systemd reported failure.

The loader’s group change failed on the fresh installation. A repeat provisioned only the dedicated pin directory for the existing service group. The observer reached native readiness again and hit the same hard ceiling. Its pin attempts reported a read-only path inside the service namespace. The test install was removed and the guest stopped. The cleanup inventory found no added BPF programs, maps or links. Three background systemd programs present before the run had exited.

## ARM64 observer startup under shipped limits · 20 November 2026

On Ubuntu ARM64 with kernel `6.8.0-149-generic`, the installed observer reached native hook attachment and connected to the assessor **41.1 seconds** after systemd started it. The shipped limits were 12 MiB `MemoryHigh`, 16 MiB `MemoryMax` and 10% CPU quota. Chrome displayed the counters after cold startup and withheld the retained snapshot after stop. The stock restart produced no fresh sample within the 110-second inspection window. During restart reclaim, the cgroup reported about 13.8 MiB of anonymous memory and 0.2 MiB of kernel memory.

A separate instrumented run with a temporary 16 MiB soft threshold recorded libbpf 1.3.0 allocating two buffers of 6,989,857 bytes during `bpf_object__load`. Each matched the guest’s kernel BTF file size. Upstream code shows that the buffered parser reads the BTF file into one allocation and copies it into another. The allocations occur before the observer opens its ring reader. [libbpf 1.3.0 BTF parser](https://github.com/libbpf/libbpf/blob/v1.3.0/src/btf.c#L968)

In a guest-only comparison, the observer loaded libbpf 1.6.3 at the shipped resource limits and again entered memory reclaim. An independent read-only mapping of `/sys/kernel/btf/vmlinux` returned `ENODEV`. The library’s memory-mapped path falls back to the buffered parser on that kernel. The next ARM64 comparison needs a kernel with verified BTF mapping support, such as an appropriate Linux 6.18 build. [libbpf 1.6.3 BTF loader](https://github.com/libbpf/libbpf/blob/v1.6.3/src/btf.c#L5064) · [Linux 6.18 BTF mapping implementation](https://github.com/torvalds/linux/blob/v6.18/kernel/bpf/sysfs_btf.c#L16)

## Installed observer telemetry on ARM64 · 20 November 2026

The native loader, observer, assessor and BPF probes built offline on Ubuntu ARM64, kernel `6.8.0-149-generic`. With the shipped limits, the observer stalled in kernel memory reclaim before publishing. A guest-only diagnostic raised `MemoryHigh` from 12 MiB to 16 MiB while retaining the 16 MiB `MemoryMax` and existing CPU quota. The restarted process had no OOM events in the sampled window.

The collector opened the observer’s search-only metrics directory without listing it. In Chrome, the native records received count rose from 6,264 to 6,403 after a benign workload. This is an aggregate count across guest activity. After stop, the snapshot remained on disk while both the API and browser withheld its counters. At the next start the API accepted the new observer PID and generation at a counter value of zero. Chrome displayed the new process and its subsequent count of 173.

The guest’s prior assessor files and BPF filesystem permissions were restored. Pre/post kernel inventories matched by BPF object type, name and tag where applicable. Systemd-owned program IDs changed during daemon reload. The guest returned to its stopped state. Default-config ARM64 service readiness and the full Phase II acceptance remain open.

## Local telemetry · 20 November 2026

The loopback console read two samples from the existing ARM64 Linux guest, at `2026-11-20T08:43:59.730Z` and `2026-11-20T08:44:02.843Z`. Independent reads of `/proc/meminfo` and sysfs matched the API’s MemTotal of 3,999,152 KiB and interface index 2 for eth0. The guest’s total CPU ticks increased by 1,248. Chromium displayed a later reading of 0.12% busy CPU and 300.2 MiB of memory in use. The guest returned to its original stopped state after the check.

The packaged observer adds a local numeric snapshot for a native observer invocation. Eight publisher tests exercise its schema, counter semantics, permissions, symlink handling, atomic replacement and interrupted-write recovery. An offline build in the ARM64 guest passed all 74 observer library and binary tests. The guest did not have the stock observer service installed. Its dashboard correctly withheld broker counters. The Python-to-collector contract and the sampled browser tests exercise populated broker values and independent expiry.

That earlier check verified guest resource and network display end to end and the observer adapter at component level. The later installed-service smoke is recorded above.

## Recorded investigation perspectives · 19 November 2026

The two D26/M1 cases expose the target decision, independent workload observation, and audit result for the selected run. The D07/M3 fleet view compares two separate recorded runs of ten logical nodes across two Linux kernels. The browser retains the selected node across workloads and restores focus to the originating inspection control on return.

| Verification | Result |
| --- | --- |
| Source binding | The builder verified the D07/M3 independent output SHA-256 against its pinned digest and acceptance receipt. The projection test compared every node and both kernel counters in each run against the independent verifier. |
| Nominal and burst | Nominal admitted 240 of 240 signed records. Burst admitted 1,308 of 1,520. Eight nodes had missing receipts, totaling 212. Kernel A and Kernel B each recorded 106 routed losses. |
| Local Node suite | 36 tests passed, including the existing D26/M1 projection and negative tests. |
| Chrome interactions | 310 served and 255 standalone assertions passed, including source transitions, both workload captures, node selection, case perspectives, and return focus. |
| Browser inspection | At 1440 × 900, both kernels, all ten nodes, workload selection and node detail were visible together. |

The capture records delivery during two bounded workloads. Live fleet enrollment and current queue loss still require their own collector readings.

## Running Linux guest sensor check · 19 November 2026

**Result.** The guest kernel, the existing loopback collector and the served Kernel sensors workspace agreed on BPF LSM membership. The existing `kargus-demo` guest started from Stopped using plain Lima startup and returned to Stopped after the check.

| Check | Observation |
| --- | --- |
| Guest source | The normal guest user read `/sys/kernel/security/lsm`. The active list was `lockdown,capability,yama,apparmor,bpf`. |
| Collector | At `2026-11-19T16:38:47.966Z`, the existing inspection endpoint returned `lifecycle=running`, `status=sampled` and `bpfLsm=true`. The service inventory contained one loaded and thirteen missing unit names. |
| Live browser | Local Chrome at 1366 × 768 showed **Enabled** for BPF security module, **Unknown** for attached K-ARGUS hooks and **Unknown** for event loss. |
| Forensic cursor | The browser pinned the reading at `2026-11-19T16:39:25.820Z`. After the collector reported the stopped guest, that exact historical timestamp and its three displayed values persisted. |
| Return to live | After returning to live and refreshing, all three sensor fields showed **Unknown** and the service panel identified the stopped guest. Chrome reported zero console errors. |

This check establishes that the module-membership signal reached the UI from this guest. Hook attachment, event counts, and loss require separate source observations.

## Laptop inspection and case review · 19 November 2026

The seven workspaces share a persistent left rail on laptop screens and a wrapping navigation row at smaller widths. An expanded coverage gap opens its related workspace or the service accounting section. Switching workspaces places keyboard focus on the destination heading. A mix of active and inactive installed units is now explicit in the system verdict.

Kernel sensors separates active BPF LSM membership, K-ARGUS attachment, and event loss. The adapter reads one additional fixed kernel file from a running guest with the existing guest user. Membership can be true, false, or unknown. The regression exercises module present, absent, denied and malformed responses, a failed systemd query alongside a successful kernel read, old responses without membership, and rejection of an invalid field type. The test guest was stopped for the live browser run. Successful kernel reads were exercised with controlled inputs.

Recorded evidence puts the selected finding next to its capture scope and run ID. Operators can compare refusal and recovery and return to the originating inspection. The comparison uses the accepted D26 packet, including the measured unfrozen interval and sampled target heartbeats.

Chrome passed 299 served and 244 standalone assertions. The 35 Node tests passed. The Taste app inspector reported zero failures and zero warnings on the System entry at 1440, 768 and 390 CSS pixels. Visual review also covered the service-failure state and both case views. Chrome provided the browser evidence because the in-app browser was unavailable in this chat. This verification covers the display, adapter behavior and source labeling. Actual guest hook coverage, event loss, and collector overhead still require runtime measurements.

## Enterprise workspaces and reading history · 19 November 2026

**Scope.** DISPLAY-B03/B05/B06, read-only workbench. A workspace is a view of the selected source and time. Service state is evidence about a daemon. The domain-specific feed status describes the availability of actual security observations. The recorded reference in each workspace links to an accepted D26/M1 case with its own scope.

| Operator check | Observed result |
| --- | --- |
| Switch through all seven workspaces. | The global source navigation stays in place. Each domain shows the available service inventory or a reason for its absence. |
| Inspect a historical reading and change workspace while a newer response arrives. | The selected timestamp holds. A controlled response with service readings remains inspectable after a failed inventory. Returning to live restores the latest accepted inventory. |
| Open Enforcement in the built-in browser at 1366 × 768. | The local guest reported stopped. The security feed showed unavailable. The separately labeled recorded case showed the target heartbeat advancing from 2 to 3 and the bystander from 107 to 122. |
| Inspect the standalone file. | Seven workspaces and the native case links work offline. Live sampling and the session cursor require a collector reading. |
| Recheck the existing workbench. | All 33 Node tests passed. Chrome passed 293 served and 240 standalone assertions, including focus and disclosure persistence, systemd failures, stale samples, and laptop navigation. |

**Presentation.** Taste's Framed sheet direction (seed 486774900) retains the existing type and palette. The source switcher and seven workspace destinations occupy separate rows. The selected timestamp remains visible beside the forensic control. The app inspector reported zero failures and zero warnings on the System entry at 1440, 768 and 390 px. The laptop view keeps the guest verdict and evidence gaps together. At narrow widths the destinations wrap before the verdict. The next visual improvement depends on richer domain data, especially the first inspectable kernel event.

**Evidence boundary.** The live route polls the existing Lima/systemd adapter. History is a session-local snapshot of up to 60 distinct collector timestamps. It cannot reconstruct activity between samples. Live kernel events, attributable peer delivery, policy drift, cryptographic verdicts and stage timing require separate read-only exports. Production fleet throughput, monitor resource overhead and end-to-end runtime acceptance were outside this test.

## Independent visual audit closure · 19 November 2026

The audit covered the seven-workspace synthetic prototype and the operator workbench. The following checks exercised the repaired pages in local Chrome.

| Finding | Surface | Repair and verification |
| --- | --- | --- |
| VIS-01 | Prototype · Resources | Both SVG time axes show the selected replay time and IST. Stepping backward and forward updates both labels. |
| VIS-02 | Prototype · Inspector | At laptop width the open record occupies a separate column. Browser bounds confirm the coverage card ends before the inspector begins. Escape returns focus to the receipt. |
| VIS-03 | Prototype · Inspector | At 320 and 390 px an open record sits in page flow above the workspace. The operator can scroll the page and close the record. |
| VIS-04 | Prototype · Data paths | Six boundary buttons fill two rows of three on desktop. |
| VIS-05 | Prototype · Actions | Stage buttons share a minimum height of 64 px, including wrapped labels. The layout test compares all eight rectangles. |
| VIS-06 | Prototype · Mesh and Resources | Static metrics omit the outbound arrow. Record and node drilldowns remain operable. |
| VIS-07 | Prototype · Toolbar | Theme and density retain visible text prefixes at both narrow widths. |
| VIS-08 | Prototype · Overview | Metric labels and values share grid rows. All three value positions match at 320 and 390 px. |
| VIS-09 | Prototype · Mesh | Selecting a node retains the topology above node details. The scoped graph fits in the 1440 × 900 viewport. |
| VIS-10 | Prototype · Overview | The reading order is system status, reporting coverage, current issues, latest decision. The narrow layout follows the same order. |
| VIS-11 | Prototype · Presentation | Header, banner, and content share the presentation width. The full decision trace and target outcome fit on a 1440 × 900 screen at all 20 available steps across containment, veto and partition. The ledger remains available below. |
| VIS-12 | Workbench · System inspection | The service column and coverage panel end on the same baseline in the served and offline workbench. |
| VIS-13 | Workbench · Theme | The button offers **Light mode** in dark mode and **Dark mode** in light mode. Both transitions passed. |
| VIS-14 | Workbench · Replay timeline | Each 12 px event marker sits inside a 24 × 24 px button. Hit tests at the corners and center reach the intended event at 1280 × 720, 1366 × 768 and 1440 × 900. |

The compact prototype also shows its replay progress bar at 320 and 390 px. The outline around the workbench heading in the Resources capture identifies keyboard focus.

Chrome passed 102 prototype assertions, 273 served workbench assertions and 226 offline workbench assertions. The built-in browser separately exercised the workbench theme switch and synthetic replay at 1366 × 768. All 33 workbench Node tests passed. These results cover display behavior. Live incident qualification and physical projector rehearsal require separate evidence.

## Laptop navigation continuity · 19 November 2026

At 1366 × 768 the previous header grew from six controls to nine when entering Synthetic replay. Recorded evidence moved 370 CSS pixels. The global header now exposes the same source destinations and actions throughout the console. Replay has local Dashboard, Operations console and Investigation navigation plus its rail visibility control.

The in-app browser and Chrome exercised System, Recorded evidence, the replay dashboard, Operations console and Investigation at 1280 × 720, 1366 × 768 and 1440 × 900. The regression compares every global button's label, position and dimensions across those transitions, checks the selected source, and checks that the default topology legend and timeline axis are visible at both short laptop heights. Chrome passed 266 served and 219 offline assertions. All 33 Node tests passed.

## In-app dashboard defect audit · 19 November 2026

This audit exercised System, Recorded evidence, the replay dashboard, node anatomy, Fleet, Continuous assurance, Operations and Investigation. The in-app browser supplied the original reproductions and a manual retest at phone and desktop widths. The regression suite also ran against the editable server and the generated offline preview.

| Reproduction | Observed defect | Verified correction |
| --- | --- | --- |
| Open a node's minimap on a phone, select node 07, then choose **Open full node**. | The modal stayed on top of the node it opened. | The drawer closes and keyboard focus moves to the selected node's heading. |
| Open **Section cut**, enter the node and return to the mesh. Separately, choose a node cutaway after inspecting a relay receipt. | The mesh could mark **Deep dive** as selected or render an empty cutaway for a receipt. | Returning restores the mesh mode. Explicit node cutaway selection uses the selected node. |
| Scroll to O6 on the phone node pipeline and select it. | Redraw reset the pipeline scroll offset. The selected button moved past the right edge. | The pipeline preserves its scroll position and exposes the selected stage to assistive technology. |
| Enter Fleet on a phone and try to open assurance records. | The only entry point was in a hidden rail. | Fleet provides a visible route to the existing assurance workspace. |
| Focus an assurance domain tab and use the arrow keys, Home or End. | Selection stayed on the old tab. No tab panel identified the active domain. | Keyboard navigation, focus and the panel's accessible label follow the selected domain, including wraparound. |
| Inspect signed evidence relay hop 2 in Operations and open its replay stage. | The inspector labeled node 07 as the source and the trace heading named node 03 for the current hop. | The receipt identifies observer node 03, sender node 05 and receiver node 07. The trace labels the hop and identifies the original observer's pipeline. |
| Inspect node 07 and compare its local-evidence badge with the reporting feed. | The missing local fixture had a green success badge. | The missing local evidence receives a warning, and the reporting field separately shows the fresh feed. |

Two new domain/render tests reproduced the state and provenance errors before the repairs. The final Node suite passed all 33 tests. Chrome passed 234 served assertions and 187 offline assertions. The in-app browser showed the genuine stopped guest, the bounded recorded refusal, both relay identities, and the corrected node and assurance paths. It reported zero console errors on the final check. Running-service states in the regression suite used controlled browser responses. D27 live incident qualification remains open.

## Taste console review · 19 November 2026

Taste inspected the served System screen at 1440, 768, 390 and 320 CSS pixels. The in-app browser reproduced a wrapped wordmark, two source-navigation rows, hidden collection scope and a Refresh control below the title at 320 px. The corrected phone header fits the three source destinations on one row, keeps the scope visible and aligns Refresh with the title. The 320 px Taste title measurement changed from two lines to one. The dark-mode control exposes its selected state.

Guest state and security posture now have separate headings. The posture control focuses the first visibility-gap disclosure, including when the list is below a long service inventory. On screens up to 980 px wide, the timeline uses a labeled 44 px event selector in place of 12 px plot targets. The selector moves the shared replay clock, keeps keyboard focus and follows the selected branch. Desktop keeps the time plot and offers all branch events in its labeled list.

The final Taste inspection reported zero failures and one desktop alignment warning. At 1440 px the expandable coverage panel and service column ended 82 px apart with the Linux guest stopped. Both columns size to their contents so operators can expand a disclosure independently. The browser regressions passed 216 assertions against the served console and 169 against the offline preview. The Node suite passed 31 tests. This review covers display behavior and leaves live-scenario qualification open.

## Source-to-screen audit · 19 November 2026

The original design asks an inspector to distinguish what a source observed, what an assessor inferred, what the issuer authorized, what the target decided, and what an independent observation establishes about the effect. A service manager can establish process state. An incident or recovery verdict needs its own evidence. This pass compared the rendered console with DOC-01, the Problem 1 object table, ADR-0017, the display specification §§4–7, and the accepted D26/M1 native packet.

| Surface | Defect and correction | Evidence |
| --- | --- | --- |
| System overview | Guest and service state dominated the verdict. The first screen now states that security posture is unknown and identifies the missing live incident, enforcement and recovery inputs. | In-app browser with actual stopped guest |
| Inventory | The browser accepted sampled envelopes with missing fixed units, duplicate units, contradictory lifecycle or malformed accounting fields. The browser now checks the collector's version, identity, required inventory, types, counter bounds, status and reason together. | Collector contract tests and controlled browser responses |
| Source time | A future timestamp could stay current. An accepted sample could outlive 30 seconds while a poll was pending, and a failed fetch erased the previous timestamp. Future readings are rejected, expiry clears current rows at the deadline and a failed refresh preserves the last accepted collector timestamp. A backward host-clock jump also invalidates the collector cache. | Clock-boundary tests and a near-expiry browser sample followed by three invalid responses |
| Service counts | Load errors could count a service as active in the headline and failed in its row. Maintenance escaped the issue filter. Unknown activity could look like an established zero. The overview and filters now share the row classification, name missing units separately and disclose unknown activity. | Unit inventory with masked, maintenance and unknown states |
| Recorded refusal | The headline implied continuous observation. It now describes unfrozen samples across the recorded 100.820 ms window. | Pinned native packet and rendered case |
| Recorded cases | The shared packet digest did not identify the selected run. Source details now include its run ID, configured lease, stage failure count and abort count. Event loss remains unknown. | Both cases compared with distinct packet entries |
| Object pipeline | Zone 0 was labeled O1. The display now identifies the raw kernel observation as O0, explains Zone 1 normalization and sealing and Zone 2 assessment and proposal, and highlights O6 for target commit and effect. The replay still has nine timestamped events. | Problem 1 §3 object table, stage tests and in-app browser |
| Authority lens | A proposal could light a node labeled as a target decision. The lens now follows the cursor from no capability through issuance, admission or veto, commit and effect. | Both lifecycle branches and cursor checks |
| Evidence lens | Signed relays appeared as undirected peer links and their inspectors omitted the relay. The lens now shows direction and replay time. Rewinding before the relay or selecting a lens without that link removes its inspection. | DOM and browser checks against both signed hops |
| Node identity | A hard-coded mount namespace and a parent record's identity fragments appeared as part of a canonical leaf anchor. The leaf now shows its own modeled PID and explicitly marks the five-field identity incomplete. | ADR-0017, fixture and node render |
| Scope and selection | Aggregate-only regions showed a Cell 07 host label. The rail now identifies its cell scope, the region detail label follows its actual coverage and a selected receipt has its own caption. | Region and selection source review, rendered regional regression |

The editable console passed 31 Node tests and 209 Chrome assertions. The rebuilt offline preview passed 162 Chrome assertions. The in-app browser confirmed the real stopped-guest status, the recorded case details, and O0/O6 at their corresponding replay stages. Running-service, invalid-response and expiry cases used controlled local test responses. The UI performs no guest lifecycle operation.

**Open D27 dependency.** The collector reads Lima and bounded systemd fields from one guest. It cannot supply a live incident timeline or verify runtime sensor attachment, loss, process identity, mesh delivery, model outputs, authorization, physical effect, or recovery. The display specification's source matrix distinguishes existing internal and wire data from the sanitized, correlated, read-only export needed by the console. D26/M1 supplies two historical cases. The ten-node replay supplies illustrative data. Live D27 acceptance still needs the export and a source-to-screen check against a running case.

## Dashboard defect pass · 19 November 2026

This pass covered System inspection, Recorded evidence, the replay topology, Operations console, record inspection and trace transitions. It used the Codex in-app browser, the repository browser regression, and the existing read-only loopback collector.

| Defect | Fixed behavior | Verification |
| --- | --- | --- |
| Switching workspaces discarded opened security coverage and recorded provenance details. | Each disclosure retains its last open or closed state across navigation. Reset clears the remembered disclosures. | Reproduced and retested in the in-app browser, with regression coverage for explicit closure. |
| An expanded Operations row still reopened the inspector when clicked again. | The same row collapses its inspector and keeps focus. | Reproduced and retested in-app and in Chrome. |
| Searching could leave the inspector showing a record absent from the filtered results. | A filtered-out record closes while the search keeps focus and caret. | Reproduced and retested in-app and in Chrome. |
| A receipt opened the right replay stage but focused the page heading. Closing replay lost the original row and scroll position. | The selected stage receives focus. Closing replay restores the originating control and scroll position when available. | Reproduced and retested in-app, with desktop and phone browser coverage. |
| Closing the inspector after changing records could return to the first row opened. | Focus returns to the most recently inspected row. | Desktop Chrome regression. |
| The phone node picker started on the current node, so choosing that node again did nothing. | The picker returns to its unselected prompt and can reopen the same node. | Rechecked in-app at 390 CSS pixels, and in Chrome down to 320 pixels. |
| A manual refresh pressed during an automatic request gave no feedback. | The existing request continues and the refresh button shows progress. | Chrome regression using a controlled delayed response. |

The in-app tab returned to System inspection and reported the actual stopped guest. It recorded no console errors in the final checks. Active-service states in Chrome used controlled responses. The pass did not exercise a running Linux service stack or change D27 qualification.

## Service search and inspection · 19 November 2026

The live verdict links directly to units with a reported failure or load problem. The service inventory keeps missing units visible while allowing searches by unit name and filtering by issues, active units, or other states. The compact table shows each unit, state, and last systemd result. Selecting a row opens its exact load state, substate, PID, restarts, memory accounting, cumulative CPU time, and collector timestamp. Missing values remain explicit.

A controlled browser response exercised the issue shortcut, input and focus persistence, service detail expansion and closure, and collector unavailability. When the source became unavailable, the interface removed old service details. At 1024, 390 and 320 CSS pixels, the compact table and expanded detail required no horizontal scrolling. The served browser opened the genuine local collector first. The running-guest states in the UI test came from the controlled response.

## Live overview refinement · 19 November 2026

System inspection puts the current verdict, monitored guest, active service count, and last source check together. Failed and non-active rows precede active units. The operator can filter all units by active or other states while retaining an explicit filtered count. Missing units remain visible in the inventory, since the collector covers multiple deployment profiles. The security visibility panel keeps all nine area labels in view and opens the source requirements on demand.

Chrome verified the real local entry and the offline file. A browser-only test response exercised failed, active and missing unit rendering, number formatting, filters and refresh without changing the collector or booting a guest. Keyboard focus, selected filter and open coverage details survived a refresh. The layout was inspected at 1440, 768 and 390 CSS pixels. Taste flagged unequal column heights on desktop. The coverage panel expands independently of the service pane so opening a source explanation leaves the status and service layout stable.

## Live inspection · 19 November 2026

The console polls `GET /api/v1/inspection` while **System** is visible. The loopback server reads the repository-local Lima inventory, then issues one bounded, non-privileged `systemctl show` query inside `kargus-demo` when it is running. The service inventory covers six deploy units, eight single-node demo units and loaded D04 service units matching the declared naming scheme. This scope is one guest. A service ID or PID indicates systemd supervision only. The collector timestamps its own reading and the browser expires the reading after 30 seconds. This timestamp carries no signed evidence freshness claim.

The server uses fixed arguments, a two-second cache, one in-flight sample, five seconds per command, and bounded output. The browser sends no guest selector or command. The collector uses no sudo, guest management helper, journal reader, demo launcher, publisher, or privileged service connection. Recorded evidence and synthetic replay are separate destinations. The static preview starts by explaining its offline scope.

| Inspector question | Available now | Live input needed for full visibility |
| --- | --- | --- |
| Is the guest reachable and are its services running? | Lima lifecycle; systemd load and active states, last result, PID and restarts | Per-role expected state, authenticated readiness and all enrolled node/kernel identities |
| Are sensors attached and keeping up? | Service-level process supervision | Per-node hook inventory and source-local kernel, broker and queue loss accounting |
| What changed in the workload? | Scoped recorded evidence in a separate view | Redacted observation stream with scoped process anchors, lineage, modality, sequence and gaps |
| Can the inspector trust the evidence and peer delivery? | No current security evidence source | Authenticated enrollment and session state, signature/replay/expiry verdicts, skew bounds, receipt and loss/backlog counters |
| What did the assessor decide and why? | Assessor unit status | Affected scope, stage, evidence, policy version, dependency and consequence results, measured/model limits and adaptation |
| Who authorized the action and what did the target do? | Scoped recorded refusal and recovery in a separate view | Distinct proposal, issuer, target admission, commit, independent effect and recovery records |
| Is audit history complete and intact? | Accepted packet provenance in the recorded view | Cursor continuity, retention, gap and audit checkpoint verification |
| Are resources and latency within budget? | Current service memory accounting and cumulative CPU time when present | Pressure, configured guardrails, whole-node metrics, event loss and verified latency windows |

Authoritative source detail and future envelope requirements are in [File 13](../../docs/architecture-gap-and-evolution/13_OPERATOR_CONSOLE_AND_DISPLAY_LAYER_SPECIFICATION.md). Kernel attachment and event loss remain unknown even when a daemon is running. There is no all-clear or incident count derived from missing data. D27 qualification remains open.

### What was exercised

- **Actual local connector.** With the VM stopped, the endpoint reported `offline` with no service rows. A plain boot of the existing guest let the same endpoint read real systemd results. It reported one loaded but inactive assessor and thirteen missing fixed units. Accounting fields unavailable from systemd stayed blank. The guest returned to its original stopped state. No demo scenarios or K-ARGUS services were launched.
- **Loopback boundary.** An independent local HTTP client passed nine checks covering the actual response, empty HEAD, write refusal, guest query refusal, Host and cross-origin checks, and rejection of private script and package paths.
- **App regression.** All 27 Node tests passed. Chrome passed 138 assertions against the local server and 138 against the standalone file. Checks cover the initial System state, phone layout, inspector visibility, separate replay and recorded evidence, and preservation of replay reset and inspection controls. The successful running-guest result was checked through the HTTP endpoint.
- **Project scope.** Repository and recorder verification cover host checks. A running K-ARGUS security stack, live security event feed, and Phase II display acceptance were outside this validation.

## Data relevance and recorded evidence

- The topology dashboard stays the synthetic entry. Its issue rows explain what is unknown, including the missing last sample time on the stale source. The action summary follows the selected node scope. Timed record lists show the replay cutoff, and peer delivery is labeled as signed evidence.
- The recorded workspace renders two results from the accepted D26/M1 sanitized packet. One case contains a refusal and a 100.820 ms unfrozen observation window. The other contains observed containment, same-process recovery, and separate target and bystander heartbeat samples. Both event-loss counts remain unknown.
- The projection is regenerated locally and checked against the packet pin, manifest, and D26 acceptance receipt. The browser receives only the selected fields in the generated module. The recorded workspace has no synthetic map, incident cursor, or coverage counts.
- The source-binding tests compare the generated bytes to the local projection and reject altered packet bytes, an altered receipt binding, and an unaccepted receipt.
- All 23 Node tests passed. Chrome passed 132 assertions on each local entry point, including the recorded refusal and recovery, source disclosure, separation from the synthetic clock, and scope filtering. Taste reported zero findings for the dashboard at 1440, 768, and 390 CSS pixels. I reviewed the recorded results at desktop and phone widths.

This is a read-only presentation of existing evidence. D27 qualification, live collection, and full-demo acceptance are separate.

## Combined workbench — 19 November 2026

The landing screen keeps the ten-node map, cutaway, inspector and shared clock from the handover. The active layout uses Taste’s Framed sheet, seed 26, with the established light-first palette and no redraw. The dashboard answers which sources or links need attention. The Operations console answers what evidence supports that status. The investigation answers what happened at the selected replay stage. A linked receipt opens its detail first and jumps to the stage on a separate action.

The baseline inspection found small labels, weak contrast, and text close to screen edges. The revised layout increases reading sizes, uses two typefaces, reduces panel contrast, and gives the work area consistent margins. The final visual check verifies that the issue callout and reporting count remain above the map, the map and timeline start on the same edge, and phone rows keep long status labels readable. The drop count and live resource measurements remain unavailable in this fixture. The 5,000-node Fleet view remains a modeled aggregate outside the Cell 07 dashboard.

For browser regression, run `node tests/browser.mjs <path-to-local-taste-cdp-module> ../ONE_CLICK_PREVIEW.html` from `app` with Node 22 and Chrome installed. An optional third argument selects the screenshot directory. To verify the editable app, start its loopback server and pass its local URL in place of the HTML path.

- All 20 Node tests passed. Chrome passed 114 assertions on each entry point at widths from 320 to 1440 CSS pixels. Checks included the default landing screen, all six operations tabs, node scope and query together, inspection and replay pivots, veto, timeline alignment, and mobile dialog focus and exit, all four topology modes, and return to the originating mobile console tab.
- Taste’s app inspection went from three failures and four warnings to zero findings at 1440, 768, and 390 pixels. Render review confirmed the first-screen health summary and distinct Operations destination. The desktop graph and clock are visible together. The phone stacks the cutaway after the graph so the nodes stay unobstructed.
- The browser loaded only the local preview or same-origin loopback app assets. The shared fixture source supplies all displayed records. Recorded-native and live data coupling, projector rehearsal, and D27 acceptance remain open.

## Earlier dashboard refinement — 19 November 2026

- `npm run check` passed all 17 tests, including the shared clock on replay restart, veto clamping, and lens relationship sets.
- Isolated Chrome passed 60 assertions on the regenerated standalone preview and the same 60 on the editable loopback app. The check covered admission and veto, source scope, desktop column alignment, phone access, and keyboard focus restoration. The widths were 1440, 1024, 768, 390, and 320 CSS pixels.
- The loopback app kept its existing Content Security Policy. Timeline and coverage positions worked under that policy. Browser requests stayed within the file or loopback preview scope.
- The signed-evidence relay and five-thousand-node aggregate are synthetic fixtures. Live data coupling and runtime acceptance remain open.

## Original verification — 13 November 2026

## Source and unit checks

Command: `cd app && npm run check`

**Result:** PASS — 13 Node built-in tests. Source files passed `node --check` and fixture invariants passed.

Coverage includes:

- Stable 5,000-node regional aggregate sums.
- Node 07 cannot inherit Node 03's process ancestry.
- Stale Node 09 remains unknown, not implicitly secure.
- The only animated peer hops are signed evidence frames, not workload packets.
- Veto branch ends at local admission, never displaying kernel commit or effect.
- O5 issuance precedes O6 local admission, commit, and independent effect.
- Time-derived lifecycle labels are not retroactive.
- Theme, node, lens and selected time transitions.
- Six screen markup renders without `undefined` placeholders.
- Synthetic proposed-envelope example has required envelope fields.

## Browser interaction smoke test

Chromium was used in a headless browser with the **inlined standalone preview**, since browser navigation to a local HTTP origin was blocked in the test environment. The modular HTTP server itself responded with HTTP 200 through an independent local client.

**Result:** PASS for the explicitly exercised interactions:

- Light/dark theme toggles.
- Selecting Node 07 and seeing the source-local evidence limitation.
- Deep Dive missing-lineage view; section and aperture mode transitions.
- Fleet → US EAST → Cell 07 navigation.
- Operations / Assurance and Crypto Trust tab.
- Start trace, select veto, jump to the local PEP stage, confirm absent later steps.
- Return to admitted path and jump to animated evidence-relay hop.
- Close trace and return to cell.
- Narrow viewport **390×844**, open node inspector, confirm no document horizontal overflow.
- No browser JavaScript exceptions recorded during those tests.

Saved verification screenshots: `dashboard_light.png`, `dashboard_dark.png`, `trace_theater_light.png`, and `dashboard_mobile.png`.

## Known verification gaps

- The **modular development app** was not navigated through Playwright/Chromium on HTTP due to an environment-level navigation restriction; successful local HTTP response and source/standalone checks were recorded instead.
- Test fixture results do not certify K-mesh runtime correctness, production Linux kernel behavior, cryptographic signature validity, mTLS connectivity, policy admission, or performance at 5,000 nodes.
- WCAG compliance, exhaustive browser compatibility and assistive-tech testing were **not** performed.
- The original private Sites deployment was not re-opened or exported during this handover, so no source diff or feature parity claim is possible.

## Manual acceptance on user's Mac

1. Run the editable application with `cd app && npm run dev`.
2. Switch theme, select Node 07, open Deep Dive and verify local ancestry is unavailable.
3. Start Run Trace; play and pause; change speed; switch between admitted and veto and verify no kernel action after veto.
4. Select Evidence lens; click an edge; compare context inspector.
5. Open Fleet then US EAST, return to Cell 07; open Operations and all assurance tabs.
6. Resize below 980px; confirm inspector opens as a drawer and can be dismissed.
7. Run `npm run check` and compare results with this record.
