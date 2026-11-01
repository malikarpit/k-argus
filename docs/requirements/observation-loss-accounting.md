# Observation loss-accounting ownership

Scope: OI-13, ENG-02-B03/B04, `REQ-BPF-001`, `REQ-REPRO-001`, P12 loss
allowances and `G-RESEARCH`. Owner: `kargus-obs`, Zone 1. No observation,
assessment or execution authority changes. This contract does not redefine the
Frozen Seven invariant identities referenced by older loss-accounting comments.

## Aggregate samples own the loss total

The daemon obtains one successful full-width cumulative map count before the
observation loop. That baseline excludes pre-run drops from this run's total.
One `KernelDropCursor` survives both the periodic and shutdown paths. For each
successful nondecreasing sample, it adds only the change since the previous
sample to `LossAccountingLedger.kernel_drops` and returns the cumulative change
since startup. Equal samples add zero, including repeated shutdown samples.

A count below the previous sample, including reset or wrap, returns
`InvalidData` without modifying either cursor or ledger. An unavailable map
query preserves its error and never reaches the cursor. The daemon marks
accounting incomplete after either failure; a later successful shutdown query
does not clear a prior ingestion failure. Unknown totals remain `UNKNOWN`, with
any observed minimum separately reported, and termination fails its accounting
gate. A successful zero count remains distinct from an unavailable count.

The cursor has fixed-size state and no successful-path allocation or lock. The
existing ledger performs its atomic addition once per changed aggregate sample.
This describes the added code, not a measured latency or CPU result.

## Event snapshots are diagnostics

The 32-bit `KargusEventRecord.dropped_counter` cannot independently own a run's
loss total: it can include pre-run history, truncate a wider counter, and may
be CPU-scoped rather than globally ordered. Normalization never adds it to
`kernel_drops`, and does not subtract successive event snapshots.

`has_drop_state()` means that a normalized record advertised a nonzero
cumulative snapshot since the last clear. It is not proof of a new drop during
the current run. `kernel_drop_snapshot_records` counts records with a nonzero
snapshot, including repeats; it is explicitly diagnostic, excluded from
`total_loss()` and all accounting closure equations. The existing normalizer
ledger-binding APIs remain available. Records and observation payloads are not
rewritten to manufacture a global count or event sequence.

The kernel's current shared atomic counter is a separate OI-14 finding; this
repair does not claim to remove it. The new diagnostic treatment is compatible
with CPU-scoped snapshots without introducing a false cross-CPU delta.

## Evidence and remaining qualification

The public normalizer/ledger regression reproduces three drops entering the
ledger twice before the fix. Controls exercise baseline exclusion, multiple
synthetic CPU-local snapshot values, no-event sample intervals, repeat samples,
shutdown, decreases/reset and 32/64-bit boundaries. Existing count assertions
are retained with authoritative aggregate samples as their control inputs.

The native status harness compiles the actual daemon polling/termination
branches and shared cursor against controlled dependencies. It keeps unknown
and real ingestion failures distinct from requested stop, and verifies two
regression cases cannot report clean completion. The C helper oracle exercises
actual aggregate-query code against fake libbpf, including unavailable counts,
multiple CPUs, wide values and overflow. These are component controls, not a
Linux ring-overflow or whole-daemon experiment.

OI-13 stays partial until a Linux independent map oracle verifies exact counts
through real startup, CPU migration, saturation, empty intervals, reset/error
and shutdown transitions. OI-14 contention/verifier checks, P12 resource and
latency measurement, deployment and broader signed-ingress gates remain open.

There is also a known source-level shutdown-interval gap: the final query occurs
while hooks may still produce telemetry. The shim pins LSM links, and the same
programs enforce denied-cgroup policy. Closing local handles does not prove that
pinned producers stopped; detaching the hooks would disrupt enforcement. No
telemetry-only quiescence mechanism currently exists. The daemon labels its
current total as bounded to the broker's aggregate-sampling interval, with the
full pinned-probe lifetime explicitly unqualified. The complete repair still
requires a telemetry-only stop boundary (or independently bound interval proof),
queued-event disposition, a final sample after that boundary, and racing-traffic
tests while preserving enforcement. The current label and cursor are not
substitutes for that requirement.
