# K-ARGUS project-local Linux development VM

The existing Lima state lives in `.lima/`, excluded from Git. The current instance was inspected on 2026-10-22 with Lima2.2.1: `kargus-vm Stopped aarch64 vz`, configured for 4 CPUs, 4GiB memory and a 20GiB sparse disk. It was not started, deleted, resized, recreated or reprovisioned during prerequisite review. A sandboxed status query reported Broken because host boot-session queries were denied; a permitted read-only host query reported Stopped. Do not interpret that sandbox result as disk corruption.

ADR-0010's acceptance platform is Linux x86_64 >=5.15. ARM64 diagnostic results cannot satisfy that acceptance or representative performance measurements. An architecture entry in the template is not a qualified x86_64 guest. The owner deferred required x86_64 acceptance to the final completion gate and prohibited downloading another VM. Continue useful ARM Linux diagnostics with their architecture scope explicit; C01-B01 still lacks pinned/offline native closure and no ARM result closes the final x86_64 gate.

## Scope of the existing configuration

The template mounts `/Users/arpit/projects/k-mesh` at `/workspace/k-mesh` with `writable: true`. It does not request a whole-home mount, but this is not a guarantee that all host data is inaccessible. The mounted project includes ignored state and may contain sensitive files; guest writes can alter current source and unrelated user work. Do not run destructive/fault campaigns against this writable checkout. A disposable test copy with explicitly scoped mounts/state and cleanup is a prerequisite for those campaigns.

Guest kernel BPF executes against the guest kernel; that fact does not establish every filesystem/network/credential boundary. NAT is not an air gap. The current template has network provisioning (unpinned apt packages and rustup stable) and no image digest, so startup/provisioning is not an offline reproducibility result. Template edits do not update an already-created instance's stored configuration. Inspect both before choosing a migration; preserve the current VM and user work.

## Read-only inspection and prerequisite report

From the host, list state only:

```bash
env LIMA_HOME=/Users/arpit/projects/k-mesh/.lima /opt/homebrew/bin/limactl list kargus-vm --format '{{.Name}} {{.Status}} {{.Arch}} {{.VMType}}'
```

If an independently prepared, supported disposable Linux testbed is running, execute from its copied project root:

```bash
python3 tools/deployment/linux_observation_preflight.py
```

The JSON report returns `BLOCKED` with exit2 for an unsupported/missing prerequisite, or `PREREQUISITES_PRESENT` with exit0. It checks Linux, x86_64, kernel >=5.15, exact active bpf LSM token, a bounded BTF header prefix, cgroup-v2 pids availability and executable PATH presence for native build tools. It never executes those tools, invokes BPF, starts Lima, provisions packages, changes sysctls, mounts or pins anything, or performs network access. Tool versions/link closure are NOT_VERIFIED; actual BPF build/load/attach, event effects, cleanup, fault and performance acceptance are NOT_RUN. Exit0 means only these limited prerequisites were observed.

`make linux-observation-preflight` runs the report locally. `make vm-preflight` delegates it to an already-running named guest; this is not a command to start the current stopped VM. The native report deliberately blocks ARM64 acceptance. The template's readiness script separately checks that `bpf` is an exact active LSM entry, without accepting compiled kernel support or an unconditional success fallback.

## Existing facade targets and evidence limits

| Target | Actual operation | What it does not prove |
|---|---|---|
| `vm-status` | Lima inventory | Kernel/runtime health |
| `vm-shell` | Guest shell | Testbed qualification |
| `vm-start` | Existing start/template path; may provision | Pinned or offline environment; do not run as a validation shortcut |
| `vm-stop` | Stop named guest | Artifact durability or fault recovery |
| `vm-bpf` | Native object build | Program load, attach or observed effects |
| `vm-layout` | Compile/run structure layout check | Any BPF kernel execution |
| `vm-smoke` | Compatibility alias for `vm-layout` | A real BPF observation smoke test |
| `vm-preflight` | Read-only limited prerequisite report | Runtime acceptance |
| `vm-test` | Repository test facade | Complete native/runtime coverage; inspect skips and failures |
| `vm-obs` / `vm-oracle` | Existing privileged execution paths | Safety qualification or authorization to run unreviewed probes |

Before first real observation acceptance, pin and record the image/kernel/toolchain inputs, prove offline native builds, review the actual loader/hooks and independent stimulus/oracle, restrict all state to disposable ownership, capture verifier/load/attach evidence, verify real records and loss counters, detach cleanly and independently check recovery. Record missing prerequisites as BLOCKED/NOT_RUN. Do not run broader privileged suites merely because a layout or prerequisite check passes.

## Configuration and recovery

`testbed/lima/kargus-vm.yaml` is a development template, not proof of installed packages or active boot parameters. `.lima/kargus-vm/lima.yaml` describes the existing instance and differs from the current template. `testbed/lima/vm-env.sh` sets convenience variables; its printed isolation claims are not measured boundaries. No automatic deletion/recreation is part of this workflow. Preserve evidence and select a reviewed migration instead of erasing VM state.

Sources: [Linux LSM BPF documentation](https://docs.kernel.org/bpf/prog_lsm.html) separates object loading, hook attachment and link destruction; [BTF documentation](https://docs.kernel.org/bpf/btf.html) defines its header and metadata role. [Lima mounts](https://lima-vm.io/docs/config/mount/) describes filesystem sharing; [network configuration](https://lima-vm.io/docs/config/network/) does not establish an air gap. Local Lima2.2.1 CLI help and the actual configs govern this inspection; web documentation is not evidence of this guest's runtime state.
