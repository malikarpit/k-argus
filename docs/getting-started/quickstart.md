# Getting Started with K-ARGUS

## Prerequisites
- **Platform:** Linux x86_64 (Kernel >= 5.15 LTS with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`).
- **Toolchain:** Rust 1.78.0+, Clang/LLVM 16+, `libbpf-dev`.
- **macOS/Dev Support:** Syntax verification, documentation generation, and portable unit testing.

## Quickstart Commands
```bash
# Verify entire repository state, specs, and tests
make verify

# Run automated test suites
make test

# Build kernel eBPF probes
make bpf

# Run local two-node network namespace testbed
sudo ./testbed/netns/setup-two-node.sh
```
