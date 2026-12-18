---
name: Bug Report
about: Report a reproducible bug in K-ARGUS (do NOT report security vulnerabilities here)
title: "[bug]: "
labels: bug
---

## Summary
A clear, concise description of the bug.

## Affected Component / Trust Zone
- [ ] Zone 0 (`kernel/bpf`)
- [ ] Zone 1 (`kargus-obs`, `kargus-ebpf`, `kargus-mesh`)
- [ ] Zone 2 (`services/kargus-assess` C++20)
- [ ] Zone 3 (`kargus-auth`, `kargus-pep`, `kargus-cli`)
- [ ] Operator Console (`Display_unit`)
- [ ] Tooling / Testbed (`tools/`, `testbed/`)

## Reproduction Steps
1. Command or setup:
2. Input / configuration:
3. Observed output vs. expected behavior:

## Environment
- OS & Kernel (`uname -a`):
- Rust / C++ / Python / Node versions:
- Commit SHA (`git rev-parse --short HEAD`):
