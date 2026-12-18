# Contributing to K-ARGUS

Thank you for your interest in contributing to **K-ARGUS**! This guide outlines development setup, core architectural invariants, local verification gates, and our pull request workflow.

All participants must follow our [Code of Conduct](CODE_OF_CONDUCT.md).

---

## 1. Development Setup

### Prerequisites
- **Rust `1.78+`** (`cargo`, `rustfmt`, `clippy`)
- **C++20 compiler** (`clang++` or `g++`), **CMake `3.20+`**, **OpenSSL (`libcrypto`)**
- **Python `3.11+`** with `cryptography` and `pytest`
- **Node.js `20+`** (for `Display_unit/app` tests — zero external runtime npm packages)
- **Linux `>= 5.15`** with `CONFIG_BPF_LSM=y` and `libbpf-dev` *(required only for live eBPF LSM loading; portable layout, Rust, C++20, and UI suites run on both Linux and macOS)*

```bash
git clone https://github.com/malikarpit/k-argus.git
cd k-argus
```

---

## 2. Core Engineering Invariants

Every change to K-ARGUS must preserve these security and systems boundaries:

1. **Privilege & Trust-Zone Separation:**
   - Zone 2 (`services/kargus-assess`) produces pure analytical proposals ($O_4$) with **zero execution authority**.
   - Zone 3E (`crates/kargus-pep`) independently re-verifies capability signatures, nonces, leases, and blast-radius bounds ($\Phi_{\text{admit}}$) before actuation.
2. **Fail-Closed Semantics:** Missing signatures, malformed Protobuf frames, stale leases, replay collisions, or unknown payload types must reject explicitly — never silently downgrade or permit.
3. **Cross-Language Wire Parity:** Any change to `proto/kargus/v1/` or DSSE envelope framing must pass both Rust (`crates/kargus-obs/tests/test_envelope_structure_cross_language.rs`) and C++20 (`tests/wire/envelope_structure/`) suites.
4. **Zero Telemetry & No Hardcoded Paths:** External telemetry SDKs/beacons and hardcoded local filesystem paths are prohibited. Always resolve paths relative to repository roots or environment variables.
5. **Memory & ABI Discipline:** Changes to `kernel/bpf/include/*.h` must preserve 64-byte cache-line alignment and pass `make test-bpf-layout`.

---

## 3. Local Verification Gate

Run the relevant checks matching CI before opening a PR:

```bash
# Rust formatting, clippy (-D warnings), and all 16 crates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# C++20 assessment core & daemon tests
cmake -S services/kargus-assess -B services/kargus-assess/build -DCMAKE_BUILD_TYPE=Release
cmake --build services/kargus-assess/build -j
ctest --test-dir services/kargus-assess/build --output-on-failure
pytest services/kargus-assess/tests -q

# Zone 0 BPF struct alignment tests
make test-bpf-layout

# Operator console (Node + Python backend + checksums)
(cd Display_unit/app && npm test && npm run check)
(cd Display_unit && shasum -a 256 -c SHA256SUMS.txt)
pytest Display_unit/backend/tests -q

# Canonical repository verifier & secret/telemetry quarantine scan
python3 tools/verify_project.py
```

---

## 4. Pull Request Workflow

1. Fork and branch off `main` with a focused, descriptive name (e.g., `fix/pep-lease-boundary`, `feat/xdp-ipv6-metrics`).
2. Follow **Conventional Commits** (`feat(scope):`, `fix(scope):`, `security(scope):`, `docs(scope):`, `test(scope):`, `chore(scope):`).
3. Include unit/integration tests covering both nominal and adversarial/fail-closed cases.
4. Keep claims grounded in observed, reproducible test output.

---

## 5. Licensing

By submitting a contribution to K-ARGUS, you agree that your work will be licensed under the [Apache License 2.0](LICENSE) (Section 5 — *Submission of Contributions*).
