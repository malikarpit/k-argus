# Getting Started with K-ARGUS

This guide covers building and verifying K-ARGUS's four subsystems: the **Rust workspace (16 crates)**, the **C++20 Zone 2 assessment engine**, the **Zone 0 eBPF memory layout & kernel probes**, and the **Visual Operator Console (`Display_unit`)**.

---

## Prerequisites

| Component | Requirements | Platform Support |
| :--- | :--- | :--- |
| **Rust Workspace (`crates/`)** | Rust `1.78+` (`cargo`, `rustfmt`, `clippy`), Python 3.11+ with `cryptography` (for SPIFFE test cert generation) | Linux, macOS |
| **C++20 Zone 2 Engine (`services/kargus-assess/`)** | CMake `3.20+`, C++20 compiler (`clang++` or `g++`), OpenSSL (`libcrypto`), Ninja or Make | Linux, macOS |
| **Zone 0 eBPF Memory Layout (`kernel/bpf/`)** | C compiler (`cc`/`clang`) for portable layout tests; Linux kernel `>= 5.15` with `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y`, `clang`, `libbpf-dev` for live BPF loading | Layout tests: Linux/macOS; Live BPF LSM: Linux only |
| **Operator Console (`Display_unit/`)** | Node.js `>= 20` (zero third-party npm runtime dependencies), Python `3.11+` | Linux, macOS |

---

## 1. Clone the Repository

```bash
git clone https://github.com/malikarpit/k-argus.git
cd k-argus
```

---

## 2. Build & Test Each Subsystem

### Rust Workspace (16 Crates, 1,151 Tests)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p kargus-cli -- version
```

### C++20 Assessment Core & Daemon (117 CTest Suites + 6 Daemon Tests)
```bash
cmake -S services/kargus-assess -B services/kargus-assess/build -DCMAKE_BUILD_TYPE=Release
cmake --build services/kargus-assess/build -j
ctest --test-dir services/kargus-assess/build --output-on-failure
pytest services/kargus-assess/tests -v
```

### Zone 0 eBPF In-Kernel Memory Layout & Alignment Tests
```bash
make test-bpf-layout
```
On Linux hosts with `CONFIG_BPF_LSM=y` and `libbpf-dev`:
```bash
make -C kernel/bpf build-linux
```

### Visual Operator Console (`Display_unit`)
```bash
# Run 137 dependency-free Node unit/projection tests & static checks
cd Display_unit/app
npm test
npm run check

# Verify Display_unit SHA-256 checksums
cd ..
shasum -a 256 -c SHA256SUMS.txt

# Run local console backend tests (31 tests)
cd ..
pytest Display_unit/backend/tests -v
```
To preview the offline console locally without running a server, open `Display_unit/ONE_CLICK_PREVIEW.html` in any modern browser or serve it with `node Display_unit/app/scripts/serve.mjs`.

### Canonical Repository Verification Suite (8 Stages)
```bash
python3 tools/verify_project.py
```

---

## 3. Linux Kernel Development on macOS

For macOS contributors working on Zone 0 Linux eBPF LSM probes or `netns` testbeds, see [macOS Developer Guide](macos-developer-guide.md) and `testbed/lima/README.md`.
