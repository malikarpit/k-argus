#!/usr/bin/env bash
# K-ARGUS Reproducible 60-Second Verification & Showcase Demo
# Zero root privileges required; runs cleanly on Linux and macOS.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

BOLD="\033[1m"
CYAN="\033[36m"
GREEN="\033[32m"
DIM="\033[2m"
RESET="\033[0m"

section() {
  printf "\n${BOLD}${CYAN}== %s ==${RESET}\n" "$1"
}

printf "${BOLD}K-ARGUS — Four-Zone Runtime Security Mesh (Reproducible Local Demo)${RESET}\n"
printf "${DIM}Repository: %s${RESET}\n" "$ROOT_DIR"

section "1 / 4 · CLI Identity & Trust-Zone IPC Topology"
cargo run -q -p kargus-cli -- version
cargo run -q -p kargus-cli -- status

section "2 / 4 · Zone 0 In-Kernel ABI & 64-Byte Cache-Line Layout (7/7 Assertions)"
make -s test-bpf-layout

section "3 / 4 · Rust Zero-Downtime Key Rotation & Admission Gate Tests"
cargo test -q -p kargus-auth --test test_key_rotation
cargo test -q -p kargus-pep --test test_e2e_authorization

section "4 / 4 · Zone 2 C++20 Cross-ABI Ed25519 Microbenchmark (if built)"
BENCH_BIN="$ROOT_DIR/services/kargus-assess/build/kargus_d07_adversarial_stress"
if [[ -x "$BENCH_BIN" ]]; then
  "$BENCH_BIN" | tail -n 15
else
  printf "${DIM}Zone 2 C++20 benchmark binary not yet built. Build & run it with:${RESET}\n"
  printf "  cargo build --release -p kargus-crypto\n"
  printf "  cmake -S services/kargus-assess -B services/kargus-assess/build -DCMAKE_BUILD_TYPE=Release\n"
  printf "  cmake --build services/kargus-assess/build -j --target kargus_d07_adversarial_stress\n"
  printf "  ./services/kargus-assess/build/kargus_d07_adversarial_stress\n"
fi

printf "\n${GREEN}${BOLD}✓ K-ARGUS demo verification complete.${RESET}\n"
printf "Interactive Lab:   https://malikarpit.github.io/k-argus/\n"
printf "Operator Console:  https://malikarpit.github.io/k-argus/console/\n"
