#!/usr/bin/env bash
# ENG-01-B02/B03, ENG-02-B04: entirely offline, guest-local native build.
set -euo pipefail
cd /home/arpit.guest/kargus-demo-source
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 CARGO_BUILD_JOBS=2 CMAKE_BUILD_PARALLEL_LEVEL=2
export CARGO_TARGET_DIR="$PWD/target"
test "$(uname -s)" = Linux
test -r /sys/kernel/btf/vmlinux
tr ',' '\n' < /sys/kernel/security/lsm | grep -Fxq bpf
cargo build --offline --locked -p kargus-obs -p kargus-auth -p kargus-pep -p kargus-loader -p kargus-crypto -p kargus-mesh
cargo build --offline --locked -p kargus-auth --example demo_presenter
cmake -S services/kargus-assess -B build-demo -DCMAKE_BUILD_TYPE=Release -DKARGUS_CRYPTO_LIB="$PWD/target/debug/libkargus_crypto.a"
cmake --build build-demo --target kargus-assess kargus_demo_explain -j 2
make -C kernel/bpf BUILD_DIR="$PWD/build-demo/bpf" build-linux
sudo install -d -m 0755 /opt/kargus-demo/bin
sudo install -m 0755 target/debug/kargus-{obs,auth,pep,loader,mesh,mesh-send} target/debug/examples/demo_presenter build-demo/kargus-assess build-demo/kargus_demo_explain /opt/kargus-demo/bin/
sudo install -m 0644 build-demo/bpf/kargus_lsm_exec.bpf.o /opt/kargus-demo/bin/
sudo install -m 0644 Display_unit/backend/guest/guest.py /opt/kargus-demo/guest.py
sudo install -m 0644 Display_unit/backend/guest/workload.py /opt/kargus-demo/workload.py
if [ -f testbed/phase2/guest/d05_live_trial.py ]; then
  sudo install -m 0644 testbed/phase2/guest/d05_live_trial.py /opt/kargus-demo/d05_live_trial.py
fi
if [ -f testbed/phase2/guest/d05_controlled_workload.py ]; then
  sudo install -m 0644 testbed/phase2/guest/d05_controlled_workload.py /opt/kargus-demo/d05_controlled_workload.py
fi
cc -O2 -Wall -Wextra -Werror Display_unit/backend/guest/payload.c -o build-demo/payload
sudo install -m 0755 build-demo/payload /opt/kargus-demo/bin/payload
