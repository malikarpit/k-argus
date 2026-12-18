# K-ARGUS Root Makefile
# Unified developer facade for verification, formatting, testing, and builds.

SHELL := /bin/bash
.PHONY: all demo verify test test-bpf-layout test-cpp build-cpp lint lint-rust fmt-check test-cpp-asan test-cpp-tsan fmt check help clean vm-start vm-shell vm-smoke vm-test test-obs vm-obs vm-oracle vm-preflight vm-layout linux-observation-preflight

all: verify test test-bpf-layout test-cpp

demo:
	@bash scripts/demo.sh

help:
	@echo "K-ARGUS Developer Command Facade"
	@echo "================================="
	@echo "make demo            - Run 60-second reproducible CLI, BPF ABI, and core Rust demo"
	@echo "make verify          - Run the canonical system-wide verification suite"
	@echo "make test            - Run automated repository unit & integration tests"
	@echo "make test-bpf-layout - Run in-kernel memory layout and cache alignment tests"
	@echo "make test-cpp        - Build and execute Zone 2 C++20 DAG engine unit tests"
	@echo "make test-obs        - Run Zone 1 eBPF and normalizer tests in Linux VM"
	@echo "make build-cpp - Build Zone 2 C++20 analytical core and daemon"
	@echo "make lint      - Run repository checks, Rust format check and offline Clippy"
	@echo "make fmt       - Format the Rust workspace with an installed toolchain"
	@echo "make test-cpp-asan - Run complete CTest under ASan and UBSan"
	@echo "make test-cpp-tsan - Run complete CTest under TSan in a separate build"
	@echo "make clean     - Clean temporary test artifacts and build directories"
	@echo "make vm-start  - Start local Linux kernel development VM via Lima"
	@echo "make vm-shell  - Open shell in local Linux development VM"
	@echo "make vm-smoke  - Legacy alias: structure layout check only; no BPF load/attach"
	@echo "make vm-test   - Run test suite inside local Linux VM"
	@echo "make vm-obs    - Run kargus-obs broker daemon with BPF in Linux VM"
	@echo "make vm-oracle - Run Phase ENG-02-B04 automated verification oracle"

# Lima VM Configuration (Isolated to $(CURDIR)/.lima to protect macOS host)
LIMA_HOME ?= $(CURDIR)/.lima
export LIMA_HOME
export PATH := /opt/homebrew/bin:$(PATH)
LIMACTL ?= $(shell command -v limactl 2>/dev/null || echo /opt/homebrew/bin/limactl)
VM_NAME ?= kargus-vm
VM_WORKDIR ?= /workspace/k-argus

# Keep C++ checks reproducible from an unrelated out-of-tree build directory.
CMAKE ?= cmake
CTEST ?= ctest
CPP_BUILD_DIR ?= services/kargus-assess/build
CPP_BUILD_TYPE ?= Debug
CPP_ASAN_BUILD_DIR ?= services/kargus-assess/build/asan
CPP_TSAN_BUILD_DIR ?= services/kargus-assess/build/tsan
CARGO ?= cargo

vm-start:
	@command -v $(LIMACTL) >/dev/null 2>&1 || (echo "Error: Lima not installed. Run 'brew install lima'" && exit 1)
	$(LIMACTL) start --name=$(VM_NAME) --tty=false testbed/lima/kargus-vm.yaml

vm-shell:
	$(LIMACTL) shell $(VM_NAME)

vm-stop:
	$(LIMACTL) stop $(VM_NAME)

vm-status:
	$(LIMACTL) list

vm-bpf:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd $(VM_WORKDIR) && make -C kernel/bpf build-linux"

linux-observation-preflight:
	python3 tools/deployment/linux_observation_preflight.py

vm-preflight:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd $(VM_WORKDIR) && python3 tools/deployment/linux_observation_preflight.py"

vm-layout:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd $(VM_WORKDIR) && make -C kernel/bpf test-layout"

# Preserve the old target as a layout-only alias; it does not load/attach BPF.
vm-smoke: vm-layout

vm-test:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd $(VM_WORKDIR) && make test"

test-obs:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd $(VM_WORKDIR) && cargo test -p kargus-ebpf -p kargus-obs"

vm-obs:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd $(VM_WORKDIR) && sudo ./target/debug/kargus-obs --bpf-obj kernel/bpf/kargus_lsm_exec.bpf.o"

vm-oracle:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd $(VM_WORKDIR) && sudo python3 tools/oracle/bpf_oracle.py"

verify:
	python3 tools/verify_project.py

test:
	python3 -m unittest discover tools/p13_recorder -v

test-bpf-layout:
	make -C kernel/bpf test-layout

build-cpp:
	$(CMAKE) -B "$(CPP_BUILD_DIR)" -S services/kargus-assess -DCMAKE_BUILD_TYPE=$(CPP_BUILD_TYPE)
	$(CMAKE) --build "$(CPP_BUILD_DIR)"

test-cpp: build-cpp
	$(CTEST) --test-dir "$(CPP_BUILD_DIR)" --build-config $(CPP_BUILD_TYPE) --output-on-failure --no-tests=error

lint: verify fmt-check lint-rust

fmt-check:
	RUSTUP_AUTO_INSTALL=0 $(CARGO) fmt --all -- --check

lint-rust:
	RUSTUP_AUTO_INSTALL=0 $(CARGO) clippy --offline --locked --workspace --all-targets -- -D warnings

test-cpp-asan:
	$(CMAKE) -B "$(CPP_ASAN_BUILD_DIR)" -S services/kargus-assess -DCMAKE_BUILD_TYPE=Debug -DENABLE_ASAN=ON -DENABLE_TSAN=OFF
	$(CMAKE) --build "$(CPP_ASAN_BUILD_DIR)"
	$(CTEST) --test-dir "$(CPP_ASAN_BUILD_DIR)" --output-on-failure --no-tests=error

test-cpp-tsan:
	$(CMAKE) -B "$(CPP_TSAN_BUILD_DIR)" -S services/kargus-assess -DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_TSAN=ON -DENABLE_ASAN=OFF
	$(CMAKE) --build "$(CPP_TSAN_BUILD_DIR)"
	$(CTEST) --test-dir "$(CPP_TSAN_BUILD_DIR)" --output-on-failure --no-tests=error

fmt:
	RUSTUP_AUTO_INSTALL=0 $(CARGO) fmt --all

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf target/
	rm -rf services/kargus-assess/build/ build/
	make -C package pkg-clean

pkg-deb:
	make -C package pkg-deb

pkg-verify:
	make -C package pkg-verify

