# K-ARGUS Root Makefile
# Unified developer facade for verification, formatting, testing, and builds.

SHELL := /bin/bash
.PHONY: all verify test test-bpf-layout test-cpp build-cpp lint fmt check help clean vm-start vm-shell vm-smoke vm-test

all: verify test test-bpf-layout test-cpp

help:
	@echo "K-ARGUS Developer Command Facade"
	@echo "================================="
	@echo "make verify          - Run the canonical system-wide verification suite"
	@echo "make test            - Run automated repository unit & integration tests"
	@echo "make test-bpf-layout - Run in-kernel memory layout and cache alignment tests"
	@echo "make test-cpp        - Build and execute Zone 2 C++20 DAG engine unit tests"
	@echo "make build-cpp - Build Zone 2 C++20 analytical core and daemon"
	@echo "make lint      - Run code style, secret scan & invariant checks"
	@echo "make fmt       - Format Python and C/BPF code"
	@echo "make clean     - Clean temporary test artifacts and build directories"
	@echo "make vm-start  - Start local Linux kernel development VM via Lima"
	@echo "make vm-shell  - Open shell in local Linux development VM"
	@echo "make vm-smoke  - Run eBPF LSM smoke test inside local Linux VM"
	@echo "make vm-test   - Run test suite inside local Linux VM"

# Lima VM Configuration (Isolated to $(CURDIR)/.lima to protect macOS host)
LIMA_HOME ?= $(CURDIR)/.lima
export LIMA_HOME
export PATH := /opt/homebrew/bin:$(PATH)
LIMACTL ?= $(shell command -v limactl 2>/dev/null || echo /opt/homebrew/bin/limactl)
VM_NAME ?= kargus-vm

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
	$(LIMACTL) shell $(VM_NAME) bash -c "cd /workspace/k-mesh && make -C kernel/bpf build-linux"

vm-smoke:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd /workspace/k-mesh && make -C kernel/bpf test-layout"

vm-test:
	$(LIMACTL) shell $(VM_NAME) bash -c "cd /workspace/k-mesh && make test"

verify:
	python3 tools/verify_project.py

test:
	python3 -m unittest discover tools/p13_recorder -v

test-bpf-layout:
	make -C kernel/bpf test-layout

build-cpp:
	@mkdir -p services/kargus-assess/build
	cmake -B services/kargus-assess/build -S services/kargus-assess
	cmake --build services/kargus-assess/build

test-cpp: build-cpp
	./services/kargus-assess/build/kargus_assess_tests

lint: verify
	@echo "Linting checks passed."

fmt:
	@command -v black >/dev/null 2>&1 && black tools/ Core_Problems/ || true
	@command -v clang-format >/dev/null 2>&1 && find kernel/bpf/ -name "*.c" -o -name "*.h" | xargs clang-format -i || true

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf target/
	rm -rf services/kargus-assess/build/ build/
