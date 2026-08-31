# K-ARGUS Root Makefile
# Unified developer facade for verification, formatting, testing, and builds.

SHELL := /bin/bash
.PHONY: all verify test lint fmt check help clean vm-start vm-shell vm-smoke vm-test

all: verify test

help:
	@echo "K-ARGUS Developer Command Facade"
	@echo "================================="
	@echo "make verify    - Run the canonical system-wide verification suite"
	@echo "make test      - Run automated repository unit & integration tests"
	@echo "make lint      - Run code style, secret scan & invariant checks"
	@echo "make fmt       - Format Python and C/BPF code"
	@echo "make clean     - Clean temporary test artifacts"
	@echo "make vm-start  - Start local Linux kernel development VM via Lima"
	@echo "make vm-shell  - Open shell in local Linux development VM"
	@echo "make vm-smoke  - Run eBPF LSM smoke test inside local Linux VM"
	@echo "make vm-test   - Run test suite inside local Linux VM"

vm-start:
	@command -v limactl >/dev/null 2>&1 || (echo "Error: Lima not installed. Run 'brew install lima'" && exit 1)
	limactl start testbed/lima/kargus-vm.yaml

vm-shell:
	lima

vm-smoke:
	lima sudo make smoke

vm-test:
	lima make test

verify:
	python3 tools/verify_project.py

test:
	python3 -m unittest discover tools/p13_recorder -v

lint: verify
	@echo "Linting checks passed."

fmt:
	@command -v black >/dev/null 2>&1 && black tools/ Core_Problems/ || true
	@command -v clang-format >/dev/null 2>&1 && find kernel/bpf/ -name "*.c" -o -name "*.h" | xargs clang-format -i || true

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf target/
