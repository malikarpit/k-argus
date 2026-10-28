# Makefile for compiling eBPF programs via Clang/LLVM CO-RE
# Conforms to ADR-0003 and ADR-0010

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool

ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
CFLAGS ?= -g -O2
override BPF_CFLAGS := -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Wextra -Werror
BUILD_DIR ?= .
BTF_FILE ?= /sys/kernel/btf/vmlinux
INCLUDES := -I$(BUILD_DIR)/include -Iinclude

LSM_SRC := src/kargus_lsm_exec.bpf.c
LSM_OBJ := $(BUILD_DIR)/kargus_lsm_exec.bpf.o
LSM_SKEL := $(BUILD_DIR)/include/kargus_lsm_exec.skel.h

XDP_SRC := src/kargus_xdp_filter.bpf.c
XDP_OBJ := $(BUILD_DIR)/kargus_xdp_filter.bpf.o
XDP_SKEL := $(BUILD_DIR)/include/kargus_xdp_filter.skel.h

.PHONY: all build build-linux check-linux vmlinux skeleton syntax-check test-layout clean
.DELETE_ON_ERROR:

all: build

build: build-linux
	@echo "eBPF BPF CO-RE compilation target (requires Linux + Clang/LLVM)"

check-linux:
	@test "$$(uname -s)" = Linux || { echo "BLOCKED: real BPF compilation requires Linux; use syntax-check/test-layout for portable checks."; exit 1; }

vmlinux: check-linux
	@set -eu; \
	test -f "$(BTF_FILE)" || { echo "BLOCKED: current kernel BTF input missing: $(BTF_FILE)"; exit 1; }; \
	mkdir -p "$(BUILD_DIR)/include"; \
	tmp=$$(mktemp "$(BUILD_DIR)/include/.vmlinux.XXXXXX"); \
	trap 'rm -f "$$tmp"' EXIT; trap 'exit 1' HUP INT TERM; \
	$(BPFTOOL) btf dump file "$(BTF_FILE)" format c > "$$tmp"; \
	test -s "$$tmp"; \
	mv -f "$$tmp" "$(BUILD_DIR)/include/vmlinux.h"

build-linux: vmlinux $(LSM_SRC) $(XDP_SRC)
	@set -eu; \
	tmp=$$(mktemp -d "$(BUILD_DIR)/.objects.XXXXXX"); \
	trap 'rm -rf "$$tmp"' EXIT; trap 'exit 1' HUP INT TERM; \
	$(CLANG) $(CFLAGS) $(BPF_CFLAGS) $(INCLUDES) -c $(LSM_SRC) -o "$$tmp/lsm.o"; \
	$(LLVM_STRIP) -g "$$tmp/lsm.o"; \
	$(CLANG) $(CFLAGS) $(BPF_CFLAGS) $(INCLUDES) -c $(XDP_SRC) -o "$$tmp/xdp.o"; \
	$(LLVM_STRIP) -g "$$tmp/xdp.o"; \
	mv -f "$$tmp/lsm.o" "$(LSM_OBJ)"; \
	mv -f "$$tmp/xdp.o" "$(XDP_OBJ)"
	@echo "Compiled BPF CO-RE objects: $(LSM_OBJ), $(XDP_OBJ)"

skeleton: build-linux
	@set -eu; \
	tmp=$$(mktemp -d "$(BUILD_DIR)/include/.skeletons.XXXXXX"); \
	trap 'rm -rf "$$tmp"' EXIT; trap 'exit 1' HUP INT TERM; \
	$(BPFTOOL) gen skeleton "$(LSM_OBJ)" > "$$tmp/lsm.h"; \
	$(BPFTOOL) gen skeleton "$(XDP_OBJ)" > "$$tmp/xdp.h"; \
	test -s "$$tmp/lsm.h"; test -s "$$tmp/xdp.h"; \
	mv -f "$$tmp/lsm.h" "$(LSM_SKEL)"; \
	mv -f "$$tmp/xdp.h" "$(XDP_SKEL)"
	@echo "Generated BPF skeletons: $(LSM_SKEL), $(XDP_SKEL)"

syntax-check:
	@echo "Running local syntax check on BPF headers and source..."
	$(CLANG) -fsyntax-only $(INCLUDES) -Wall -Wextra -Werror -Wno-unknown-attributes -Wno-unused-parameter $(LSM_SRC)
	$(CLANG) -fsyntax-only $(INCLUDES) -Wall -Wextra -Werror -Wno-unknown-attributes -Wno-unused-parameter $(XDP_SRC)
	@echo "Local BPF syntax check passed with zero warnings for LSM and XDP; Linux build/load/attach NOT_RUN."

test-layout: tests/test_anchor_layout.c
	@echo "Compiling and running BPF memory layout and alignment tests..."
	@set -eu; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; trap 'exit 1' HUP INT TERM; \
	$(CLANG) $(INCLUDES) -Wall -Wextra -Werror $< -o "$$tmp/test_anchor_layout"; \
	"$$tmp/test_anchor_layout"

clean:
	rm -f "$(LSM_OBJ)" "$(XDP_OBJ)" "$(LSM_SKEL)" "$(XDP_SKEL)"
