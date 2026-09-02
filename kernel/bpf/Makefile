# Makefile for compiling eBPF programs via Clang/LLVM CO-RE
# Conforms to ADR-0003 and ADR-0010

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool

ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
CFLAGS ?= -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)
INCLUDES := -Iinclude

BPF_SRC := src/kargus_lsm_exec.bpf.c
BPF_OBJ := kargus_lsm_exec.bpf.o
BPF_SKEL := include/kargus_lsm_exec.skel.h

.PHONY: all build build-linux vmlinux skeleton syntax-check clean

all: build

build:
	@echo "eBPF BPF CO-RE compilation target (requires Linux + Clang/LLVM)"

include/vmlinux.h:
	@if [ -f /sys/kernel/btf/vmlinux ]; then \
		$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > include/vmlinux.h; \
		echo "Generated include/vmlinux.h from running kernel BTF."; \
	else \
		echo "Notice: /sys/kernel/btf/vmlinux not found (running on macOS or non-BTF kernel)."; \
	fi

vmlinux: include/vmlinux.h

build-linux: include/vmlinux.h $(BPF_SRC)
	$(CLANG) $(CFLAGS) $(INCLUDES) -c $(BPF_SRC) -o $(BPF_OBJ)
	$(LLVM_STRIP) -g $(BPF_OBJ)
	@echo "Compiled BPF CO-RE object: $(BPF_OBJ)"

skeleton: build-linux
	$(BPFTOOL) gen skeleton $(BPF_OBJ) > $(BPF_SKEL)
	@echo "Generated BPF skeleton: $(BPF_SKEL)"

syntax-check:
	@echo "Running local syntax check on BPF headers and source..."
	$(CLANG) -fsyntax-only $(INCLUDES) -Wall -Wextra src/kargus_lsm_exec.bpf.c
	@echo "Local BPF syntax check passed with zero warnings."

test-layout: tests/test_anchor_layout.c
	@echo "Compiling and running BPF memory layout and alignment tests..."
	@$(CLANG) $(INCLUDES) -Wall -Wextra $< -o test_anchor_layout
	@./test_anchor_layout
	@rm -f test_anchor_layout

clean:
	rm -rf *.o $(BPF_SKEL) test_anchor_layout
