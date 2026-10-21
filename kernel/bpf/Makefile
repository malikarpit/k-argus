# Makefile for compiling eBPF programs via Clang/LLVM CO-RE
# Conforms to ADR-0003 and ADR-0010

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool

ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
CFLAGS ?= -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)
INCLUDES := -Iinclude

LSM_SRC := src/kargus_lsm_exec.bpf.c
LSM_OBJ := kargus_lsm_exec.bpf.o
LSM_SKEL := include/kargus_lsm_exec.skel.h

XDP_SRC := src/kargus_xdp_filter.bpf.c
XDP_OBJ := kargus_xdp_filter.bpf.o
XDP_SKEL := include/kargus_xdp_filter.skel.h

.PHONY: all build build-linux check-linux vmlinux skeleton syntax-check test-layout clean
.DELETE_ON_ERROR:

all: build

build: build-linux
	@echo "eBPF BPF CO-RE compilation target (requires Linux + Clang/LLVM)"

check-linux:
	@test "$$(uname -s)" = Linux || { echo "BLOCKED: real BPF compilation requires Linux; use syntax-check/test-layout for portable checks."; exit 1; }

include/vmlinux.h:
	@if [ -f /sys/kernel/btf/vmlinux ]; then \
		$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > include/vmlinux.h || exit 1; \
		echo "Generated include/vmlinux.h from running kernel BTF."; \
	else \
		echo "BLOCKED: /sys/kernel/btf/vmlinux not found; cannot generate a CO-RE header."; \
		exit 1; \
	fi

vmlinux: include/vmlinux.h

build-linux: check-linux include/vmlinux.h $(LSM_SRC) $(XDP_SRC)
	$(CLANG) $(CFLAGS) $(INCLUDES) -c $(LSM_SRC) -o $(LSM_OBJ)
	$(LLVM_STRIP) -g $(LSM_OBJ)
	$(CLANG) $(CFLAGS) $(INCLUDES) -c $(XDP_SRC) -o $(XDP_OBJ)
	$(LLVM_STRIP) -g $(XDP_OBJ)
	@echo "Compiled BPF CO-RE objects: $(LSM_OBJ), $(XDP_OBJ)"

skeleton: build-linux
	$(BPFTOOL) gen skeleton $(LSM_OBJ) > $(LSM_SKEL)
	$(BPFTOOL) gen skeleton $(XDP_OBJ) > $(XDP_SKEL)
	@echo "Generated BPF skeletons: $(LSM_SKEL), $(XDP_SKEL)"

syntax-check:
	@echo "Running local syntax check on BPF headers and source..."
	$(CLANG) -fsyntax-only $(INCLUDES) -Wall -Wextra -Werror -Wno-unknown-attributes -Wno-unused-parameter $(LSM_SRC)
	$(CLANG) -fsyntax-only $(INCLUDES) -Wall -Wextra -Werror -Wno-unknown-attributes -Wno-unused-parameter $(XDP_SRC)
	@echo "Local BPF syntax check passed with zero warnings for LSM and XDP; Linux build/load/attach NOT_RUN."

test-layout: tests/test_anchor_layout.c
	@echo "Compiling and running BPF memory layout and alignment tests..."
	@$(CLANG) $(INCLUDES) -Wall -Wextra -Werror $< -o test_anchor_layout
	@./test_anchor_layout
	@rm -f test_anchor_layout

clean:
	rm -rf *.o $(BPF_SKEL) test_anchor_layout
