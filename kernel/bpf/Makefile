# Makefile for compiling eBPF programs via Clang/LLVM CO-RE

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool

CFLAGS ?= -g -O2 -target bpf -D__TARGET_ARCH_x86

INCLUDES := -Iinclude

all: build

build:
	@echo "eBPF BPF CO-RE compilation target (requires Linux + Clang/LLVM)"

clean:
	rm -rf *.o
