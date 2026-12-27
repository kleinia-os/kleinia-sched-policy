# SPDX-License-Identifier: GPL-2.0
#
# scx_agent — agent-aware sched_ext scheduler
#
# The BPF side compiles against the vmlinux.h of the kernel it will be loaded
# on, taken from the kernel-bits tree; this repo carries no vmlinux.h:
#   make VMLINUX_H=/path/to/kernel-bits/vmlinux.h
# `just build <kernel-bits>` drives this recipe with that path.

CLANG ?= clang
CC    ?= gcc
BPFTOOL ?= bpftool

# external vmlinux.h; required to build the BPF object, and its directory is
# where <scx/common.bpf.h>'s "vmlinux.h" include resolves
VMLINUX_H ?=
VMLINUX_INC := $(if $(VMLINUX_H),-I$(dir $(VMLINUX_H)))

ARCH_INCLUDES := -D__TARGET_ARCH_x86 -Iinclude -Iinclude/scx $(VMLINUX_INC)
CFLAGS := -g -O2 -Wall -Iinclude -Iinclude/scx
LIBS := $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf)

all: scx_agent

scx_agent.bpf.o: scx_agent.bpf.c $(VMLINUX_H) $(wildcard include/scx/*.h)
	@test -n "$(VMLINUX_H)" || { echo "scx_agent: VMLINUX_H unset — pass the kernel-bits vmlinux.h: make VMLINUX_H=<kernel-bits>/vmlinux.h"; exit 1; }
	@test -f "$(VMLINUX_H)" || { echo "scx_agent: VMLINUX_H not found: $(VMLINUX_H)"; exit 1; }
	$(CLANG) -g -O2 -target bpf $(ARCH_INCLUDES) -c $< -o $@

scx_agent.bpf.skel.h: scx_agent.bpf.o
	$(BPFTOOL) gen skeleton $< name scx_agent > $@

scx_agent: scx_agent.c scx_agent.bpf.skel.h
	$(CC) $(CFLAGS) $< $(LIBS) -o $@

clean:
	rm -f scx_agent *.o *.skel.h

.PHONY: all clean
