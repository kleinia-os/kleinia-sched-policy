# SPDX-License-Identifier: GPL-2.0
#
# scx_agent — agent-aware sched_ext scheduler
#
# include/vmlinux.h is generated from the Kleinia kernel build (needs
# CONFIG_DEBUG_INFO_BTF=y) and committed. Regenerate with:
#   make vmlinux KERNEL_DIR=/path/to/kernel/tree

CLANG ?= clang
CC    ?= gcc
BPFTOOL ?= bpftool

# Optional kernel tools uapi includes for the BPF side, e.g.
#   make KTOOLS_INC="-I/path/to/ktree/tools/include -I/path/to/ktree/tools/arch/x86/include"
KTOOLS_INC ?=

ARCH_INCLUDES := -D__TARGET_ARCH_x86 -Iinclude -Iinclude/scx $(KTOOLS_INC)
CFLAGS := -g -O2 -Wall -Iinclude -Iinclude/scx $(KTOOLS_INC)
LIBS := $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf)

all: scx_agent

scx_agent.bpf.o: scx_agent.bpf.c include/vmlinux.h $(wildcard include/scx/*.h)
	$(CLANG) -g -O2 -target bpf $(ARCH_INCLUDES) -c $< -o $@

scx_agent.bpf.skel.h: scx_agent.bpf.o
	$(BPFTOOL) gen skeleton $< name scx_agent > $@

scx_agent: scx_agent.c scx_agent.bpf.skel.h
	$(CC) $(CFLAGS) $< $(LIBS) -o $@

# regenerate the committed include/vmlinux.h from a built kernel tree
vmlinux:
	@test -n "$(KERNEL_DIR)" || { echo "usage: make vmlinux KERNEL_DIR=/path/to/kernel/tree (needs CONFIG_DEBUG_INFO_BTF=y)"; exit 1; }
	$(BPFTOOL) btf dump file $(KERNEL_DIR)/vmlinux format c > include/vmlinux.h

clean:
	rm -f scx_agent *.o *.skel.h

.PHONY: all clean vmlinux
