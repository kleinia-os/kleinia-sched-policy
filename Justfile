# SPDX-License-Identifier: GPL-2.0
# Copyright (c) 2026 The Kleinia Authors
#
# Unified build interface: just build / test / package / policies / image.
# All build artifacts land in ./build-out/ (gitignored).
#
# Every recipe that compiles takes a kernel-bits directory: the kernel-devel
# artifact tree carrying vmlinux.h, a patched libbpf and the kver stamp
# (`just policies` in CI stages it as build-out/kernel-bits). The BPF side of
# scx_agent and the iox/cax loaders compile against that vmlinux.h, and the
# kver stamp is the kernel version these binaries are bound to.
#
# Toolchain: clang, gcc, bpftool, libbpf dev headers (pkg-config libbpf),
# plus just/nfpm for packaging; `just policies` additionally needs the
# rust (>=1.91) and clang >=22 toolchain.

default: build

# Package version (tag-driven; short sha until the first tag exists)
version := `git describe --tags --always 2>/dev/null || echo 0.1.0`

# kernel-bits directory: positional argument, else $KERNEL_BITS, else error
build kernel-bits=(env("KERNEL_BITS", "")):
    #!/usr/bin/env bash
    set -euo pipefail
    KB="{{kernel-bits}}"
    [ -n "$KB" ] || {
        echo "build: kernel-bits directory required — just build <kernel-bits>, or export KERNEL_BITS=<dir>"
        echo "       (kernel-bits come from the kernel-devel artifact: vmlinux.h + libbpf/ + kver stamp)"
        exit 1
    }
    KB="$(realpath "$KB")"
    bash packaging/kernel-bits.sh check "$KB" >/dev/null
    command -v clang >/dev/null || { echo "build: clang missing"; exit 1; }
    pkg-config --libs libbpf >/dev/null 2>&1 || { echo "build: libbpf dev (pkg-config libbpf) missing"; exit 1; }
    command -v bpftool >/dev/null || { echo "build: bpftool missing"; exit 1; }
    rm -rf build-out/scx-agent-build
    mkdir -p build-out
    cp -a scx_agent build-out/scx-agent-build
    make -C build-out/scx-agent-build -j"$(nproc)" VMLINUX_H="$KB/vmlinux.h"
    cp build-out/scx-agent-build/scx_agent build-out/

# Syntax-check packaging scripts, then smoke the built loader (help exits 0)
test kernel-bits=(env("KERNEL_BITS", "")): (build kernel-bits)
    #!/usr/bin/env bash
    set -euo pipefail
    bash -n packaging/kernel-bits.sh packaging/build-scx.sh packaging/build-io.sh packaging/build-policies.sh scripts/push.sh
    ./build-out/scx_agent -h >/dev/null
    echo "test: OK (script syntax + scx_agent -h smoke)"

# Package ./build-out/ plus dist/systemd/ and packaging/ declarations into an RPM
# (version is rendered from git into a transient root-level config)
package kernel-bits=(env("KERNEL_BITS", "")): (build kernel-bits)
    sed "s/{{"{{PKG_VERSION}}"}}/{{version}}/" dist/nfpm.yaml > .nfpm.rendered.yaml
    nfpm pkg -f .nfpm.rendered.yaml -p rpm -t build-out/
    rm -f .nfpm.rendered.yaml

# Full policies payload: scx subset + iox/cax loaders + scx_agent, staged
# into build-out/stage and packed as the kleinia-policies RPM. The scx pin
# comes from VERSIONS.lock; the kernel version and vmlinux.h come from the
# kernel-bits tree (vmlinux.h + libbpf/ + kver stamp), which kartifact.sh
# stages or the kernel-devel artifact ships as /usr/src/kleinia-kernel-bits.
policies kernel-bits: (build kernel-bits)
    #!/usr/bin/env bash
    set -euo pipefail
    [ -d "{{kernel-bits}}" ] || { echo "policies: kernel-bits dir not found: {{kernel-bits}}"; exit 1; }
    bash packaging/build-policies.sh "$(realpath "{{kernel-bits}}")"

# RPM-carrier artifact image (org-wide rpm-in-oci layout): carries every
# RPM in build-out/ (base package + policies payload) for the kleinia
# assembly repo's artifacts.yml
policies-artifact kernel-bits: (package kernel-bits)
    #!/usr/bin/env bash
    set -euo pipefail
    just policies "{{kernel-bits}}"
    podman build -q --target artifacts -f dist/Containerfile -t localhost/kleinia/kleinia-policies:rpm .

# Runnable demo image: Fedora + libbpf + every RPM in build-out/ (run
# `just policies <kernel-bits>` first to include the policies payload)
image kernel-bits=(env("KERNEL_BITS", "")): (package kernel-bits)
    podman build --target runtime -f dist/Containerfile -t localhost/kleinia/kleinia-sched-policy:{{version}} .

clean:
    rm -rf build-out
