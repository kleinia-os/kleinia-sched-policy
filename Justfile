# SPDX-License-Identifier: GPL-2.0
# Copyright (c) 2026 The Kleinia Authors
#
# Unified build interface: just build / test / package.
# All build artifacts land in ./build-out/ (gitignored).
#
# Toolchain: clang, gcc, bpftool, libbpf dev headers (pkg-config libbpf),
# plus just/nfpm for packaging.

default: build

# Package version (tag-driven; short sha until the first tag exists)
version := `git describe --tags --always 2>/dev/null || echo 0.1.0`

# Build scx_agent out-of-tree into ./build-out/ (the tracked tree stays
# pristine: scx_agent.bpf.skel.h is committed and must not be regenerated
# into the source tree — regeneration was verified byte-identical).
build:
    #!/usr/bin/env bash
    set -euo pipefail
    command -v clang >/dev/null || { echo "build: clang missing"; exit 1; }
    pkg-config --libs libbpf >/dev/null 2>&1 || { echo "build: libbpf dev (pkg-config libbpf) missing"; exit 1; }
    command -v bpftool >/dev/null || { echo "build: bpftool missing"; exit 1; }
    rm -rf build-out/scx-agent-build
    mkdir -p build-out
    cp -a scx_agent build-out/scx-agent-build
    make -C build-out/scx-agent-build -j"$(nproc)"
    cp build-out/scx-agent-build/scx_agent build-out/

# Syntax-check packaging scripts, then smoke the built loader (help exits 0)
test: build
    #!/usr/bin/env bash
    set -euo pipefail
    bash -n packaging/build-scx.sh packaging/build-io.sh
    ./build-out/scx_agent -h >/dev/null
    echo "test: OK (script syntax + scx_agent -h smoke)"

# Package ./build-out/ plus dist/systemd/ and packaging/ declarations into an RPM
# (version is rendered from git into a transient root-level config)
package: build
    sed "s/{{"{{PKG_VERSION}}"}}/{{version}}/" dist/nfpm.yaml > .nfpm.rendered.yaml
    nfpm pkg -f .nfpm.rendered.yaml -p rpm -t build-out/
    rm -f .nfpm.rendered.yaml

# Build the OCI image (embeds the RPM via dist/Containerfile) into the local store
image:
    podman build -f dist/Containerfile -t localhost/kleinia/kleinia-sched-policy:{{version}} .

clean:
    rm -rf build-out
