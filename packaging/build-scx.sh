#!/usr/bin/env bash
# Build upstream sched-ext/scx subset (see VERSIONS.lock) with vendored deps
# for offline/reproducible image builds. CO-RE: build-host kernel irrelevant.
#
# Usage: build-scx.sh <work-dir> <out-dir> [tarball]
#   tarball: optional pre-fetched gh api tarball of the pinned tag
set -euo pipefail

WORK="${1:?work dir}"
OUT="${2:?out dir}"
TARBALL="${3:-}"
SCX_REF="v1.1.4"
# NOTE: v1.1.4 has NO scxcli/scxtui (post-tag tooling) and NO catalog.json.
# Optional debugging TUI available as `scxtop` if ever needed.
SUBSET=(scx_bpfland scx_eevdf scx_cosmos scx_lavd)

mkdir -p "$WORK" && cd "$WORK"
if [ -n "$TARBALL" ]; then
  mkdir -p src && tar -xzf "$TARBALL" -C src --strip-components=1
else
  mkdir -p src
  gh api "repos/sched-ext/scx/tarball/refs/tags/$SCX_REF" > scx.tar.gz
  tar -xzf scx.tar.gz -C src --strip-components=1
fi
cd src

# offline vendor
cargo vendor ../vendor > /dev/null
mkdir -p .cargo
cat > .cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "../vendor"
EOF

cargo build --offline --release $(printf ' -p %s' "${SUBSET[@]}")

install -d "$OUT/usr/bin"
for b in "${SUBSET[@]}"; do
  install -m0755 "target/release/$b" "$OUT/usr/bin/"
done
echo "installed: ${SUBSET[*]}"
