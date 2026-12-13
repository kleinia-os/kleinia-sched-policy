#!/usr/bin/env bash
# Build the upstream sched-ext/scx scheduler subset pinned in VERSIONS.lock
# ([scx-upstream]: repo/ref/commit/subset). The pin is anchored in the git
# object model: shallow clone at the tag, HEAD asserted equal to the pinned
# commit sha (GitHub tag tarballs are regenerated on the fly and are not
# byte-stable, so they are not used as a pin). Cargo dependencies are
# vendored into the work dir so the compile itself runs offline and
# reproducibly. scx is CO-RE: the build-host kernel is irrelevant.
# Usage: build-scx.sh <work-dir> <out-dir>
#   work-dir: scratch dir (src checkout + vendored crates; reusable)
#   out-dir:  receives usr/bin/<scheduler> for each subset member
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lock.sh"

WORK="$(realpath -m "${1:?usage: build-scx.sh <work-dir> <out-dir>}")"
OUT="$(realpath -m "${2:?out dir}")"
REPO="$(lock_get scx-upstream repo)"
REF="$(lock_get scx-upstream ref)"
COMMIT="$(lock_get scx-upstream commit)"
read -ra SUBSET <<<"$(lock_get scx-upstream subset)"
[ "${#SUBSET[@]}" -gt 0 ] || { echo "FATAL: empty scx subset in VERSIONS.lock"; exit 1; }

mkdir -p "$WORK" && cd "$WORK"
if [ -d src/.git ] && [ "$(git -C src rev-parse HEAD)" = "$COMMIT" ]; then
  echo "== reusing verified scx checkout at $COMMIT =="
else
  rm -rf src
  git clone --quiet --depth 1 --branch "$REF" "$REPO" src
  GOT="$(git -C src rev-parse HEAD)"
  [ "$GOT" = "$COMMIT" ] || { echo "FATAL: scx $REF is at $GOT, lock pins $COMMIT (tag moved? bump VERSIONS.lock)"; exit 1; }
fi
cd src

# vendored crates -> offline, reproducible dependency set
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
  [ -f "target/release/$b" ] || { echo "FATAL: $b did not build (removed upstream? review the subset in VERSIONS.lock)"; exit 1; }
  strip "target/release/$b"
  install -m0755 "target/release/$b" "$OUT/usr/bin/"
done
echo "== scx installed (${#SUBSET[@]}): ${SUBSET[*]} =="
