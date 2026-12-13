#!/usr/bin/env bash
# Orchestrate the full policies payload: the scx subset (build-scx.sh),
# the iox/cax loaders (build-io.sh) and scx_agent (built by `just build`
# into build-out/), merged into build-out/stage and packed as the
# kleinia-policies RPM (dist/nfpm-policies.yaml). Every input is pinned in
# VERSIONS.lock and asserted here before any compile starts.
# Usage: build-policies.sh <kernel-bits-dir> [work-dir] [kernel-tree]
#   kernel-bits-dir: kartifact.sh staging or the kernel-devel artifact's
#                    /usr/src/kleinia-kernel-bits (vmlinux.h + libbpf/ + kver)
#   kernel-tree:     optional; passed through to build-io.sh as the patched
#                    libbpf.a fallback when kernel-bits lacks libbpf/
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$ROOT"

BITS="${1:?usage: build-policies.sh <kernel-bits-dir> [work-dir] [kernel-tree]}"
WORK="${2:-build-out/policies-work}"
KTREE="${3:-}"
STAGE="$ROOT/build-out/stage"

. "$HERE/lock.sh"
KVER="$(lock_get kernel-bits kver)"
SCX_REF="$(lock_get scx-upstream ref)"
SCX_COMMIT="$(lock_get scx-upstream commit)"
read -ra SCX_SUBSET <<<"$(lock_get scx-upstream subset)"
read -ra IOX_ARTIFACTS <<<"$(lock_get iox-cax-policies artifacts)"

# ---- toolchain gates: the pinned scx needs rust>=1.91; cid-form members
# ---- (eevdf/mlfq/flow) need clang>=22 on the BPF side ----
rustv="$(rustc --version | awk '{print $2}')"
[ "$(printf '%s\n1.91\n' "$rustv" | sort -V | head -1)" = "1.91" ] || { echo "FATAL: rustc $rustv < 1.91"; exit 1; }
clangmaj="$(clang --version | head -1 | sed -n 's/.*clang version \([0-9][0-9]*\).*/\1/p')"
[ "${clangmaj:-0}" -ge 22 ] || { echo "FATAL: clang major ${clangmaj:-unknown} < 22 (cid-form subset members need it)"; exit 1; }

# ---- kernel-bits version gate ----
[ -f "$BITS/kver" ] || { echo "FATAL: $BITS/kver stamp missing (regenerate kernel-bits via kartifact.sh)"; exit 1; }
KVER_BITS="$(cat "$BITS/kver")"
[ "$KVER_BITS" = "$KVER" ] || { echo "FATAL: kernel-bits are $KVER_BITS, lock pins $KVER"; exit 1; }

# ---- scx subset ----
bash "$HERE/build-scx.sh" "$WORK/scx" "$WORK/out-scx"

# ---- iox/cax from the in-tree sources ----
if [ -n "$KTREE" ]; then
  bash "$HERE/build-io.sh" "$BITS" "$WORK/out-io" "$KTREE"
else
  bash "$HERE/build-io.sh" "$BITS" "$WORK/out-io"
fi

# ---- merge into the stage root (scx_agent ships in the base
# kleinia-sched-policy RPM, not in this payload) ----
rm -rf "$STAGE"
install -d "$STAGE/usr/bin"
install -m0755 "$WORK"/out-scx/usr/bin/* "$STAGE/usr/bin/"
install -m0755 "$WORK"/out-io/usr/bin/*  "$STAGE/usr/bin/"

# exact-set assert: the lock declares every binary this payload ships —
# no missing builds, no surprise extras
expected="$(printf '%s\n' "${SCX_SUBSET[@]}" "${IOX_ARTIFACTS[@]}" | sort)"
actual="$(ls "$STAGE/usr/bin" | sort)"
if [ "$actual" != "$expected" ]; then
  echo "FATAL: staged binary set diverges from VERSIONS.lock (- lock, + stage):"
  diff <(echo "$expected") <(echo "$actual") || true
  exit 1
fi

# ---- provenance manifest ----
install -d "$STAGE/usr/share/kleinia"
{
  echo "# kleinia policies manifest — inputs pinned in the sched-policy repo"
  echo "# VERSIONS.lock; sha256 lines cover every shipped loader binary"
  echo "kver = $KVER"
  echo "scx_ref = $SCX_REF"
  echo "scx_commit = $SCX_COMMIT"
  echo "iox_cax_source = in-tree loaders/"
  echo "generated_utc = $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  ( cd "$STAGE" && find usr/bin -type f | sort | xargs sha256sum )
} > "$STAGE/usr/share/kleinia/policies.manifest"

# ---- kleinia-policies RPM ----
version="$(git describe --tags --always 2>/dev/null || echo 0.1.0)"
sed "s/{{PKG_VERSION}}/$version/" dist/nfpm-policies.yaml > .nfpm-policies.rendered.yaml
nfpm pkg -f .nfpm-policies.rendered.yaml -p rpm -t build-out/
rm -f .nfpm-policies.rendered.yaml
echo "== policies payload: $(ls "$STAGE/usr/bin" | wc -l) loaders + manifest -> build-out/kleinia-policies-$version RPM =="
