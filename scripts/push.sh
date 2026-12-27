#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Copyright (c) 2026 The Kleinia Authors
#
# Publish the policies RPM-carrier artifact image. $KLN_REGISTRY contract
# (see the kleinia assembly repo): default pushes to ghcr.io/<owner> with
# the workflow token — a fork publishes to its own namespace; a repo
# variable points this at an internal registry. Tags: <version>, floating
# main, and k<KVER> where KVER is the kernel-bits kver stamp — the payload
# embeds kernel-ABI-bound iox/cax loaders, so the assembly repo pins the
# kernel-keyed tag. Without credentials (and outside ghcr/GITHUB_TOKEN) the
# push is skipped, not failed.
#
# Usage: push.sh <kernel-bits-dir>
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
. "$HERE/packaging/kernel-bits.sh"

BITS="${1:?usage: push.sh <kernel-bits-dir> (its kver stamp names the k<kver> tag)}"

REG="${KLN_REGISTRY:-ghcr.io/${GITHUB_REPOSITORY_OWNER:-kleinia-os}}"
IMG="kleinia-policies"
VER="$(git describe --tags --always 2>/dev/null || echo 0.1.0)"
KVER="$(kbits_kver "$BITS")"

opts=()
case "${REG%%/*}" in ghcr.io) ;; *) opts=(--tls-verify=false) ;; esac

if ! podman image exists localhost/kleinia/kleinia-policies:rpm; then
  echo "FATAL: artifact image not built (run: just policies-artifact <kernel-bits>)" >&2
  exit 2
fi

user="${KLN_REGISTRY_USER:-}"; pass="${KLN_REGISTRY_PASSWORD:-}"
if [ -z "$user" ] || [ -z "$pass" ]; then
  if [ "${REG%%/*}" = ghcr.io ] && [ -n "${GITHUB_TOKEN:-}" ]; then
    user="${GITHUB_REPOSITORY_OWNER:-kleinia-os}"; pass="$GITHUB_TOKEN"
  else
    echo "push skipped (no registry credentials and no GITHUB_TOKEN)"
    exit 0
  fi
fi

echo "$pass" | podman login "${opts[@]}" "$REG" -u "$user" --password-stdin >/dev/null
for t in "$VER" main "k$KVER"; do
  podman tag localhost/kleinia/kleinia-policies:rpm "$REG/$IMG:$t"
  podman push "${opts[@]}" "$REG/$IMG:$t"
  echo "pushed: $REG/$IMG:$t"
done
