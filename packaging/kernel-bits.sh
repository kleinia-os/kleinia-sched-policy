# SPDX-License-Identifier: GPL-2.0
# Copyright (c) 2026 The Kleinia Authors
#
# kernel-bits contract shared by every build entry of this repo. kernel-bits
# is the tree from the kernel-devel artifact (the kernel workspace stages it
# as /usr/src/kleinia-kernel-bits): vmlinux.h for the exact kernel the
# payload is built against, a patched libbpf (archive + headers), and a kver
# stamp. The stamp is this repo's single source of the kernel version; the
# repo itself carries no kernel release number and no vmlinux.h.
#
# Usage:
#   kernel-bits.sh check <kernel-bits-dir>   validate the tree, print the kver
#   kernel-bits.sh kver  <kernel-bits-dir>   validate the stamp, print the kver
#
# The kver stamp must hold exactly one release of the form x.y.z-kleinia (the
# upstream series plus the Kleinia LOCALVERSION); anything else is a hard
# error, because the tag k<kver> and the RPM provenance manifest are derived
# from it verbatim.
# shellcheck shell=bash

KVER_FORMAT='^[0-9]+\.[0-9]+\.[0-9]+-kleinia$'

kbits_kver() { # kbits_kver <kernel-bits-dir> — prints the validated kver
  local dir="$1" kver
  [ -n "$dir" ] || { echo "FATAL: kernel-bits directory required" >&2; return 1; }
  [ -d "$dir" ] || { echo "FATAL: kernel-bits directory not found: $dir" >&2; return 1; }
  [ -f "$dir/kver" ] || {
    echo "FATAL: $dir/kver stamp missing — kernel-bits come from the kernel-devel artifact (/usr/src/kleinia-kernel-bits), which carries it" >&2
    return 1
  }
  kver="$(head -n 1 "$dir/kver" | tr -d '\r')"
  [[ "$kver" =~ $KVER_FORMAT ]] || {
    echo "FATAL: $dir/kver holds '$kver', expected a single x.y.z-kleinia release" >&2
    return 1
  }
  printf '%s\n' "$kver"
}

kbits_check() { # kbits_check <kernel-bits-dir> — kver + vmlinux.h presence
  local dir="$1" kver
  kver="$(kbits_kver "$dir")" || return 1
  [ -f "$dir/vmlinux.h" ] || {
    echo "FATAL: $dir/vmlinux.h missing — kernel-bits must carry the vmlinux.h generated from that kernel's BTF" >&2
    return 1
  }
  printf '%s\n' "$kver"
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
  case "${1:-}" in
    kver)  kbits_kver "${2:-}" ;;
    check) kbits_check "${2:-}" ;;
    *) echo "usage: kernel-bits.sh {check|kver} <kernel-bits-dir>" >&2; exit 2 ;;
  esac
fi
