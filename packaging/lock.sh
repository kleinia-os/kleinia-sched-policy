# SPDX-License-Identifier: GPL-2.0
# Copyright (c) 2026 The Kleinia Authors
#
# VERSIONS.lock reader shared by the policy build scripts. The lock is the
# single source for every pinned input; scripts must not keep their own
# copies of pins. Format contract:
#   - INI-style "[section]" headers
#   - "key = value" lines; a trailing backslash continues the value on the
#     next line (continuations join with a single space)
#   - whole-line "#" comments are skipped; trailing " # comment" is stripped
#   - keys match exactly; a missing key is a hard error (typo guard)
# shellcheck shell=bash

lock_file() {
  printf '%s\n' "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/VERSIONS.lock"
}

lock_get() { # lock_get <section> <key> — prints the value, fails if absent
  local out
  out="$(awk -v sec="[$1]" -v key="$2" '
    {
      line = $0
      sub(/\r$/, "", line)
      if (line ~ /^[ \t]*\[[^]]+\][ \t]*$/) {
        secname = line
        gsub(/[ \t]/, "", secname)
        cur = (secname == sec)
        next
      }
      if (!cur) next
      if (line ~ /^[ \t]*#/) next
      if (line ~ /^[ \t]*$/) next
      while (line ~ /\\$/) {
        sub(/\\[ \t]*$/, "", line)
        if ((getline nxt) <= 0) break
        sub(/\r$/, "", nxt)
        line = line " " nxt
      }
      if (match(line, /^[ \t]*[A-Za-z0-9_.-]+[ \t]*=/)) {
        k = substr(line, 1, RLENGTH)
        gsub(/[ \t=]/, "", k)
        if (k != key) next
        v = substr(line, RLENGTH + 1)
        sub(/^[ \t]+/, "", v)
        sub(/[ \t]+#.*$/, "", v)
        print v
        found = 1
        exit
      }
    }
    END { exit(found ? 0 : 1) }
  ' "$(lock_file)")" || { echo "FATAL: VERSIONS.lock [$1] has no key '$2'" >&2; return 1; }
  printf '%s\n' "$out"
}
