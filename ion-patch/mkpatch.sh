#!/bin/bash
# Produces a patch that adds the TCPCLv4 CLA to a given ION release.
#
#   ion-patch/mkpatch.sh <ION git clone> <tag or branch> <output.patch>
#
# The patch is made in a temporary worktree of the clone (your checkout is
# not touched) by running integrate.sh and diffing the result.  Apply it
# with `patch -p1` or `git apply` at the top of the matching ION tree.
#
# Author: Samo Grasic, LateLab AB, Sweden
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
CLONE=${1:?usage: $0 <ION git clone> <tag or branch> <output.patch>}
REF=${2:?usage: $0 <ION git clone> <tag or branch> <output.patch>}
OUT=${3:?usage: $0 <ION git clone> <tag or branch> <output.patch>}
case "$OUT" in /*) ;; *) OUT=$PWD/$OUT ;; esac

WT=$(mktemp -d)/ion
trap 'git -C "$CLONE" worktree remove --force "$WT" 2>/dev/null; rm -rf "$(dirname "$WT")"' EXIT
git -C "$CLONE" worktree add -q --detach "$WT" "$REF"
bash "$HERE/integrate.sh" "$WT" > /dev/null
git -C "$WT" add -A
{
    echo "Add the TCPCLv4 (RFC 9174) convergence-layer adapter tcp4cli/tcp4clo"
    echo "to ION $REF ($(git -C "$WT" rev-parse --short HEAD))."
    echo
    echo "Author: Samo Grasic, LateLab AB, Sweden"
    echo "Apply at the top of the ION source tree with: patch -p1 < $(basename "$OUT")"
    echo "then run: autoreconf -fi && ./configure && make && sudo make install"
    echo
    git -C "$WT" diff --cached --stat
    echo
    git -C "$WT" diff --cached
} > "$OUT"
echo "wrote $OUT"
