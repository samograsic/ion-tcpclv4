#!/bin/bash
# Runs every test suite: wire-format unit tests, RFC 9174 conformance,
# ION <-> ION, and ION <-> Hardy interoperability.
# Environment: ION_PREFIX, ION_SRC, HARDY_DIR (see individual scripts).
set -u
DIR=$(cd "$(dirname "$0")" && pwd)
ION_PREFIX=${ION_PREFIX:-$HOME/ion}
ION_SRC=${ION_SRC:-$HOME/work/ION-DTN}
rc=0
run() {
    echo; echo "########## $1"
    shift
    "$@" || rc=1
}
run "unit tests" make -s -C "$DIR/.." ION_SRC="$ION_SRC" \
    ION_LIB="$ION_PREFIX/lib" check
run "RFC 9174 conformance" bash "$DIR/run_conformance.sh"
run "ION <-> ION" bash "$DIR/interop_ion.sh"
run "ION <-> Hardy" bash "$DIR/interop_hardy.sh"
echo
[ $rc -eq 0 ] && echo "ALL SUITES PASSED" || echo "SOME SUITES FAILED"
exit $rc
