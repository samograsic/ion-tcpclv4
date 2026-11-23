#!/bin/bash
# Runs tests/conformance.py against a fresh ION node using tcp4cli.
# Environment: ION_PREFIX (default ~/ion), ION_SRC (default ~/work/ION-DTN).
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
ION_PREFIX=${ION_PREFIX:-$HOME/ion}
ION_SRC=${ION_SRC:-$HOME/work/ION-DTN}
WORK=${WORK:-/tmp/tcp4-conformance}
NODE=2
PORT=4556

export PATH=$ION_PREFIX/bin:$PATH
export LD_LIBRARY_PATH=$ION_PREFIX/lib
export ION_NODE_LIST_DIR=$WORK/ion

make -s -C "$REPO" ION_SRC="$ION_SRC" ION_LIB="$ION_PREFIX/lib" \
    PREFIX="$ION_PREFIX" install || exit 1

cleanup() {
    pkill -f "bigecho ipn:$NODE.3" 2>/dev/null
    bash "$REPO/tests/ion_node.sh" stop "$WORK/ion" 2>/dev/null
    killm >/dev/null 2>&1
}
trap cleanup EXIT

rm -rf "$WORK"; mkdir -p "$WORK"
killm >/dev/null 2>&1; pkill -x tcp4cli 2>/dev/null; sleep 1
export TCP4CL_TRANSFER_MRU=100000 TCP4CL_DEBUG=1
bash "$REPO/tests/ion_node.sh" start $NODE "$WORK/ion" $PORT || exit 1
(cd "$WORK/ion" && exec bigecho ipn:$NODE.3 > bigecho.log 2>&1) &
sleep 2

python3 "$REPO/tests/conformance.py" 127.0.0.1 $PORT $NODE
rc=$?
if [ $rc -ne 0 ]; then
    echo "--- tcp4cli log"
    grep tcp4cli "$WORK/ion/ion.log" | tail -40
fi
exit $rc
