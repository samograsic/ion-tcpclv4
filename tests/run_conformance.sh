#!/bin/bash
# Runs tests/conformance.py against a fresh ION node using tcp4cli.
# Environment: ION_PREFIX (default ~/ion), ION_SRC (default ~/work/ION-DTN).
#
# Author: Samo Grasic, LateLab AB, Sweden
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

env -u TLS make -s -C "$REPO" ION_SRC="$ION_SRC" ION_LIB="$ION_PREFIX/lib" \
    PREFIX="$ION_PREFIX" "${TCP4CL_INSTALL_TARGET:-install}" || exit 1

cleanup() {
    pkill -f "bigecho ipn:$NODE.3" 2>/dev/null
    bash "$REPO/tests/ion_node.sh" stop "$WORK/ion" 2>/dev/null
    bash "$REPO/tests/ion_node.sh" purge
}
trap cleanup EXIT

rm -rf "$WORK"; mkdir -p "$WORK"
bash "$REPO/tests/ion_node.sh" purge
export TCP4CL_TRANSFER_MRU=100000 TCP4CL_DEBUG=1

# TLS=1: ION requires TLS (node certificate, test CA, default NODE-ID
# policy) and the whole suite runs over TLS, plus the TLS tests.
# TLS=opportunistic: the same, but ION accepts plaintext peers
# (TCP4CL_TLS_REQUIRE=0), which must then get no bundles.
if [ "${TLS:-0}" = opportunistic ]; then
    export TCP4CL_TLS_REQUIRE=0 TCP4CL_TEST_TLS_REQUIRE=0
    TLS=1
fi
if [ "${TLS:-0}" = 1 ]; then
    bash "$REPO/tests/make_certs.sh" "$WORK/certs" >/dev/null || exit 1
    export TCP4CL_TLS_CERT=$WORK/certs/node$NODE.pem
    export TCP4CL_TLS_KEY=$WORK/certs/node$NODE.key
    export TCP4CL_TLS_CA=$WORK/certs/ca.pem
    export TCP4CL_TEST_TLS_DIR=$WORK/certs
fi
# In TLS mode ION also has a plan for node 7 at a listener run by
# conformance.py, so ION's active (TLS client) role is tested too.
PEERS=()
[ "${TLS:-0}" = 1 ] && PEERS=("7=127.0.0.1:4599")
bash "$REPO/tests/ion_node.sh" start $NODE "$WORK/ion" $PORT "${PEERS[@]}" \
    || exit 1
(cd "$WORK/ion" && exec bigecho ipn:$NODE.3 > bigecho.log 2>&1) &
sleep 2

python3 "$REPO/tests/conformance.py" 127.0.0.1 $PORT $NODE
rc=$?
if [ $rc -ne 0 ]; then
    echo "--- tcp4cli log"
    grep tcp4cli "$WORK/ion/ion.log" | tail -40
fi
exit $rc
