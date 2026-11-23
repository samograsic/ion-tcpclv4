#!/bin/bash
# Interoperability tests: ION (tcp4cli, TCPCLv4) <-> Hardy (Rust, TCPCLv4).
#
#   T1  Hardy `bp ping` -> ION bpecho        session initiated by Hardy;
#                                            echo replies return over it.
#   T2  same, 200 kB bundles, both sides'    multi-segment transfers in
#       Segment MRU forced to 16 KiB         both directions.
#   T3  ION bping -> Hardy bpa-server echo   session initiated by ION
#                                            (egress plan); replies return
#                                            over it.
#   T4  outage: bping while Hardy is down,   bundles wait in ION, session
#       then start Hardy                     re-established with backoff,
#                                            bundles delivered.
#   T5  "NAT" peer: ION has a plan for node  the session Hardy initiates
#       5 whose address is unreachable;      drains ION's configured
#       Hardy pings as ipn:5.1               outduct, so echoes still
#                                            return.
#
# Environment: HARDY_DIR (default ~/work/hardy), ION_PREFIX (default ~/ion),
# ION_SRC (default ~/work/ION-DTN).  Requires ION and Hardy (bp,
# hardy-bpa-server) to be built.

set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
HARDY_DIR=${HARDY_DIR:-$HOME/work/hardy}
ION_PREFIX=${ION_PREFIX:-$HOME/ion}
ION_SRC=${ION_SRC:-$HOME/work/ION-DTN}
BP=$HARDY_DIR/target/release/bp
BPA=$HARDY_DIR/target/release/hardy-bpa-server
WORK=${WORK:-/tmp/tcp4-interop}
ION_NODE=2
HARDY_NODE=1
ION_PORT=4556
HARDY_PORT=4557

export PATH=$ION_PREFIX/bin:$PATH
export LD_LIBRARY_PATH=$ION_PREFIX/lib

pass=0; fail=0
result() {	# name, status
    if [ "$2" = 0 ]; then echo "PASS  $1"; pass=$((pass+1));
    else echo "FAIL  $1"; fail=$((fail+1)); fi
}

HARDY_PID=""
start_hardy() {
    cat > "$WORK/hardy.toml" <<EOF
log-level = "info"
status-reports = false
node-ids = "ipn:$HARDY_NODE.0"

[built-in-services]
echo = [7]

[storage.metadata]
type = "memory"

[storage.bundle]
type = "memory"

[[clas]]
name = "cl0"
type = "tcpclv4"
listeners = ["127.0.0.1:$HARDY_PORT"]
segment-mru = 16384
EOF
    "$BPA" --config "$WORK/hardy.toml" > "$WORK/hardy.log" 2>&1 &
    HARDY_PID=$!
    for _ in $(seq 50); do
        ss -ltn | grep -q ":$HARDY_PORT " && return 0
        sleep 0.2
    done
    echo "hardy-bpa-server did not start"; cat "$WORK/hardy.log"; return 1
}

stop_hardy() {
    [ -n "$HARDY_PID" ] && kill "$HARDY_PID" 2>/dev/null && wait "$HARDY_PID" 2>/dev/null
    HARDY_PID=""
}

cleanup() {
    stop_hardy
    pkill -f "bpecho ipn:$ION_NODE.7" 2>/dev/null
    pkill -f "bigecho ipn:$ION_NODE.3" 2>/dev/null
    bash "$REPO/tests/ion_node.sh" stop "$WORK/ion" 2>/dev/null
    export ION_NODE_LIST_DIR=$WORK/ion
    killm >/dev/null 2>&1
}
trap cleanup EXIT

# Build and install the CLA.
make -s -C "$REPO" ION_SRC="$ION_SRC" ION_LIB="$ION_PREFIX/lib" \
    PREFIX="$ION_PREFIX" install || exit 1

rm -rf "$WORK"; mkdir -p "$WORK"
export ION_NODE_LIST_DIR=$WORK/ion
killm >/dev/null 2>&1; pkill -x tcp4cli 2>/dev/null; sleep 1

# ION node 2: tcp4 induct, egress plan to Hardy (node 1).  Segment MRU is
# reduced so Hardy must segment the large bundles it sends us.
export TCP4CL_SEGMENT_MRU=16384 TCP4CL_DEBUG=1
bash "$REPO/tests/ion_node.sh" start $ION_NODE "$WORK/ion" $ION_PORT \
    "$HARDY_NODE=127.0.0.1:$HARDY_PORT" "5=127.0.0.1:9" || exit 1
cd "$WORK/ion"
bpecho ipn:$ION_NODE.7 > bpecho.log 2>&1 &
bigecho ipn:$ION_NODE.3 > bigecho.log 2>&1 &	# full-payload echo
sleep 2

echo "== T1: Hardy bp ping -> ION (Hardy-initiated session)"
out=$(timeout 60 "$BP" ping ipn:$ION_NODE.7 127.0.0.1:$ION_PORT -c 10 \
    -i 200ms -S ipn:3.1 -q 2>&1)
echo "$out" | tail -2
echo "$out" | grep -q "10 bundles transmitted, 10 received, 0% loss"
result "T1 Hardy->ION ping, 10/10 echoed over one session" $?

echo "== T2: 200 kB bundles, multi-segment both directions"
out=$(timeout 90 "$BP" ping ipn:$ION_NODE.3 127.0.0.1:$ION_PORT -c 5 \
    -i 300ms -s 200000 -S ipn:3.1 -q 2>&1)
echo "$out" | tail -2
echo "$out" | grep -q "5 bundles transmitted, 5 received, 0% loss"
result "T2 200 kB bundles echoed (segmented by both peers)" $?

echo "== T3: ION bping -> Hardy bpa-server (ION-initiated session)"
start_hardy || exit 1
sleep 3		# allow tcp4cli to connect (plan rescan every 5 s)
out=$(timeout 60 bping -c 10 -i 0.2 -q 5 ipn:$ION_NODE.1 ipn:$HARDY_NODE.7 2>&1)
echo "$out" | tail -2
echo "$out" | grep -Eq "10 bundles transmitted, 10 bundles received"
result "T3 ION->Hardy bping, replies over ION-initiated session" $?

echo "== T4: outage: bundles queued while Hardy is down, delivered later"
stop_hardy
sleep 2
( timeout 120 bping -c 3 -i 1 -q 60 ipn:$ION_NODE.1 ipn:$HARDY_NODE.7 \
    > "$WORK/t4.out" 2>&1 ) &
bping_pid=$!
sleep 8
start_hardy || exit 1
wait $bping_pid
tail -2 "$WORK/t4.out"
grep -Eq "3 bundles transmitted, 3 bundles received" "$WORK/t4.out"
result "T4 reconnect after outage, queued bundles delivered" $?

echo "== T5: unreachable planned peer reaches us; its session carries replies"
out=$(timeout 60 "$BP" ping ipn:$ION_NODE.3 127.0.0.1:$ION_PORT -c 5 \
    -i 200ms -s 50000 -S ipn:5.1 -W 5s -q 2>&1)
echo "$out" | tail -2
echo "$out" | grep -q "5 bundles transmitted, 5 received, 0% loss" \
    && grep -q "session from ipn:5.0 serves outduct 127.0.0.1:9" \
        "$WORK/ion/ion.log"
result "T5 accepted session drains configured outduct" $?

echo
echo "ION log excerpts (tcp4cli):"
grep "tcp4cli" "$WORK/ion/ion.log" | grep -v "sending transfer\|received transfer\|acknowledged" | tail -25
echo
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
