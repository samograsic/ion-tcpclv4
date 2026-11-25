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
# TLS=1 runs T1-T5 over TLS (both sides require it; Hardy's bpa-server
# presents a certificate with NODE-ID ipn:1.0 and requires ION's client
# certificate; bp ping, which has no client certificate, is accepted
# because ION runs with TCP4CL_TLS_NODE_ID=optional), and adds:
#   T6  ION authenticated Hardy's NODE-ID ipn:1.0; every session was TLS 1.3
#   T7  a plaintext bp ping is refused (Contact Failure: TLS required)
#
# Environment: HARDY_DIR (default ~/work/hardy), ION_PREFIX (default ~/ion),
# ION_SRC (default ~/work/ION-DTN).  Requires ION and Hardy (bp,
# hardy-bpa-server) to be built.
#
# Author: Samo Grasic, LateLab AB, Sweden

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
    if [ "${TLS:-0}" = 1 ]; then
        cat >> "$WORK/hardy.toml" <<EOF

[clas.tls]
required = true
ca-certs = "$WORK/hardyca"
client-auth = "required"

[clas.tls.identity]
cert-file = "$WORK/certs/node$HARDY_NODE.pem"
key-file = "$WORK/certs/node$HARDY_NODE.key"
EOF
    fi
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
    bash "$REPO/tests/ion_node.sh" purge
}
trap cleanup EXIT

# Build and install the CLA.
env -u TLS make -s -C "$REPO" ION_SRC="$ION_SRC" ION_LIB="$ION_PREFIX/lib" \
    PREFIX="$ION_PREFIX" "${TCP4CL_INSTALL_TARGET:-install}" || exit 1

rm -rf "$WORK"; mkdir -p "$WORK"
export ION_NODE_LIST_DIR=$WORK/ion
bash "$REPO/tests/ion_node.sh" purge

# ION node 2: tcp4 induct, egress plan to Hardy (node 1).  Segment MRU is
# reduced so Hardy must segment the large bundles it sends us.
export TCP4CL_SEGMENT_MRU=16384 TCP4CL_DEBUG=1

# TLS mode: ION requires TLS; bp ping cannot present a client certificate,
# so a missing NODE-ID is tolerated (a wrong one never is).
PING_TLS=()
if [ "${TLS:-0}" = 1 ]; then
    bash "$REPO/tests/make_certs.sh" "$WORK/certs" >/dev/null || exit 1
    mkdir -p "$WORK/hardyca" && cp "$WORK/certs/ca.pem" "$WORK/hardyca/"
    export TCP4CL_TLS_CERT=$WORK/certs/node$ION_NODE.pem
    export TCP4CL_TLS_KEY=$WORK/certs/node$ION_NODE.key
    export TCP4CL_TLS_CA=$WORK/certs/ca.pem
    export TCP4CL_TLS_NODE_ID=optional
    PING_TLS=(--tls-ca "$WORK/hardyca")
fi
bash "$REPO/tests/ion_node.sh" start $ION_NODE "$WORK/ion" $ION_PORT \
    "$HARDY_NODE=127.0.0.1:$HARDY_PORT" "5=127.0.0.1:9" || exit 1
cd "$WORK/ion"
bpecho ipn:$ION_NODE.7 > bpecho.log 2>&1 &
bigecho ipn:$ION_NODE.3 > bigecho.log 2>&1 &	# full-payload echo
sleep 2

echo "== T1: Hardy bp ping -> ION (Hardy-initiated session)"
out=$(timeout 60 "$BP" ping "${PING_TLS[@]}" ipn:$ION_NODE.7 127.0.0.1:$ION_PORT -c 10 \
    -i 200ms -S ipn:3.1 -q 2>&1)
echo "$out" | tail -2
echo "$out" | grep -q "10 bundles transmitted, 10 received, 0% loss"
result "T1 Hardy->ION ping, 10/10 echoed over one session" $?

echo "== T2: 200 kB bundles, multi-segment both directions"
out=$(timeout 90 "$BP" ping "${PING_TLS[@]}" ipn:$ION_NODE.3 127.0.0.1:$ION_PORT -c 5 \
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
out=$(timeout 60 "$BP" ping "${PING_TLS[@]}" ipn:$ION_NODE.3 127.0.0.1:$ION_PORT -c 5 \
    -i 200ms -s 50000 -S ipn:5.1 -W 5s -q 2>&1)
echo "$out" | tail -2
echo "$out" | grep -q "5 bundles transmitted, 5 received, 0% loss" \
    && grep -q "session from ipn:5.0 serves outduct 127.0.0.1:9" \
        "$WORK/ion/ion.log"
result "T5 accepted session drains configured outduct" $?

if [ "${TLS:-0}" = 1 ]; then
    LOG=$WORK/ion/ion.log
    echo "== T6: ION authenticated Hardy's NODE-ID; every session was TLS"
    grep -h "TLS with\|authenticated as" "$LOG" | sort -u -t']' -k3 | tail -4
    tls=$(grep -c "tcp4cli session .*, TLS)" "$LOG")
    plain=$(grep "tcp4cli session " "$LOG" | grep -c "(node [^,)]*):")
    v13=$(grep "tcp4cli TLS with" "$LOG" | grep -vc "TLSv1.3")
    echo "TLS sessions $tls, plaintext sessions $plain, not TLS 1.3: $v13"
    grep -q "authenticated as ipn:$HARDY_NODE.0" "$LOG" \
        && [ "$tls" -ge 3 ] && [ "$plain" -eq 0 ] && [ "$v13" -eq 0 ]
    result "T6 Hardy's NODE-ID authenticated, all sessions TLS 1.3" $?

    echo "== T7: plaintext bp ping is refused"
    out=$(timeout 30 "$BP" ping ipn:$ION_NODE.7 127.0.0.1:$ION_PORT -c 2 \
        -i 200ms -S ipn:3.1 -W 3s -q 2>&1)
    echo "$out" | tail -1
    ! echo "$out" | grep -q "2 received" \
        && grep -q "does not offer TLS, which our policy requires" "$LOG"
    result "T7 plaintext session refused (Contact Failure)" $?
fi

echo
echo "ION log excerpts (tcp4cli):"
grep "tcp4cli" "$WORK/ion/ion.log" | grep -v "sending transfer\|received transfer\|acknowledged" | tail -25
echo
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
