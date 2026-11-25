#!/bin/bash
# ION <-> ION over TCPCLv4: two ION nodes on one host.
#
# Node 2 has an egress plan for node 4 (via tests/tcprelay.py, so the link
# can be cut).  Node 4 has NO configuration for node 2 at all: everything,
# in both directions, rides on the session node 2 initiates (node 4 learns
# node 2's Node ID from SESS_INIT and creates an egress plan on the fly).
#
#   I1  bping 2 -> 4 and 4 -> 2 (4 -> 2 uses node 2's session)
#   I2  5 MB file 2 -> 4 (bpsendfile/bprecvfile), checksum compared
#   I3  throughput: bpdriver 2 -> bpcounter 4, 200 x 64 kB bundles
#   I4  one 100 MB bundle; the TCP connection is reset mid-transfer (node
#       2 reaches node 4 through tests/tcprelay.py, which is killed to
#       simulate link loss): the interrupted transfer is failed
#       back to ION, the session is re-established, the bundle is
#       re-forwarded, and the file arrives intact
#   I5  graceful CLA restart on the receiver (bpadmin x/s induct) during a
#       transfer: in-progress transfer completes (RFC 9174 6.1), nothing
#       lost
#   I6  100 MB in each direction simultaneously over one session (the
#       receivers must never block on the socket while senders write)
#
# TLS=1 runs everything over TLS (each node has its own certificate from
# tests/make_certs.sh and requires TLS with NODE-ID authentication), and adds
#   I7  every session was TLS 1.3, none plaintext
#
# Environment: ION_PREFIX (default ~/ion), ION_SRC (default ~/work/ION-DTN).
#
# Author: Samo Grasic, LateLab AB, Sweden
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
ION_PREFIX=${ION_PREFIX:-$HOME/ion}
ION_SRC=${ION_SRC:-$HOME/work/ION-DTN}
WORK=${WORK:-/tmp/tcp4-ion}
export PATH=$ION_PREFIX/bin:$PATH
export LD_LIBRARY_PATH=$ION_PREFIX/lib

pass=0; fail=0
result() {
    if [ "$2" = 0 ]; then echo "PASS  $1"; pass=$((pass+1));
    else echo "FAIL  $1"; fail=$((fail+1)); fi
}
on() {		# on <node> <command...>  -- run in that node's ION instance
    local n=$1; shift
    (cd "$WORK/n$n" && ION_NODE_LIST_DIR="$WORK/n$n" "$@")
}

# tlsenv <node>: environment for that node's tcp4cli (empty without TLS).
tlsenv() {
    [ "${TLS:-0}" = 1 ] || return 0
    echo "TCP4CL_TLS_CERT=$WORK/certs/node$1.pem" \
         "TCP4CL_TLS_KEY=$WORK/certs/node$1.key" \
         "TCP4CL_TLS_CA=$WORK/certs/ca.pem"
}

RELAY_PID=""
start_relay() {
    python3 "$REPO/tests/tcprelay.py" 4560 127.0.0.1 4558 &
    RELAY_PID=$!
    sleep 0.5
}

cleanup() {
    [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null
    for n in 2 4; do
        on $n pkill -f "bpecho ipn:$n.7" 2>/dev/null
        bash "$REPO/tests/ion_node.sh" stop "$WORK/n$n" >/dev/null 2>&1
    done
    bash "$REPO/tests/ion_node.sh" purge
}
trap cleanup EXIT

env -u TLS make -s -C "$REPO" ION_SRC="$ION_SRC" ION_LIB="$ION_PREFIX/lib" \
    PREFIX="$ION_PREFIX" "${TCP4CL_INSTALL_TARGET:-install}" || exit 1
rm -rf "$WORK"; mkdir -p "$WORK"
bash "$REPO/tests/ion_node.sh" purge
export TCP4CL_DEBUG=1
[ "${TLS:-0}" = 1 ] && { bash "$REPO/tests/make_certs.sh" "$WORK/certs" >/dev/null || exit 1; }
start_relay
env $(tlsenv 2) bash "$REPO/tests/ion_node.sh" start 2 "$WORK/n2" 4556 4=127.0.0.1:4560 || exit 1
env $(tlsenv 4) bash "$REPO/tests/ion_node.sh" start 4 "$WORK/n4" 4558 || exit 1
on 2 bpecho ipn:2.7 > /dev/null 2>&1 &
on 4 bpecho ipn:4.7 > /dev/null 2>&1 &
sleep 7		# let node 2's planned session come up

echo "== I1: bping both directions"
out=$(on 2 timeout 60 bping -c 10 -i 0.2 -q 5 ipn:2.1 ipn:4.7 2>&1)
echo "$out" | tail -1
echo "$out" | grep -Eq "10 bundles transmitted, 10 bundles received"
r1=$?
out=$(on 4 timeout 60 bping -c 10 -i 0.2 -q 5 ipn:4.1 ipn:2.7 2>&1)
echo "$out" | tail -1
echo "$out" | grep -Eq "10 bundles transmitted, 10 bundles received"
result "I1 bping 2->4 and 4->2" $(( r1 || $? ))

echo "== I2: 5 MB file transfer with checksum"
head -c 5000000 /dev/urandom > "$WORK/file.bin"
( on 4 timeout 90 bprecvfile ipn:4.2 1 > "$WORK/recv.log" 2>&1 ) &
rpid=$!
sleep 1
on 2 bpsendfile ipn:2.2 ipn:4.2 "$WORK/file.bin" > /dev/null 2>&1
wait $rpid
sent=$(md5sum < "$WORK/file.bin" | cut -d' ' -f1)
got=$(md5sum < "$WORK/n4/testfile1" 2>/dev/null | cut -d' ' -f1)
echo "sent $sent  received ${got:-<none>}"
[ -n "$got" ] && [ "$sent" = "$got" ]
result "I2 5 MB file intact" $?

echo "== I3: throughput, 200 x 64 kB bundles"
( on 4 timeout 120 bpcounter ipn:4.2 200 > "$WORK/counter.log" 2>&1 ) &
cpid=$!
sleep 1
on 2 timeout 120 bpdriver 200 ipn:2.2 ipn:4.2 -65536 > "$WORK/driver.log" 2>&1
wait $cpid
grep -iE "throughput|bundles received" "$WORK/counter.log" | tail -3
grep -iEq "bundles received: *200" "$WORK/counter.log"
result "I3 200/200 bundles counted" $?

head -c 100000000 /dev/urandom > "$WORK/big.bin"
sent=$(md5sum < "$WORK/big.bin" | cut -d' ' -f1)

# big_transfer <svc> <disrupt-command...>: sends big.bin 2 -> 4 and runs
# the disruption 0.3 s after the transfer starts.
big_transfer() {
    local svc=$1; shift
    rm -f "$WORK/n4/testfile1"
    ( on 4 timeout 240 bprecvfile ipn:4.$svc 1 > /dev/null 2>&1 ) &
    local rpid=$!
    sleep 1
    local base
    base=$(grep -c "sending transfer" "$WORK/n2/ion.log")
    on 2 bpsendfile ipn:2.$svc ipn:4.$svc "$WORK/big.bin" > /dev/null 2>&1 &
    for _ in $(seq 200); do
        [ "$(grep -c 'sending transfer' "$WORK/n2/ion.log")" -gt "$base" ] && break
        sleep 0.05
    done
    sleep 0.3
    "$@"
    wait $rpid
    got=$(md5sum < "$WORK/n4/testfile1" 2>/dev/null | cut -d' ' -f1)
    echo "sent $sent  received ${got:-<none>}"
    [ -n "$got" ] && [ "$sent" = "$got" ]
}

link_loss() {	# relay is throttled, so the transfer is mid-flight
    sleep 1
    kill "$RELAY_PID"; wait "$RELAY_PID" 2>/dev/null
    sleep 2
    start_relay		# fresh, unthrottled link
}

cla_restart() {
    on 4 bpadmin <<< "x induct tcp4 0.0.0.0:4558" > /dev/null 2>&1
    sleep 3
    on 4 env $(tlsenv 4) bpadmin <<< "s induct tcp4 0.0.0.0:4558" > /dev/null 2>&1
}

echo "== I4: 100 MB bundle, TCP connection reset mid-transfer"
before=$(grep -c "re-forwarding" "$WORK/n2/ion.log")
kill -USR1 "$RELAY_PID"		# throttle to 20 MB/s: ~5 s transfer
big_transfer 3 link_loss
ok=$?
after=$(grep -c "re-forwarding" "$WORK/n2/ion.log")
grep -h "re-forwarding\|lost session" "$WORK/n2/ion.log" | tail -2
[ $ok -eq 0 ] && [ "$after" -gt "$before" ]
result "I4 interrupted transfer re-forwarded, 100 MB file intact" $?

echo "== I5: 100 MB bundle, receiver CLA gracefully restarted"
big_transfer 4 cla_restart
result "I5 100 MB file intact across graceful CLA restart" $?

echo "== I6: 100 MB each way at once over the same session"
head -c 100000000 /dev/urandom > "$WORK/big2.bin"
rm -f "$WORK/n2/testfile1" "$WORK/n4/testfile1"
( on 4 timeout 240 bprecvfile ipn:4.2 1 > /dev/null 2>&1 ) & r4=$!
( on 2 timeout 240 bprecvfile ipn:2.2 1 > /dev/null 2>&1 ) & r2=$!
sleep 1
on 2 bpsendfile ipn:2.1 ipn:4.2 "$WORK/big.bin" > /dev/null 2>&1 &
on 4 bpsendfile ipn:4.1 ipn:2.2 "$WORK/big2.bin" > /dev/null 2>&1 &
wait $r4 $r2
a=$(md5sum < "$WORK/n4/testfile1" 2>/dev/null | cut -d' ' -f1)
b=$(md5sum < "$WORK/n2/testfile1" 2>/dev/null | cut -d' ' -f1)
c=$(md5sum < "$WORK/big2.bin" | cut -d' ' -f1)
echo "2->4 ${a:-<none>}  4->2 ${b:-<none>}"
[ "$a" = "$sent" ] && [ "$b" = "$c" ]
result "I6 simultaneous bulk transfer both ways, both intact" $?

if [ "${TLS:-0}" = 1 ]; then
    echo "== I7: every session used TLS"
    logs="$WORK/n2/ion.log $WORK/n4/ion.log"
    tls=$(cat $logs | grep -c "tcp4cli session .*, TLS)")
    plain=$(cat $logs | grep "tcp4cli session " | grep -c "(node [^,)]*):")
    v13=$(cat $logs | grep "tcp4cli TLS with" | grep -vc "TLSv1.3")
    echo "TLS sessions $tls, plaintext sessions $plain, not TLS 1.3: $v13"
    [ "$tls" -ge 2 ] && [ "$plain" -eq 0 ] && [ "$v13" -eq 0 ]
    result "I7 all sessions TLS 1.3, none plaintext" $?
fi

echo
grep -h "tcp4cli" "$WORK/n2/ion.log" | grep -E "session|re-forward|refus" | tail -12
echo
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
