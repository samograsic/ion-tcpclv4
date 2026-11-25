#!/bin/bash
# Start/stop an ION node that uses the TCPCLv4 CLA.
#
#   ion_node.sh start <node#> <dir> <listen-port> [<peer-node#>=<host:port> ...]
#   ion_node.sh stop  <dir>
#   ion_node.sh purge
#
# Each node gets its own SDR/working-memory keys and ION_NODE_LIST_DIR, so
# several nodes can run on one host.  tcp4cli/tcp4clo must be on PATH.
# Extra environment for tcp4cli (TCP4CL_*) is inherited from the caller.
#
# WARNING: "purge" kills every ION process on this host and removes ALL
# System V IPC owned by the current user.  The test suites call it at start
# and at exit.  Run them only on a dedicated test machine -- never on a
# host running a live ION node (such as the Raspberry Pi).
#
# Author: Samo Grasic, LateLab AB, Sweden

set -e
cmd=$1; shift

case "$cmd" in
start)
    node=$1; dir=$2; port=$3; shift 3
    mkdir -p "$dir"
    dir=$(cd "$dir" && pwd)
    export ION_NODE_LIST_DIR="$dir"
    cd "$dir"

    cat > node.ionconfig <<EOF
wmKey $((65000 + node))
sdrName ion$node
wmSize 50000000
configFlags 1
heapWords 25000000
EOF

    {
        echo "1 $node node.ionconfig"
        echo "s"
        echo "m horizon +0"
        echo "a contact +0 +86400 $node $node 100000000"
        echo "a range +0 +86400 $node $node 0"
        for p in "$@"; do
            pn=${p%%=*}
            echo "a contact +0 +86400 $node $pn 100000000"
            echo "a contact +0 +86400 $pn $node 100000000"
            echo "a range +0 +86400 $node $pn 1"
        done
    } > node.ionrc

    {
        echo "1"
        echo "a scheme ipn 'ipnfw' 'ipnadminep'"
        for svc in 0 1 2 3 4 7; do echo "a endpoint ipn:$node.$svc q"; done
        echo "a protocol tcp4"
        echo "a induct tcp4 0.0.0.0:$port tcp4cli"
        for p in "$@"; do echo "a outduct tcp4 ${p#*=} tcp4clo"; done
        echo "s"
    } > node.bprc

    : > node.ipnrc
    for p in "$@"; do echo "a plan ${p%%=*} tcp4/${p#*=}" >> node.ipnrc; done

    ionadmin node.ionrc >/dev/null
    echo "1" | ionsecadmin >/dev/null
    bpadmin node.bprc >/dev/null
    ipnadmin node.ipnrc >/dev/null
    echo "node $node started in $dir (tcp4 listen port $port)"
    ;;
stop)
    dir=$(cd "$1" && pwd)
    export ION_NODE_LIST_DIR="$dir"
    cd "$dir"
    bpadmin . >/dev/null 2>&1 || true
    sleep 1
    ionadmin . >/dev/null 2>&1 || true
    sleep 1
    ;;
purge)
    # ION 4.2's shutdown can leave shared memory (working memory, SDR
    # catalogue) behind; a later node with the same keys then attaches to
    # stale state and ionadmin aborts ("No space left in small pool").
    killm >/dev/null 2>&1 || true
    pkill -x tcp4cli 2>/dev/null || true
    sleep 1
    for t in m s q; do
        for id in $(ipcs -$t 2>/dev/null | awk -v u="$(id -un)" '$3 == u {print $2}'); do
            ipcrm -$t "$id" 2>/dev/null || true
        done
    done
    ;;
*)
    echo "usage: $0 start|stop|purge ..." >&2
    exit 2
    ;;
esac
