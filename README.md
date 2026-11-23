# ION TCPCLv4 convergence-layer adapter (RFC 9174)

A TCP Convergence Layer Protocol version 4 ([RFC 9174]) adapter for NASA
JPL's [ION] DTN implementation (BPv7). Tested with ION 4.1.2, 4.2.0 and
the current `integration` branch of [nasa-jpl/ION-DTN][ION]. It
interoperates with [Hardy] (Rust) and with itself, and every TCPCLv4
session carries bundles in **both directions**.

[RFC 9174]: https://www.rfc-editor.org/rfc/rfc9174
[ION]: https://github.com/nasa-jpl/ION-DTN
[Hardy]: https://github.com/ricktaylor/hardy

## Status

| Suite | Result |
|---|---|
| Wire-format unit tests (`make check`) | 44/44 (x86-64 and Raspberry Pi aarch64) |
| RFC 9174 conformance (raw-socket peer, `tests/conformance.py`) | 14/14 |
| ION ↔ ION (`tests/interop_ion.sh`) | 6/6, ~530 Mbit/s with 64 kB bundles on loopback |
| ION ↔ Hardy (`tests/interop_hardy.sh`) | 5/5 |

The same results were obtained against each ION version:

| ION ([nasa-jpl/ION-DTN][ION]) | All suites |
|---|---|
| `ion-open-source-4.1.2` (the version on the Raspberry Pi) | pass |
| `ion-open-source-4.2.0` (latest release) | pass |
| `integration` at `62d0df41e` (23 Nov 2026) | pass |

The build detects the ION API automatically. ION 4.2 replaced
`getOwnNodeNbr()` with `getOwnFqnn()` (RFC 9758 `ipn` node numbers) and
dropped the `Object` type alias; the code uses `SdrObject` and picks the
right node-number call.

The suites were run back to back twice with no failures. The code was
also reviewed independently for concurrency and custody bugs; the
defects that review found are fixed and covered by tests (see the git
history). See [Testing](#testing) for what each one covers.

### RFC 9174 coverage

| Feature | Status |
|---|---|
| Contact header, version check, version-mismatch SESS_TERM (4.2-4.3) | Yes |
| SESS_INIT, parameter negotiation (keepalive = min, MRUs) (4.6-4.7) | Yes |
| Session extension items (4.8): parsed; unknown critical item → Contact Failure | Yes |
| XFER_SEGMENT segmentation to the peer's Segment MRU, reassembly (5.2.2) | Yes |
| XFER_ACK per segment, mirrored flags, cumulative length (5.2.3) | Yes |
| XFER_REFUSE, sent and honoured, including "Completed"; later segments of a refused transfer are refused too (5.2.4) | Yes |
| Transfer Length extension, sent on multi-segment and enforced against Transfer MRU (5.2.5.1) | Yes |
| Transfer MRU of peer respected (oversized bundles are fragmented by ION) | Yes |
| KEEPALIVE and idle timeout at 2 × the interval (5.1.1) | Yes |
| MSG_REJECT (5.1.2) | Yes |
| SESS_TERM with REPLY and the Ending state (refuses new transfers) (6.1) | Yes |
| Reconnect with exponential backoff, capped at 60 s (4.1) | Yes |
| Transfer ID exhaustion → Resource Exhaustion | Yes |
| IPv4 and IPv6 (`[addr]:port`) | Yes |
| **TLS (4.4)** | **No.** CAN_TLS is always 0, so it only talks to peers that don't require TLS. |

## How it works

`tcp4cli` is a single daemon that owns every TCPCLv4 session, following
the design of ION's own TCPCLv3 adapter (`tcpcli`):

* It **listens** on the induct address for sessions initiated by peers.
* It **initiates** a session for every outduct of its protocol that an
  egress plan cites, reconnecting with backoff when the session is lost.
* Each session has a **receiver thread** that runs the whole RFC 9174
  message loop. Received segments feed ION's acquisition API, and
  received ACKs and refusals settle custody of transmitted bundles.
  `bpHandleXmitSuccess` is called only after the peer has acknowledged
  the entire transfer. Refusals and session loss call
  `bpHandleXmitFailure`, so ION re-forwards the bundle.
* Each outduct has a **sender thread** that dequeues bundles and
  transmits them over whichever session to that neighbor is open,
  preferring the session we initiated.
* When a session **accepted** from a peer completes SESS_INIT, the peer's
  Node ID (for example `ipn:5.0`) binds the session to that node's egress
  plan:
  * If the plan already has an outduct of ours, the accepted session
    drains it. A peer that cannot be connected to (NAT, firewall, mobile)
    therefore still receives its bundles.
  * Otherwise an automatic outduct `#:<n>` is created, and the plan too
    if necessary. It is removed when the session ends; queued bundles go
    back to ION for re-forwarding.

`tcp4clo` is a stub, as ION's `tcpclo` is for TCPCLv3, so that outduct
definitions have a command to cite.

[docs/BIDIRECTIONAL.md](docs/BIDIRECTIONAL.md) explains why the CLA has
this design and how it makes the CLA bidirectional within ION's
induct/outduct model.

## Build

`bpP.h` is private, so the build needs the ION **source tree** plus the
installed libraries:

```sh
make ION_SRC=/path/to/ION-DTN ION_LIB=/usr/local/lib
make check                                  # wire-format unit tests, no ION needed
sudo make install PREFIX=/usr/local         # tcp4cli, tcp4clo, bigecho
```

On the Raspberry Pi this was verified with
`make ION_SRC=/home/pi/dtn/ione-code ION_LIB=/usr/local/lib`.

## Configure ION

```
## bpadmin
a protocol tcp4
a induct tcp4 0.0.0.0:4556 tcp4cli
a outduct tcp4 peer.example.org:4556 tcp4clo     # one per neighbor you dial
s

## ipnadmin
a plan 268484800 tcp4/peer.example.org:4556
```

* Peers that only dial **in** need no outduct or plan: an egress plan and
  an automatic outduct are created when they connect.
* **Drop-in mode:** if no `tcp4` induct exists, `tcp4cli` uses an induct
  of protocol `tcp`. It can then replace ION's TCPCLv3 `tcpcli` with an
  unchanged configuration apart from the program name. Do not run both
  CLAs on protocol `tcp` at once.
* ION's `bpclm` sends a plan's bundles to the **first** duct attached to
  the plan. If a plan has, say, a UDP duct before the `tcp4` one, bundles
  use UDP.

### Tunables

Environment variables, read when `tcp4cli` starts:

| Variable | Default | Meaning |
|---|---|---|
| `TCP4CL_KEEPALIVE` | 15 | Keepalive interval offered, in seconds (0 disables) |
| `TCP4CL_SEGMENT_MRU` | 1048576 | Largest segment we accept |
| `TCP4CL_TRANSFER_MRU` | 1073741824 | Largest bundle we accept |
| `TCP4CL_MAX_SEGMENT` | 65536 | Largest segment we send (also limited by the peer's MRU) |
| `TCP4CL_DEBUG` | 0 | 1 = per-transfer log lines in `ion.log` |

## Testing

All suites run on Linux with ION installed (scripts default to
`~/ion` and `~/work/ION-DTN`; Hardy in `~/work/hardy`). To test another
ION build, set `ION_PREFIX` and `ION_SRC`:

```sh
tests/run_all.sh        # everything below
ION_PREFIX=~/ion-420 ION_SRC=~/work/ion-src-420 tests/run_all.sh
```

* **`tests/test_proto.c`** checks the encoders and parsers against byte
  vectors written by hand from the RFC's message figures.
* **`tests/conformance.py`** is a raw TCPCLv4 peer in Python (stdlib
  only). It covers bad magic, version mismatch, SESS_INIT fields,
  keepalive and idle timeout, the SESS_TERM reply, MSG_REJECT, critical
  extensions, the per-segment ACK rules, Transfer-MRU refusal,
  refusal-driven re-forwarding, orphan segments, and refusal while
  Ending. It sends real BPv7 bundles (CRC-16) that ION echoes back.
* **`tests/interop_ion.sh`** runs two ION nodes, one of which has no
  configuration for the other. It covers ping both ways, a 5 MB file with
  checksum, throughput, a 100 MB bundle cut by a TCP reset mid-transfer
  (re-forwarded and delivered intact), a graceful CLA restart, and
  100 MB in each direction at once over a single session.
* **`tests/interop_hardy.sh`** tests against Hardy's `bp ping` and
  `hardy-bpa-server`. It covers sessions initiated from either side,
  200 kB multi-segment bundles both ways, an outage with reconnect, and an
  unreachable planned peer that is served over its own session.

`tests/bigecho.c` is an echo service that returns the full payload. ION's
`bpecho` truncates payloads to 1 KiB.

## Known limitations

* **No TLS.** RFC 9174 expects TLS in deployed networks, and the peer's
  Node ID is unauthenticated (RFC 9174 §7.9). Use it on trusted networks
  or inside a VPN until TLS is added (OpenSSL, §4.4).
* A segment larger than our Segment MRU is tolerated, not rejected.
* If an operator deletes (`bpadmin d outduct`) a `tcp4` outduct while
  its session is active, ION handles the drain thread the same way it
  does for its TCPCLv3 adapter. Stop the induct or end the session first.
* A peer that stops reading for 60 s (`SO_SNDTIMEO`) has its session
  abandoned. Unacknowledged bundles are re-forwarded.
* Automatic egress plans created for dial-in peers persist after the
  session ends (as with ION's TCPCLv3), so bundles for that node wait for
  it to reconnect.
* ION 4.1.2 and 4.2.x do not build with GCC 13 unless you configure ION
  with `CFLAGS='-g -O2 -Wno-error'` (an upstream issue unrelated to this
  CLA).
* The test suites call `ion_node.sh purge`, which kills all ION processes
  and removes all of the user's System V IPC (ION 4.2 can leave stale
  shared memory behind after shutdown). Run the suites only on a dedicated
  test machine, never on a host with a live ION node.

## Layout

```
tcp4cl.h, tcp4cl_proto.c   RFC 9174 wire format (no ION dependencies)
tcp4cli.c                  the daemon
tcp4clo.c                  outduct stub
tests/                     unit, conformance and interop suites
docs/BIDIRECTIONAL.md      bidirectionality analysis
archive/                   the previous implementation and notes (superseded)
```
