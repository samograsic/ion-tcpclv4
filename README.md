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
| Wire-format unit tests (`make check`) | 72/72 (x86-64 and Raspberry Pi aarch64) |
| RFC 9174 conformance (raw-socket peer, `tests/conformance.py`) | 14/14 |
| … over TLS (`TLS=1`) / with opportunistic TLS (`TLS=opportunistic`) | 26/26 / 26/26 |
| ION ↔ ION (`tests/interop_ion.sh`) | 6/6, ~530 Mbit/s with 64 kB bundles on loopback |
| … over TLS (`TLS=1`) | 7/7 |
| ION ↔ Hardy (`tests/interop_hardy.sh`) | 5/5 |
| … over TLS, mutual TLS with Hardy's rustls (`TLS=1`) | 7/7 |

The same results were obtained against each ION version:

| ION ([nasa-jpl/ION-DTN][ION]) | All suites |
|---|---|
| `ion-open-source-4.1.2` (the version on the Raspberry Pi) | pass |
| `ion-open-source-4.2.0` (latest release) | pass |
| `integration` at `62d0df41e` (23 Nov 2026) | pass |

Built into ION with the patch in `ion-patch/`, the CLA also compiles
without warnings under ION's own `-Werror` flags:

| ION built with the CLA | Tests with the ION-built `tcp4cli` |
|---|---|
| 4.2.0, `ion-4.2.0-tcpcl4.patch` on a clean tree | all suites pass |
| 4.1.2, `integrate.sh` | conformance over TLS 26/26, ION ↔ ION 6/6 |
| `integration` at `b7e2c84a9` (24 Nov 2026), `integrate.sh` | conformance over TLS 26/26, ION ↔ ION 6/6 |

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
| TLS negotiation via CAN_TLS; policy can require TLS (→ Contact Failure) (4.3) | Yes |
| TLS 1.2+ handshake after the contact header, active entity as client, SNI for DNS names, client certificate requested (4.4.3) | Yes (TLS 1.3 in practice) |
| Certificate path validation, X.509 v3, key usage and EKU (incl. id-kp-bundleSecurity) checks → bad_certificate (4.4.2, 4.4.4.1) | Yes |
| Network-level authentication, DNS-ID / IPADDR-ID (4.4.4.2) | Yes, off by default as §4.4.5 recommends |
| NODE-ID authentication (otherName id-on-bundleEID) against SESS_INIT (4.4.4.3) | Yes, required by default |
| TLS closure alert after SESS_TERM (4.4) | Yes |
| OCSP checking, TLS session resumption | No (both optional) |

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

There are two ways to install the CLA.

**Built into ION (recommended for new installs).** A patch adds the CLA
to ION's source tree, and ION's own `./configure && make install` then
builds and installs `tcp4cli` and `tcp4clo`:

```sh
cd ion-4.2.0                              # ION 4.2.0 source tree
patch -p1 < /path/to/ion-tcpclav4/ion-patch/ion-4.2.0-tcpcl4.patch
autoreconf -fi
./configure                               # reports "TCPCLv4 CLA (tcp4cli): yes; TLS: yes"
make && sudo make install && sudo ldconfig
```

[ion-patch/README.md](ion-patch/README.md) has the full instructions,
including other ION versions (`ion-patch/integrate.sh`), ION's
`integration` branch (which has a separate TCPCLv4 implementation using
the same program names), upgrading a running node and removal.

**Built separately**, against an ION that is already installed. `bpP.h` is
private, so this build needs the ION **source tree** plus the installed
libraries:

```sh
make ION_SRC=/path/to/ION-DTN ION_LIB=/usr/local/lib
make check                                  # wire-format unit tests, no ION needed
sudo make install PREFIX=/usr/local         # tcp4cli, tcp4clo, bigecho
```

On the Raspberry Pi this was verified with
`make ION_SRC=/home/pi/dtn/ione-code ION_LIB=/usr/local/lib`.

The CLA must be compiled with the same `SPACE_ORDER` as ION itself (ION's
configure uses 3 on x86_64 and aarch64, and 2 on 32-bit hosts). The
Makefile takes the value from `ION_SRC` when that is a configured tree,
and otherwise from the compiler's pointer size; `make SPACE_ORDER=2`
overrides it. With the wrong value `tcp4cli` logs its own node ID as
`ipn:u.0` and refuses every TLS peer.

TLS support is built in when the OpenSSL (1.1.1 or later) headers are
found (`apt install libssl-dev`). Use `make TLS=0` to build without it,
or `make TLS=1` to make missing OpenSSL a build error.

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

### TLS

**[docs/TLS.md](docs/TLS.md) is a step-by-step setup guide**: creating a
CA, issuing node certificates, configuring each node, checking that it
works, troubleshooting, and renewal. This section is the reference.

Set `TCP4CL_TLS_CERT` to turn TLS on. The variables must be in the
environment of the `bpadmin` (or `ionstart`) that starts the induct.

| Variable | Default | Meaning |
|---|---|---|
| `TCP4CL_TLS_CERT` | unset (no TLS) | Our certificate chain, PEM, end-entity certificate first |
| `TCP4CL_TLS_KEY` | the cert file | Our private key, PEM |
| `TCP4CL_TLS_CA` | system store | Trust anchors: a PEM file, or a hashed (`c_rehash`) directory |
| `TCP4CL_TLS_REQUIRE` | 1 if a cert is set | 1: a peer that doesn't offer TLS gets SESS_TERM "Contact Failure" (RFC 9174 §4.3 recommends requiring TLS). 0: fall back to plaintext with such peers |
| `TCP4CL_TLS_NODE_ID` | `require` | NODE-ID policy. `require`: the peer certificate must authenticate the Node ID in its SESS_INIT. `optional`: a certificate without a NODE-ID is accepted, but a mismatching one is not. `off`: not checked |
| `TCP4CL_TLS_NET_ID` | `off` | DNS-ID/IPADDR-ID policy (`off`, `optional`, `require`), checked against the name we dialled and the peer's IP address |
| `TCP4CL_TLS_EKU` | `compat` | `compat`: an EKU, if present, must allow id-kp-bundleSecurity, anyExtendedKeyUsage, or the TLS role's purpose (serverAuth for the passive peer, clientAuth for the active one). `strict`: it must allow id-kp-bundleSecurity |

The certificate should follow RFC 9174 §4.4.2:

* X.509 v3.
* `subjectAltName` with an `otherName` of type id-on-bundleEID
  (`1.3.6.1.5.5.7.8.11`) holding the node ID as an IA5String.
* Key usage `digitalSignature`.

With OpenSSL, an extension file line such as this does it:

```
subjectAltName=otherName:1.3.6.1.5.5.7.8.11;IA5STRING:ipn:268484800.0,DNS:node.example.org
keyUsage=critical,digitalSignature
extendedKeyUsage=1.3.6.1.5.5.7.3.35,serverAuth,clientAuth
```

`tests/make_certs.sh` builds a complete test PKI this way.

What the policies protect:

* An accepted session is bound to the egress plan of the Node ID that
  the peer states in SESS_INIT. Without NODE-ID authentication, any host
  that can reach the port can claim to be a neighbor and receive that
  neighbor's bundles (RFC 9174 §7.9). With `TCP4CL_TLS_NODE_ID=require`
  it cannot.
* With `TCP4CL_TLS_REQUIRE=0` (opportunistic TLS), plaintext peers
  are still accepted. Under the `require` NODE-ID policy, though, an
  accepted session whose Node ID is unauthenticated carries inbound
  bundles only: it is never bound to an egress plan.
* On sessions we initiate, a peer that authenticates as a node other
  than the one the plan is for is disconnected ("Contact Failure").
  Without authentication, this mismatch is only logged.

At start-up `ion.log` shows the active policy and warns if our own
certificate's NODE-ID is missing or is not our node ID. Each session
logs its TLS version, cipher and the peer's certificate identity.

## Testing

All suites run on Linux with ION installed (scripts default to
`~/ion` and `~/work/ION-DTN`; Hardy in `~/work/hardy`). To test another
ION build, set `ION_PREFIX` and `ION_SRC`:

```sh
tests/run_all.sh        # everything below
ION_PREFIX=~/ion-420 ION_SRC=~/work/ion-src-420 tests/run_all.sh
```

To test the `tcp4cli` of an ION that was built with the patch in
`ion-patch/`, rather than the separately built one, add
`TCP4CL_INSTALL_TARGET=install-tools`.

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

With `TLS=1`, the conformance, ION ↔ ION and Hardy suites run again
over TLS using a test PKI from `tests/make_certs.sh`. The conformance
suite then adds tests for:

* TLS required (Contact Failure).
* TLS 1.3 and ION's NODE-ID.
* NODE-ID Failure, Absent, and no client certificate.
* An id-kp-bundleSecurity-only EKU being accepted.
* An untrusted CA, a bad EKU and a bad key usage (bad_certificate).
* The closure alert.
* ION as the TLS client: dialing a validly certified but different
  node (disconnected), and dialing the right node.

`TLS=opportunistic` checks that a plaintext peer gets no bundles under
the `require` NODE-ID policy.

`tests/bigecho.c` is an echo service that returns the full payload. ION's
`bpecho` truncates payloads to 1 KiB.

## Known limitations

* **Without TLS** (no `TCP4CL_TLS_CERT`), the peer's Node ID is
  unauthenticated (RFC 9174 §7.9). Use plaintext only on trusted
  networks or inside a VPN.
* TLS policy is global: every peer must meet the same policy. There is
  no per-neighbor policy, OCSP checking or certificate revocation list.
  Restart the induct to pick up renewed certificates.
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
tcp4cl_tls.h, tcp4cl_tls.c TLS context and RFC 9174 certificate policy (OpenSSL)
tcp4cli.c                  the daemon
tcp4clo.c                  outduct stub
tests/                     unit, conformance and interop suites
docs/BIDIRECTIONAL.md      bidirectionality analysis
docs/TLS.md                TLS setup guide
ion-patch/                 patch and script that build the CLA into ION's source tree
archive/                   the previous implementation and notes (superseded)
```

## Author

Samo Grasic, LateLab AB, Sweden
