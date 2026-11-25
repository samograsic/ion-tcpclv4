# TCPCLv4 convergence-layer adapter (RFC 9174)

`tcp4cli` and `tcp4clo` implement the TCP Convergence Layer Protocol
version 4 (RFC 9174), with optional TLS (RFC 9174 §4.4, OpenSSL). One
`tcp4cli` daemon per induct serves both directions of every session:
the sessions it accepts and the sessions it opens to the outducts of its
protocol.

Build options (`./configure`):

* `--disable-tcpcl4`: don't build it.
* `--with-tcpcl4-tls=yes|no|check`: TLS support. The default, `check`,
  enables it when OpenSSL 1.1.1 or later (`libssl-dev`) is found.

Configuration:

```
## bpadmin
a protocol tcp4
a induct tcp4 0.0.0.0:4556 tcp4cli
a outduct tcp4 peer.example.org:4556 tcp4clo
s

## ipnadmin
a plan 2 tcp4/peer.example.org:4556
```

Peers that only connect to you need no outduct or plan. TLS is turned on
with environment variables; see `TLS.md` in this directory.

Upstream, documentation and test suites:
the ion-tcpclav4 repository by Samo Grasic, LateLab AB, Sweden.
