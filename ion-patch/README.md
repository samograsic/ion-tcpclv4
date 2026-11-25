# Installing the TCPCLv4 CLA into ION

This directory builds the CLA **as part of ION**: after patching, ION's own
`./configure && make && make install` builds and installs `tcp4cli` and
`tcp4clo` together with the rest of ION. No separate build, and no ION
source tree kept around afterwards.

(The repository's top-level `Makefile` is the other option: it builds the
CLA separately against an existing ION installation and its source tree.
See the main [README](../README.md#build).)

| File | Use |
|---|---|
| `ion-4.2.0-tcpcl4.patch` | Ready-made patch for ION 4.2.0, the latest release |
| `integrate.sh` | Adds the CLA to any ION source tree (other versions, the `integration` branch) |
| `mkpatch.sh` | Makes a patch like the one above for another ION tag or branch |

## What the patch changes

* `bpv7/tcpcl4/`: the CLA sources, a short README and the TLS guide.
* `configure.ac`: two options, `--disable-tcpcl4` and
  `--with-tcpcl4-tls=yes|no|check`.
* `Makefile.am`: build and install rules for `tcp4cli` and `tcp4clo`.
* `ionprocesses.txt`: lists `tcp4cli` and `tcp4clo` so that `killm`
  stops them (ION 4.2.0 already lists them).

Nothing else in ION is modified.

## Install on ION 4.2.0

### 1. Install the build tools

On Debian, Ubuntu or Raspberry Pi OS, in addition to what ION itself needs:

```sh
sudo apt install build-essential autoconf automake libtool pkg-config libssl-dev
```

`libssl-dev` is needed only for TLS. Without it the CLA is built without
TLS.

### 2. Get ION 4.2.0 and apply the patch

```sh
git clone --branch ion-open-source-4.2.0 --depth 1 \
    https://github.com/nasa-jpl/ION-DTN.git ion-4.2.0
cd ion-4.2.0
patch -p1 < /path/to/ion-tcpclav4/ion-patch/ion-4.2.0-tcpcl4.patch
```

A release tarball of 4.2.0 works the same way: unpack it, `cd` into it and
apply the patch. `git apply` works too, in a git checkout.

### 3. Build and install ION

The patch changes `configure.ac` and `Makefile.am`, so regenerate the build
system first:

```sh
autoreconf -fi
./configure
make
sudo make install
sudo ldconfig
```

`./configure` reports the CLA near the end of its output:

```
configure: TCPCLv4 CLA (tcp4cli): yes; TLS: yes
```

Add `--with-tcpcl4-tls=yes` to make `configure` fail if OpenSSL is
missing, instead of building without TLS. Your usual ION configure options
(`--prefix=...` and so on) still apply.

> **GCC 13 and later:** ION 4.2.0 itself does not compile with `-Werror` on
> GCC 13 (an upstream issue unrelated to this CLA). Configure with
> `./configure CFLAGS='-g -O2 -Wno-error'`. The CLA compiles without
> warnings under ION's flags either way.

### 4. Check the installation

```sh
which tcp4cli tcp4clo
ldd "$(which tcp4cli)" | grep ssl     # present if built with TLS
```

### 5. Configure ION to use it

```
## bpadmin
a protocol tcp4
a induct tcp4 0.0.0.0:4556 tcp4cli
a outduct tcp4 peer.example.org:4556 tcp4clo     # one per neighbor you dial
s

## ipnadmin
a plan 268484800 tcp4/peer.example.org:4556
```

Peers that only connect to you need no outduct or plan. The main
[README](../README.md#configure-ion) explains the options, and
[docs/TLS.md](../docs/TLS.md) explains how to set up TLS.

## Upgrade a running node

1. Stop the node: `ionstop` (or `killm`).
2. Build and install as above.
3. Start the node again with its usual configuration.

To move from the separately built CLA (top-level `Makefile`) to the
patched ION, just install the patched ION: it installs `tcp4cli` and
`tcp4clo` in ION's `bin` directory and replaces the copies there.

## Other ION versions

`integrate.sh` adds the CLA to any ION source tree (4.1.x, 4.2.x, or a git
checkout), without needing a matching patch:

```sh
/path/to/ion-tcpclav4/ion-patch/integrate.sh /path/to/ION-source
cd /path/to/ION-source
autoreconf -fi && ./configure && make && sudo make install && sudo ldconfig
```

To produce a patch file for a particular ION tag or branch instead:

```sh
ion-patch/mkpatch.sh /path/to/ION-DTN-clone ion-open-source-4.2.0 ion-4.2.0-tcpcl4.patch
```

### ION's `integration` branch (future 4.2.1)

ION's `integration` branch has its own, separate TCPCLv4 implementation in
`bpv7/tcp4/`. It uses an external agent process, is built only with
`--enable-tcpclv4-external`, and installs programs with the **same names**,
`tcp4cli` and `tcp4clo`. Only one of the two can be installed at a time:

* by default the patched tree builds this CLA, and not ION's;
* `./configure --enable-tcpclv4-external` stops with an error unless you
  also pass `--disable-tcpcl4`.

## Remove the CLA

* Configure ION with `--disable-tcpcl4` and rebuild, or
* reverse the patch: `patch -R -p1 < ion-4.2.0-tcpcl4.patch`, then
  `autoreconf -fi` and rebuild.

`make install` doesn't delete programs, so remove
`<prefix>/bin/tcp4cli` and `<prefix>/bin/tcp4clo` by hand.

## Test an ION build that includes the CLA

The repository's test suites normally build and install their own
`tcp4cli`. To test the one ION built instead, set
`TCP4CL_INSTALL_TARGET=install-tools`: the suites then install only their
test tool (`bigecho`):

```sh
ION_PREFIX=/usr/local ION_SRC=/path/to/ION-source \
    TCP4CL_INSTALL_TARGET=install-tools tests/run_all.sh
```

Run the suites only on a test machine, never on a host with a live ION
node: they stop every ION process and remove all of the user's System V
IPC.
