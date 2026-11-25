#!/bin/bash
# Adds the TCPCLv4 CLA (tcp4cli, tcp4clo) to an ION source tree, so that
# ION's own ./configure && make builds and installs it.
#
#   ion-patch/integrate.sh <ION source tree>
#
# What it changes in the ION tree:
#   bpv7/tcpcl4/          the CLA sources (copied from this repository)
#   configure.ac          --disable-tcpcl4 and --with-tcpcl4-tls=yes|no|check
#   Makefile.am           build and install rules for tcp4cli and tcp4clo
#   ionprocesses.txt      tcp4cli/tcp4clo, so that killm stops them
#
# Run `autoreconf -fi` in the ION tree afterwards (see ion-patch/README.md).
# Running the script again refreshes the sources and leaves the build
# files alone.
#
# Author: Samo Grasic, LateLab AB, Sweden
set -eu
REPO=$(cd "$(dirname "$0")/.." && pwd)
ION=${1:?usage: $0 <ION source tree>}
ION=$(cd "$ION" && pwd)

for f in configure.ac Makefile.am bpv7/library/bpP.h; do
    [ -f "$ION/$f" ] || { echo "$ION is not an ION source tree (no $f)" >&2; exit 1; }
done

# 1. Sources.
mkdir -p "$ION/bpv7/tcpcl4"
for f in tcp4cl.h tcp4cl_proto.c tcp4cl_tls.h tcp4cl_tls.c tcp4cli.c tcp4clo.c; do
    cp "$REPO/$f" "$ION/bpv7/tcpcl4/$f"
done
cp "$REPO/ion-patch/README.tcpcl4.md" "$ION/bpv7/tcpcl4/README.md"
cp "$REPO/docs/TLS.md" "$ION/bpv7/tcpcl4/TLS.md"

MARK="TCPCLv4 (RFC 9174) CLA in bpv7/tcpcl4"

# 2. configure.ac, before the first AC_CONFIG_FILES.
if ! grep -q "$MARK" "$ION/configure.ac"; then
    block=$(mktemp)
    cat > "$block" <<'EOF'
#
# TCPCLv4 (RFC 9174) CLA in bpv7/tcpcl4: tcp4cli and tcp4clo.
# TLS (RFC 9174 section 4.4) uses OpenSSL >= 1.1.1 when it is found.
#
AC_ARG_ENABLE([tcpcl4],
  [AS_HELP_STRING([--disable-tcpcl4],
    [Do not build the TCPCLv4 (RFC 9174) CLA tcp4cli/tcp4clo])],
  [AS_CASE(["$enableval"],
     [yes|no], [],
     [AC_MSG_ERROR([bad value ${enableval} for --enable-tcpcl4])])],
  [enable_tcpcl4=yes])
AC_ARG_WITH([tcpcl4-tls],
  [AS_HELP_STRING([--with-tcpcl4-tls=yes|no|check],
    [TLS for the TCPCLv4 CLA, using OpenSSL >= 1.1.1 (default: check)])],
  [AS_CASE(["$withval"],
     [yes|no|check], [],
     [AC_MSG_ERROR([bad value ${withval} for --with-tcpcl4-tls])])],
  [with_tcpcl4_tls=check])
AS_IF([test "x$enable_tcpcl4" = xyes && test "x$ENABLE_TCPCLV4_EXTERNAL" = xyes],
  [AC_MSG_ERROR([--enable-tcpclv4-external builds its own tcp4cli and tcp4clo; add --disable-tcpcl4])])
PKG_PROG_PKG_CONFIG
tcpcl4_tls=no
AS_IF([test "x$enable_tcpcl4" = xyes && test "x$with_tcpcl4_tls" != xno],
  [PKG_CHECK_MODULES([TCPCL4_SSL], [openssl >= 1.1.1], [tcpcl4_tls=yes],
     [AS_IF([test "x$with_tcpcl4_tls" = xyes],
        [AC_MSG_ERROR([--with-tcpcl4-tls=yes needs OpenSSL >= 1.1.1 (e.g. apt install libssl-dev)])])])])
AS_IF([grep getOwnFqnn "$srcdir/ici/include/ion.h" >/dev/null 2>&1],
  [TCPCL4_CFLAGS="-DION_HAS_FQNN"], [TCPCL4_CFLAGS=""])
AC_SUBST([TCPCL4_CFLAGS])
AM_CONDITIONAL([ENABLE_TCPCL4], [test "x$enable_tcpcl4" = xyes])
AM_CONDITIONAL([ENABLE_TCPCL4_TLS], [test "x$tcpcl4_tls" = xyes])
AC_MSG_NOTICE([TCPCLv4 CLA (tcp4cli): $enable_tcpcl4; TLS: $tcpcl4_tls])

EOF
    awk -v f="$block" '!done && /^AC_CONFIG_FILES/ {while ((getline l < f) > 0) print l; done=1} {print}' \
        "$ION/configure.ac" > "$ION/configure.ac.new"
    grep -q "$MARK" "$ION/configure.ac.new" \
        || { echo "no AC_CONFIG_FILES in configure.ac" >&2; rm -f "$ION/configure.ac.new" "$block"; exit 1; }
    mv "$ION/configure.ac.new" "$ION/configure.ac"
    rm -f "$block"
fi

# 3. Makefile.am, appended.  ION's integration branch has its own
# (external-agent) tcp4cli under ENABLE_TCPCLV4_EXTERNAL; ours is then
# nested under the opposite condition so automake sees no conflict.
if ! grep -q "$MARK" "$ION/Makefile.am"; then
    if grep -q "ENABLE_TCPCLV4_EXTERNAL" "$ION/Makefile.am"; then
        open="if !ENABLE_TCPCLV4_EXTERNAL"; close="endif # !ENABLE_TCPCLV4_EXTERNAL"
    else
        open=""; close=""
    fi
    {
        echo
        echo "# --- $MARK --- #"
        echo
        [ -n "$open" ] && echo "$open"
        cat <<'EOF'
if ENABLE_TCPCL4
bin_PROGRAMS += tcp4cli tcp4clo

tcp4cli_SOURCES = \
	bpv7/tcpcl4/tcp4cli.c \
	bpv7/tcpcl4/tcp4cl_proto.c \
	bpv7/tcpcl4/tcp4cl.h \
	bpv7/tcpcl4/tcp4cl_tls.h
tcp4cli_CFLAGS = $(bpcflags) $(AM_CFLAGS) $(TCPCL4_CFLAGS) \
	-I$(srcdir)/bpv7/tcpcl4
tcp4cli_LDADD = libici.la $(bplib) $(PTHREAD_LIBS)
if ENABLE_TCPCL4_TLS
tcp4cli_SOURCES += bpv7/tcpcl4/tcp4cl_tls.c
tcp4cli_CFLAGS += -DTCP4CL_TLS $(TCPCL4_SSL_CFLAGS)
tcp4cli_LDADD += $(TCPCL4_SSL_LIBS)
endif # ENABLE_TCPCL4_TLS

tcp4clo_SOURCES = bpv7/tcpcl4/tcp4clo.c
tcp4clo_CFLAGS = $(bpcflags) $(AM_CFLAGS) $(TCPCL4_CFLAGS)
tcp4clo_LDADD = libici.la $(bplib)

EXTRA_DIST += \
	bpv7/tcpcl4/README.md \
	bpv7/tcpcl4/TLS.md
endif # ENABLE_TCPCL4
EOF
        [ -n "$close" ] && echo "$close"
    } >> "$ION/Makefile.am"
fi

# 4. killm's process list.
if [ -f "$ION/ionprocesses.txt" ] && ! grep -qx "tcp4cli" "$ION/ionprocesses.txt"; then
    printf '%s\n' tcp4cli lt-tcp4cli tcp4clo lt-tcp4clo >> "$ION/ionprocesses.txt"
fi

echo "TCPCLv4 CLA added to $ION."
echo "Next: cd $ION && autoreconf -fi && ./configure && make && sudo make install"
