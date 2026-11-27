#
# Makefile for the ION TCPCLv4 (RFC 9174) convergence-layer adapter.
#
# ION_SRC  - ION source tree (private headers such as bpP.h live there)
# ION_LIB  - directory holding libbp / libici (installed or in-tree .libs)
#
# Examples:
#   make ION_SRC=$HOME/work/ION-DTN ION_LIB=$HOME/ion/lib
#   make ION_SRC=/home/pi/dtn/ione-code ION_LIB=/usr/local/lib
#
# Author: Samo Grasic, LateLab AB, Sweden

ION_SRC ?= ./ione-code
ION_LIB ?= /usr/local/lib
PREFIX  ?= /usr/local

CC      ?= gcc
CFLAGS  ?= -O2 -g
CFLAGS  += -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare \
           -std=gnu99 -fPIC -D_REENTRANT -D_GNU_SOURCE -Dlinux \
           -DBUILD_BPv7
ION_INC := -I$(ION_SRC)/ici/include -I$(ION_SRC)/bpv7/include \
           -I$(ION_SRC)/bpv7/library -I$(ION_SRC)/ici/library -I.

# An ION API mismatch must fail the build, never link-time-later.
CFLAGS  += -Werror=implicit-function-declaration

# ION 4.2 replaced getOwnNodeNbr() with getOwnFqnn() (RFC 9758 ipn EIDs).
ifneq ($(shell grep -s getOwnFqnn $(ION_SRC)/ici/include/ion.h),)
CFLAGS  += -DION_HAS_FQNN
endif

# ION's configure compiles with -DSPACE_ORDER=3 on 64-bit hosts (x86_64,
# aarch64) and leaves platform.h's default of 2 on 32-bit ones. platform.h
# derives the uvast type and its printf format from it, so this code must
# be compiled with the same value as the ION it links against: built with
# 2 against a 64-bit ION, tcp4cli formats its own node ID as "ipn:u.0" and
# NODE-ID authentication fails for every peer.
# The value comes from a configured ION source tree when ION_SRC is one,
# otherwise from the compiler's pointer size. Override: make SPACE_ORDER=n.
SPACE_ORDER ?= $(or \
    $(shell sed -n 's/.*-DSPACE_ORDER=\([0-9]\).*/\1/p' $(ION_SRC)/Makefile 2>/dev/null | head -1),\
    $(shell echo __SIZEOF_POINTER__ | $(CC) -E -P - 2>/dev/null | sed -n 's/^8$$/3/p;s/^4$$/2/p'))
ifeq ($(findstring -DSPACE_ORDER,$(CFLAGS)),)
ifneq ($(strip $(SPACE_ORDER)),)
CFLAGS  += -DSPACE_ORDER=$(strip $(SPACE_ORDER))
endif
endif

# Record which ION tree and word size the objects were built for; rebuild
# when either changes (otherwise objects built for another ION are reused).
.DEFAULT_GOAL := all
ION_STAMP := .ion-src.$(shell echo '$(abspath $(ION_SRC)) $(strip $(SPACE_ORDER))' | md5sum | cut -c1-8)
$(ION_STAMP):
	rm -f .ion-src.* tcp4cli.o tcp4clo.o tests/bigecho
	touch $@
LDFLAGS += -L$(ION_LIB) -Wl,-rpath,$(ION_LIB)
LIBS     = -lbp -lici -lpthread -lm -lrt

# TLS (RFC 9174 4.4) needs OpenSSL >= 1.1.1: on by default when its headers
# are found; TLS=0 builds without it, TLS=1 insists on it.
TLS ?= $(shell $(CC) -E -include openssl/ssl.h -x c /dev/null >/dev/null 2>&1 \
           && echo 1 || echo 0)
ifeq ($(TLS),1)
CFLAGS  += -DTCP4CL_TLS
LIBS    += -lssl -lcrypto
TLS_OBJ  = tcp4cl_tls.o
endif

PROGRAMS = tcp4cli tcp4clo

all: $(PROGRAMS)

tcp4cli: tcp4cli.o tcp4cl_proto.o $(TLS_OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

tcp4clo: tcp4clo.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

tcp4cli.o: tcp4cli.c tcp4cl.h tcp4cl_tls.h $(ION_STAMP) .tls-$(TLS)
	$(CC) $(CFLAGS) $(ION_INC) -c $< -o $@

tcp4clo.o: tcp4clo.c $(ION_STAMP)
	$(CC) $(CFLAGS) $(ION_INC) -c $< -o $@

# The protocol layer has no ION dependencies.
tcp4cl_proto.o: tcp4cl_proto.c tcp4cl.h
	$(CC) $(CFLAGS) -I. -c $< -o $@

tcp4cl_tls.o: tcp4cl_tls.c tcp4cl_tls.h tcp4cl.h
	$(CC) $(CFLAGS) -I. -c $< -o $@

# Rebuild tcp4cli.o when TLS is switched on or off.
.tls-$(TLS):
	rm -f .tls-* tcp4cli.o
	touch $@

# Unit tests for the wire format (no ION needed).
tests/test_proto: tests/test_proto.c tcp4cl_proto.c tcp4cl.h
	$(CC) $(CFLAGS) -I. -o $@ tests/test_proto.c tcp4cl_proto.c

check: tests/test_proto
	./tests/test_proto

# Full-payload echo used by the interop tests (ION's bpecho truncates).
tests/bigecho: tests/bigecho.c $(ION_STAMP)
	$(CC) $(CFLAGS) $(ION_INC) $(LDFLAGS) -o $@ $< $(LIBS)

install: $(PROGRAMS) install-tools
	install -m 755 $(PROGRAMS) $(PREFIX)/bin/

# Only the test tool, for testing a tcp4cli built inside ION (ion-patch/).
install-tools: tests/bigecho
	install -m 755 tests/bigecho $(PREFIX)/bin/

clean:
	rm -f *.o .ion-src.* .tls-* $(PROGRAMS) tests/test_proto tests/bigecho

.PHONY: all check install install-tools clean
