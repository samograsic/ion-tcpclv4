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

# Record which ION tree the objects were built against; rebuild when
# ION_SRC changes (otherwise objects built for another ION are reused).
.DEFAULT_GOAL := all
ION_STAMP := .ion-src.$(shell echo '$(abspath $(ION_SRC))' | md5sum | cut -c1-8)
$(ION_STAMP):
	rm -f .ion-src.* tcp4cli.o tcp4clo.o tests/bigecho
	touch $@
LDFLAGS += -L$(ION_LIB) -Wl,-rpath,$(ION_LIB)
LIBS     = -lbp -lici -lpthread -lm -lrt

PROGRAMS = tcp4cli tcp4clo

all: $(PROGRAMS)

tcp4cli: tcp4cli.o tcp4cl_proto.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

tcp4clo: tcp4clo.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

tcp4cli.o: tcp4cli.c tcp4cl.h $(ION_STAMP)
	$(CC) $(CFLAGS) $(ION_INC) -c $< -o $@

tcp4clo.o: tcp4clo.c $(ION_STAMP)
	$(CC) $(CFLAGS) $(ION_INC) -c $< -o $@

# The protocol layer has no ION dependencies.
tcp4cl_proto.o: tcp4cl_proto.c tcp4cl.h
	$(CC) $(CFLAGS) -I. -c $< -o $@

# Unit tests for the wire format (no ION needed).
tests/test_proto: tests/test_proto.c tcp4cl_proto.c tcp4cl.h
	$(CC) $(CFLAGS) -I. -o $@ tests/test_proto.c tcp4cl_proto.c

check: tests/test_proto
	./tests/test_proto

# Full-payload echo used by the interop tests (ION's bpecho truncates).
tests/bigecho: tests/bigecho.c $(ION_STAMP)
	$(CC) $(CFLAGS) $(ION_INC) $(LDFLAGS) -o $@ $< $(LIBS)

install: $(PROGRAMS) tests/bigecho
	install -m 755 $(PROGRAMS) tests/bigecho $(PREFIX)/bin/

clean:
	rm -f *.o .ion-src.* $(PROGRAMS) tests/test_proto tests/bigecho

.PHONY: all check install clean
