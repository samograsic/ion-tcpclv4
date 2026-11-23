#
# Makefile for ION TCP Convergence Layer Version 4 (TCPCLv4)
# Based on RFC 9174
#

# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -O2 -g -fPIC -D_REENTRANT -D_GNU_SOURCE
INCLUDES = -I./ione-code/ici/include -I./ione-code/ltp/include \
           -I./ione-code/bpv7/include -I./ione-code/bpv7/library -I.
LDFLAGS = -L./ione-code -Wl,-rpath,./ione-code
LIBS = -lici -lltp -lbp -lpthread -lm -lrt

# Source files
TCP4CLI_SOURCES = tcp4cli.c tcp4cl_utils.c
TCP4CLO_SOURCES = tcp4clo.c tcp4cl_utils.c

# Object files
TCP4CLI_OBJECTS = $(TCP4CLI_SOURCES:.c=.o)
TCP4CLO_OBJECTS = $(TCP4CLO_SOURCES:.c=.o)

# Executables
EXECUTABLES = tcp4cli tcp4clo

# Default target
all: $(EXECUTABLES)

# TCPCLv4 Input daemon
tcp4cli: $(TCP4CLI_OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

# TCPCLv4 Output daemon
tcp4clo: $(TCP4CLO_OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

# Compile source files to object files
%.o: %.c tcp4cli.h
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Clean build artifacts
clean:
	rm -f $(TCP4CLI_OBJECTS) $(TCP4CLO_OBJECTS) $(EXECUTABLES) *.o

# Install targets
install: $(EXECUTABLES)
	@echo "Installing TCPCLv4 daemons..."
	cp tcp4cli ./ione-code/
	cp tcp4clo ./ione-code/
	@echo "Installation complete."

# Test build
test: clean all
	@echo "Build test successful - all executables compiled."

# Debug build
debug: CFLAGS += -DDEBUG -O0
debug: clean all

# Show help
help:
	@echo "TCPCLv4 Convergence Layer Makefile"
	@echo "=================================="
	@echo "Targets:"
	@echo "  all      - Build both tcp4cli and tcp4clo daemons"
	@echo "  tcp4cli  - Build TCPCLv4 input daemon only"
	@echo "  tcp4clo  - Build TCPCLv4 output daemon only"
	@echo "  clean    - Remove all build artifacts"
	@echo "  install  - Install executables to ION directory"
	@echo "  test     - Clean build test"
	@echo "  debug    - Build with debug symbols"
	@echo "  help     - Show this help message"

# Dependencies
tcp4cli.o: tcp4cli.c tcp4cli.h
tcp4clo.o: tcp4clo.c tcp4cli.h
tcp4cl_utils.o: tcp4cl_utils.c tcp4cli.h

.PHONY: all clean install test debug help
