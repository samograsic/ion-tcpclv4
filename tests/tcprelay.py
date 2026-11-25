#!/usr/bin/env python3
"""Minimal TCP relay used to simulate link loss in tests.

    tcprelay.py <listen-port> <target-host> <target-port>

SIGUSR1 toggles a 20 MB/s rate limit (so a large transfer is reliably in
flight when the link is cut).  SIGTERM resets every relayed connection
(SO_LINGER 0), which looks to both endpoints like an abrupt link failure.

Author: Samo Grasic, LateLab AB, Sweden
"""
import signal
import socket
import struct
import sys
import threading
import time

listen_port, host, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
RATE = 20_000_000          # bytes/s when throttled
CHUNK = 65536
conns = []
lock = threading.Lock()
throttled = False


def pump(src, dst):
    try:
        while True:
            data = src.recv(CHUNK)
            if not data:
                break
            dst.sendall(data)
            if throttled:
                time.sleep(len(data) / RATE)
    except OSError:
        pass
    for s in (src, dst):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def toggle(*_):
    global throttled
    throttled = not throttled


def reset_all(*_):
    with lock:
        for s in conns:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack("ii", 1, 0))
                s.close()
            except OSError:
                pass
    sys.exit(0)


signal.signal(signal.SIGTERM, reset_all)
signal.signal(signal.SIGUSR1, toggle)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port))
srv.listen()
while True:
    a, _ = srv.accept()
    try:
        b = socket.create_connection((host, port))
    except OSError:
        a.close()
        continue
    for s in (a, b):
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with lock:
        conns.extend([a, b])
    threading.Thread(target=pump, args=(a, b), daemon=True).start()
    threading.Thread(target=pump, args=(b, a), daemon=True).start()
