#!/usr/bin/env python3
"""RFC 9174 (TCPCLv4) conformance checks against a running ION tcp4cli.

Acts as a raw TCPCLv4 peer and exercises protocol behaviour that ordinary
interop traffic does not: contact header validation, version mismatch,
parameter negotiation, keepalive and idle timeout, SESS_TERM replies,
MSG_REJECT, session/transfer extension handling, transfer refusal,
segment acknowledgement rules, and re-forwarding after a refusal.

Usage: conformance.py <ion-host> <ion-port> <ion-node-number>

The ION node must run `bigecho ipn:<node>.3` (full-payload echo) and its
tcp4cli must have TCP4CL_TRANSFER_MRU=100000.  Standard library only.

TLS mode: with TCP4CL_TEST_TLS_DIR set to a directory made by
tests/make_certs.sh, ION must require TLS with that CA and the node's
certificate; every test then runs over TLS, and the TLS tests (contact
negotiation, certificate profile, NODE-ID authentication, closure alert)
are added.

Author: Samo Grasic, LateLab AB, Sweden
"""
import os
import socket
import struct
import sys
import time

HOST, PORT, NODE = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
ION_XFER_MRU = 100000
ECHO_SVC = 3

XFER_SEGMENT, XFER_ACK, XFER_REFUSE, KEEPALIVE = 1, 2, 3, 4
SESS_TERM, MSG_REJECT, SESS_INIT = 5, 6, 7
END, START = 0x01, 0x02

# TLS mode: directory of certificates from tests/make_certs.sh.  ION then
# requires TLS, and every test runs over it.
TLS_DIR = os.environ.get("TCP4CL_TEST_TLS_DIR") or None
CAN_TLS = b"\x01" if TLS_DIR else b"\x00"
# Opportunistic mode (ION has TCP4CL_TLS_REQUIRE=0): plaintext peers are
# accepted, but their unauthenticated Node IDs must not be bound to plans.
TLS_REQUIRED = os.environ.get("TCP4CL_TEST_TLS_REQUIRE", "1") == "1"


def client_ctx(cert):
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False          # NODE-ID is checked, not names
    ctx.load_verify_locations(os.path.join(TLS_DIR, "ca.pem"))
    if cert:
        ctx.load_cert_chain(os.path.join(TLS_DIR, cert + ".pem"),
                            os.path.join(TLS_DIR, cert + ".key"))
    return ctx

results = []


# ---------------------------------------------------------------- framing

class Peer:
    def __init__(self, timeout=10.0):
        self.s = socket.create_connection((HOST, PORT), timeout=timeout)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.peer_init = None

    def send(self, data):
        self.s.sendall(data)

    def recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise EOFError("connection closed")
            buf += chunk
        return buf

    def read_msg(self):
        t = self.recv_exact(1)[0]
        if t == XFER_SEGMENT:
            flags = self.recv_exact(1)[0]
            xid = struct.unpack(">Q", self.recv_exact(8))[0]
            exts = b""
            if flags & START:
                n = struct.unpack(">I", self.recv_exact(4))[0]
                exts = self.recv_exact(n)
            n = struct.unpack(">Q", self.recv_exact(8))[0]
            return t, dict(flags=flags, id=xid, exts=exts, data=self.recv_exact(n))
        if t == XFER_ACK:
            flags, xid, length = struct.unpack(">BQQ", self.recv_exact(17))
            return t, dict(flags=flags, id=xid, length=length)
        if t == XFER_REFUSE:
            reason, xid = struct.unpack(">BQ", self.recv_exact(9))
            return t, dict(reason=reason, id=xid)
        if t == KEEPALIVE:
            return t, {}
        if t == SESS_TERM:
            flags, reason = self.recv_exact(2)
            return t, dict(flags=flags, reason=reason)
        if t == MSG_REJECT:
            reason, hdr = self.recv_exact(2)
            return t, dict(reason=reason, header=hdr)
        if t == SESS_INIT:
            ka, seg, xfer, idlen = struct.unpack(">HQQH", self.recv_exact(20))
            node_id = self.recv_exact(idlen).decode()
            n = struct.unpack(">I", self.recv_exact(4))[0]
            exts = self.recv_exact(n)
            return t, dict(keepalive=ka, seg_mru=seg, xfer_mru=xfer,
                           node_id=node_id, exts=exts)
        raise ValueError("unknown message type 0x%02x" % t)

    def expect(self, types, timeout=10.0, skip_keepalive=True):
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise TimeoutError("no %s within %.0fs" % (types, timeout))
            self.s.settimeout(left)
            t, m = self.read_msg()
            if t == KEEPALIVE and skip_keepalive and KEEPALIVE not in types:
                continue
            if t in types:
                return t, m
            raise AssertionError("expected %s, got type %d %s" % (types, t, m))

    def handshake(self, keepalive=30, seg_mru=1 << 20, xfer_mru=1 << 24,
                  node_id="ipn:9.0", sess_exts=b"", cert="node9"):
        """Contact header (+ TLS in TLS mode, as client with the given
        certificate, None for none), then SESS_INIT exchange."""
        use_tls = TLS_DIR is not None
        self.send(b"dtn!\x04" + (b"\x01" if use_tls else b"\x00"))
        hdr = self.recv_exact(6)
        assert hdr[:4] == b"dtn!" and hdr[4] == 4, hdr
        if use_tls:
            assert hdr[5] & 1, "peer does not offer TLS"
            self.start_tls(cert)
        self.send(sess_init(keepalive, seg_mru, xfer_mru, node_id, sess_exts))
        t, m = self.expect([SESS_INIT, SESS_TERM])
        self.peer_init = m if t == SESS_INIT else None
        return t, m

    def start_tls(self, cert):
        """RFC 9174 4.4.3: TLS client role, verifying ION's certificate
        against the test CA."""
        self.s = client_ctx(cert).wrap_socket(self.s)

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def sess_init(ka, seg, xfer, node_id, exts=b""):
    nid = node_id.encode()
    return (struct.pack(">BHQQH", SESS_INIT, ka, seg, xfer, len(nid)) + nid
            + struct.pack(">I", len(exts)) + exts)


def segment(flags, xid, data, exts=b""):
    msg = struct.pack(">BBQ", XFER_SEGMENT, flags, xid)
    if flags & START:
        msg += struct.pack(">I", len(exts)) + exts
    return msg + struct.pack(">Q", len(data)) + data


def ext_item(flags, typ, value):
    return struct.pack(">BHH", flags, typ, len(value)) + value


def ack(flags, xid, length):
    return struct.pack(">BBQQ", XFER_ACK, flags, xid, length)


# ------------------------------------------------------ BPv7 bundle (RFC 9171)

def cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")


def cbor(obj):
    if isinstance(obj, int):
        return cbor_head(0, obj)
    if isinstance(obj, bytes):
        return cbor_head(2, len(obj)) + obj
    if isinstance(obj, list):
        return cbor_head(4, len(obj)) + b"".join(cbor(o) for o in obj)
    raise TypeError(obj)


def crc16_x25(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def bundle(dest_node, dest_svc, src_node, src_svc, payload, seq):
    created = int((time.time() - 946684800) * 1000)
    fields = [7, 0, 1, [2, [dest_node, dest_svc]], [2, [src_node, src_svc]],
              [2, [src_node, 0]], [created, seq], 3600000]
    body = cbor_head(4, 9) + b"".join(cbor(f) for f in fields)
    crc = crc16_x25(body + cbor(b"\x00\x00"))
    primary = body + cbor(crc.to_bytes(2, "big"))
    payload_block = cbor([1, 1, 0, 0, payload])
    return b"\x9f" + primary + payload_block + b"\xff"


# ------------------------------------------------------------------ helpers

def receive_transfer(p, timeout=15.0, refuse_reason=None):
    """Receives one complete transfer from ION, ACKing every segment."""
    segs = []
    total = 0
    xid = None
    while True:
        t, m = p.expect([XFER_SEGMENT], timeout)
        if xid is None:
            assert m["flags"] & START, "first segment lacks START"
            xid = m["id"]
            if refuse_reason is not None:
                p.send(struct.pack(">BBQ", XFER_REFUSE, refuse_reason, xid))
                return xid, None, [m]
        assert m["id"] == xid, "interleaved transfer IDs"
        segs.append(m)
        total += len(m["data"])
        p.send(ack(m["flags"], xid, total))
        if m["flags"] & END:
            return xid, b"".join(s["data"] for s in segs), segs


def drain_refused_transfer(p, xid, timeout=2.0):
    """Discards any segments of a refused transfer still in flight."""
    try:
        while True:
            t, m = p.expect([XFER_SEGMENT], timeout)
            if m["id"] != xid:
                return m
    except (TimeoutError, socket.timeout):
        return None


def check(name):
    def wrap(fn):
        def run():
            try:
                fn()
                results.append((name, True, ""))
                print("PASS  " + name)
            except Exception as e:  # noqa: BLE001 - report every failure
                results.append((name, False, repr(e)))
                print("FAIL  %s: %r" % (name, e))
        run.__name__ = fn.__name__
        TESTS.append(run)
        return run
    return wrap


TESTS = []


# -------------------------------------------------------------------- tests

@check("4.2/4.3 bad magic: connection closed, nothing sent")
def test_bad_magic():
    p = Peer(timeout=5)
    p.send(b"XTN!\x04\x00")
    try:
        data = p.s.recv(64)
    except ConnectionResetError:
        data = b""
    assert data == b"", data
    p.close()


@check("4.3 version mismatch: contact header then SESS_TERM(Version mismatch)")
def test_version_mismatch():
    p = Peer(timeout=5)
    p.send(b"dtn!\x03\x00")
    hdr = p.recv_exact(6)
    assert hdr == b"dtn!\x04" + CAN_TLS, hdr
    t, m = p.expect([SESS_TERM], 5)
    assert m["reason"] == 2 and not (m["flags"] & 1), m
    p.close()


@check("4.6 SESS_INIT fields: node ID, MRUs, no extensions")
def test_sess_init_fields():
    p = Peer()
    t, m = p.handshake(keepalive=30)
    assert t == SESS_INIT, m
    assert m["node_id"] == "ipn:%d.0" % NODE, m
    assert m["xfer_mru"] == ION_XFER_MRU, m
    assert m["seg_mru"] > 0 and m["keepalive"] > 0 and m["exts"] == b"", m
    p.close()


@check("4.7/5.1.1 keepalive at negotiated (min) interval, idle timeout")
def test_keepalive_idle():
    p = Peer(timeout=15)
    p.handshake(keepalive=2)
    start = time.time()
    keepalives = 0
    while True:
        t, m = p.expect([KEEPALIVE, SESS_TERM], 12, skip_keepalive=False)
        if t == KEEPALIVE:
            keepalives += 1
            continue
        break
    elapsed = time.time() - start
    assert keepalives >= 1, "no KEEPALIVE received"
    assert m["reason"] == 1, m          # Idle timeout
    assert 3.5 <= elapsed <= 8, elapsed  # ~2 x keepalive
    p.close()


@check("6.1 SESS_TERM is acknowledged with REPLY flag and same reason")
def test_sess_term_reply():
    p = Peer()
    p.handshake()
    p.send(struct.pack(">BBB", SESS_TERM, 0, 3))
    t, m = p.expect([SESS_TERM], 5)
    assert m["flags"] & 1 and m["reason"] == 3, m
    p.close()


@check("5.1.2 unknown message type -> MSG_REJECT(Message Type Unknown)")
def test_unknown_type():
    p = Peer()
    p.handshake()
    p.send(b"\x0f")
    t, m = p.expect([MSG_REJECT], 5)
    assert m["reason"] == 1 and m["header"] == 0x0F, m
    p.close()


@check("4.8 unknown critical session extension -> SESS_TERM(Contact Failure)")
def test_critical_sess_ext():
    p = Peer()
    t, m = p.handshake(sess_exts=ext_item(0x01, 0x7777, b""))
    if t == SESS_INIT:
        t, m = p.expect([SESS_TERM], 5)
    assert m["reason"] == 4, m
    p.close()


@check("5.2.3 segmented transfer: ACK per segment, mirrored flags, cumulative")
def test_segmented_inbound_and_echo():
    p = Peer()
    p.handshake(seg_mru=1000)           # ION must segment its echo to us
    payload = os.urandom(5000)
    b = bundle(NODE, ECHO_SVC, 9, 1, payload, 1)
    parts = [b[:2000], b[2000:4000], b[4000:]]
    tl = ext_item(0, 0x0001, struct.pack(">Q", len(b)))
    p.send(segment(START, 77, parts[0], tl))
    p.send(segment(0, 77, parts[1]))
    p.send(segment(END, 77, parts[2]))
    expected = [(START, 2000), (0, 4000), (END, len(b))]
    for flags, length in expected:
        t, m = p.expect([XFER_ACK])
        assert (m["flags"], m["id"], m["length"]) == (flags, 77, length), m

    # The echo comes back over this same session, segmented to <= 1000.
    xid, data, segs = receive_transfer(p)
    assert payload in data, "echoed bundle does not carry our payload"
    assert all(len(s["data"]) <= 1000 for s in segs), "segment > our MRU"
    assert len(segs) > 1
    assert segs[0]["exts"][:5] == struct.pack(">BHH", 0, 1, 8), \
        "multi-segment transfer lacks Transfer Length extension"
    assert struct.unpack(">Q", segs[0]["exts"][5:13])[0] == len(data)
    p.close()


@check("5.2.4 refused (Retransmit) transfer is re-forwarded by ION")
def test_refuse_then_reforward():
    p = Peer()
    p.handshake(seg_mru=1000)
    payload = os.urandom(3000)
    p.send(segment(START | END, 1, bundle(NODE, ECHO_SVC, 9, 1, payload, 2)))
    p.expect([XFER_ACK])
    xid, _, _ = receive_transfer(p, refuse_reason=3)
    nxt = drain_refused_transfer(p, xid)
    if nxt is None:
        xid2, data, _ = receive_transfer(p, timeout=20)
    else:
        assert nxt["flags"] & START
        total = len(nxt["data"])
        p.send(ack(nxt["flags"], nxt["id"], total))
        data = nxt["data"]
        xid2 = nxt["id"]
        while not (nxt["flags"] & END):
            t, nxt = p.expect([XFER_SEGMENT])
            total += len(nxt["data"])
            data += nxt["data"]
            p.send(ack(nxt["flags"], xid2, total))
    assert xid2 != xid, "transfer ID reused"
    assert payload in data
    p.close()


@check("5.2.5.1 Transfer Length > Transfer MRU -> XFER_REFUSE(Not Acceptable)")
def test_transfer_mru():
    p = Peer()
    p.handshake()
    tl = ext_item(0, 0x0001, struct.pack(">Q", ION_XFER_MRU * 2))
    p.send(segment(START, 5, b"\x00" * 100, tl))
    t, m = p.expect([XFER_REFUSE], 5)
    assert m == dict(reason=4, id=5), m
    # Later segments of a refused transfer SHALL also be refused (5.2.4).
    p.send(segment(END, 5, b"\x00" * 100))
    t, m = p.expect([XFER_REFUSE], 5)
    assert m == dict(reason=4, id=5), m
    # Session must remain usable.
    p.send(segment(START | END, 6, bundle(NODE, 1, 9, 1, b"x", 3)))
    t, m = p.expect([XFER_ACK], 5)
    assert m["id"] == 6, m
    p.close()


@check("5.2.5 unknown critical transfer extension -> XFER_REFUSE(Ext Failure)")
def test_critical_xfer_ext():
    p = Peer()
    p.handshake()
    p.send(segment(START | END, 8, b"\x00" * 10, ext_item(1, 0x7000, b"ab")))
    t, m = p.expect([XFER_REFUSE], 5)
    assert m == dict(reason=5, id=8), m
    p.close()


@check("5.2.2 segment without START for unknown transfer is refused")
def test_orphan_segment():
    p = Peer()
    p.handshake()
    p.send(segment(END, 99, b"\x00" * 10))
    t, m = p.expect([XFER_REFUSE], 5)
    assert m["id"] == 99, m
    p.close()


@check("5.2.2 zero-length transfer is refused; session survives")
def test_zero_length():
    p = Peer()
    p.handshake()
    p.send(segment(START | END, 12, b""))
    t, m = p.expect([XFER_REFUSE], 5)
    assert m["id"] == 12, m
    p.send(segment(START | END, 13, bundle(NODE, 1, 9, 1, b"y", 5)))
    t, m = p.expect([XFER_ACK], 5)
    assert m["id"] == 13, m
    p.close()


@check("6.1 no new transfers accepted after SESS_TERM (Session Terminating)")
def test_ending_refuses():
    p = Peer()
    p.handshake()
    p.send(struct.pack(">BBB", SESS_TERM, 0, 0))
    p.expect([SESS_TERM], 5)
    p.send(segment(START | END, 4, bundle(NODE, 1, 9, 1, b"late", 4)))
    t, m = p.expect([XFER_REFUSE], 5)
    assert m == dict(reason=6, id=4), m
    p.close()


# ------------------------------------------------- TLS (RFC 9174 4.3, 4.4)

def tls_check(name, first=False, when=True):
    """Registers the test only in TLS mode (first: run before all others,
    while ION's reconnect backoff to our listener is still short)."""
    if not TLS_DIR or not when:
        return lambda fn: fn

    def reg(fn):
        run = check(name)(fn)
        if first:
            TESTS.remove(run)
            TESTS.insert(sum(1 for t in TESTS if getattr(t, "first", 0)), run)
            run.first = 1
        return run
    return reg


# ION's active role: run_conformance.sh gives ION an egress plan for node 7
# at this address; ION dials it as soon as it starts, so listen now.
ACTIVE_PORT = 4599
LISTENER = None
if TLS_DIR:
    LISTENER = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    LISTENER.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    LISTENER.bind(("127.0.0.1", ACTIVE_PORT))
    LISTENER.listen(4)


def accept_ion(cert, timeout=40.0):
    """Accepts ION's connection and runs the passive side of contact and
    TLS (server role, client certificate required)."""
    import ssl
    LISTENER.settimeout(timeout)
    conn, _ = LISTENER.accept()
    conn.settimeout(10)
    p = Peer.__new__(Peer)
    p.s, p.peer_init = conn, None
    hdr = p.recv_exact(6)
    assert hdr == b"dtn!\x04\x01", hdr       # active sends first, CAN_TLS
    p.send(b"dtn!\x04\x01")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(TLS_DIR, cert + ".pem"),
                        os.path.join(TLS_DIR, cert + ".key"))
    ctx.load_verify_locations(os.path.join(TLS_DIR, "ca.pem"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    p.s = ctx.wrap_socket(conn, server_side=True)
    return p


def expect_contact_failure(p, t, m):
    """Both entities send SESS_INIT (figure 17); ION authenticates the
    peer's NODE-ID on receiving it, so its own SESS_INIT may come first."""
    if t == SESS_INIT:
        t, m = p.expect([SESS_TERM], 5)
    assert t == SESS_TERM, (t, m)
    assert m["reason"] == 4 and not (m["flags"] & 1), m     # Contact Failure


def tls_rejected(cert):
    """Runs the TLS handshake with the given client certificate and
    returns the error that ended it.  With TLS 1.3 the server's verdict
    on the client certificate arrives after the client's side of the
    handshake has finished, so it is read after sending SESS_INIT."""
    import ssl
    p = Peer(timeout=5)
    try:
        p.send(b"dtn!\x04\x01")
        assert p.recv_exact(6)[5] & 1
        p.start_tls(cert)
        p.send(sess_init(30, 1 << 20, 1 << 24, "ipn:9.0"))
        data = p.s.recv(1)
    except (ssl.SSLError, OSError) as e:
        return "%s %s" % (type(e).__name__, e)
    finally:
        p.close()
    raise AssertionError("session continued (read %r)" % data)


@tls_check("4.4.3 ION as TLS client: a validly certified but different node "
           "(ipn:1.0 at the address planned for ipn:7.0) is disconnected",
           first=True)
def test_tls_active_wrong_node():
    p = accept_ion("node1")
    t, m = p.expect([SESS_INIT], 10)            # active entity sends first
    assert m["node_id"] == "ipn:%d.0" % NODE, m
    p.send(sess_init(30, 1 << 20, 1 << 24, "ipn:1.0"))
    expect_contact_failure(p, *p.expect([SESS_TERM], 5))
    p.close()


@tls_check("4.4.3 ION as TLS client: presents its certificate, opens session "
           "with the planned node", first=True)
def test_tls_active_session():
    try:
        p = accept_ion("node7")
        der = p.s.getpeercert(binary_form=True)
        assert ("ipn:%d.0" % NODE).encode() in der, "ION's NODE-ID missing"
        assert p.s.version() == "TLSv1.3", p.s.version()
        t, m = p.expect([SESS_INIT], 10)
        p.send(sess_init(30, 1 << 20, 1 << 24, "ipn:7.0"))
        p.send(struct.pack(">BBB", SESS_TERM, 0, 0))   # opened; now end it
        t, m = p.expect([SESS_TERM], 5)
        assert m["flags"] & 1, m
        p.close()
    finally:
        LISTENER.close()


@tls_check("4.3 TLS required: no CAN_TLS -> SESS_TERM(Contact Failure)",
           when=TLS_REQUIRED)
def test_tls_required():
    p = Peer(timeout=5)
    p.send(b"dtn!\x04\x00")
    hdr = p.recv_exact(6)
    assert hdr == b"dtn!\x04\x01", hdr
    expect_contact_failure(p, *p.expect([SESS_TERM], 5))   # in plaintext
    p.close()


@tls_check("opportunistic TLS: plaintext peer is accepted, but its "
           "unauthenticated Node ID gets no bundles", when=not TLS_REQUIRED)
def test_tls_plaintext_unbound():
    p = Peer(timeout=5)
    p.send(b"dtn!\x04\x00")
    assert p.recv_exact(6)[5] & 1
    p.send(sess_init(30, 1 << 20, 1 << 24, "ipn:6.0"))
    t, m = p.expect([SESS_INIT], 5)
    # Inbound works; bigecho's reply to ipn:6.1 must not come back here.
    p.send(segment(START | END, 1, bundle(NODE, ECHO_SVC, 6, 1, b"hi", 1)))
    t, m = p.expect([XFER_ACK], 5)
    try:
        t, m = p.expect([XFER_SEGMENT], 4)
    except (TimeoutError, socket.timeout):
        p.close()
        return
    raise AssertionError("bundle for ipn:6.0 sent to an unauthenticated "
                         "plaintext session")


@tls_check("4.4.3 TLS 1.3 session, ION certificate valid with its NODE-ID")
def test_tls_session():
    p = Peer()
    t, m = p.handshake()
    assert t == SESS_INIT, m
    assert p.s.version() == "TLSv1.3", p.s.version()
    der = p.s.getpeercert(binary_form=True)
    assert ("ipn:%d.0" % NODE).encode() in der, "no NODE-ID in certificate"
    p.send(segment(START | END, 1, bundle(NODE, 1, 9, 1, b"tls", 1)))
    t, m = p.expect([XFER_ACK], 5)
    assert m["id"] == 1, m
    p.close()


@tls_check("4.4.4.3 NODE-ID Failure (cert ipn:9.0, says ipn:8.0) -> Contact Failure")
def test_tls_nodeid_mismatch():
    p = Peer()
    expect_contact_failure(p, *p.handshake(node_id="ipn:8.0"))
    p.close()


@tls_check("4.4.4.3 NODE-ID Absent (no NODE-ID in cert) -> Contact Failure")
def test_tls_nodeid_absent():
    p = Peer()
    expect_contact_failure(p, *p.handshake(cert="nonodeid"))
    p.close()


@tls_check("4.4.3 no client certificate -> NODE-ID Absent -> Contact Failure")
def test_tls_no_client_cert():
    p = Peer()
    expect_contact_failure(p, *p.handshake(cert=None))
    p.close()


@tls_check("4.4.2 EKU with only id-kp-bundleSecurity is accepted")
def test_tls_bundle_security_eku():
    p = Peer()
    t, m = p.handshake(cert="bsonly")
    assert t == SESS_INIT, m
    p.close()


@tls_check("4.4.4.1 certificate from untrusted CA -> bad_certificate alert")
def test_tls_untrusted():
    err = tls_rejected("rogue")
    assert "BAD_CERTIFICATE" in err.upper(), err


@tls_check("4.4.4.1 EKU without bundleSecurity/clientAuth -> bad_certificate")
def test_tls_bad_eku():
    err = tls_rejected("badeku")
    assert "BAD_CERTIFICATE" in err.upper(), err


@tls_check("4.4.4.1 key usage without digitalSignature -> bad_certificate")
def test_tls_bad_ku():
    err = tls_rejected("badku")
    assert "BAD_CERTIFICATE" in err.upper(), err


@tls_check("4.4 SESS_TERM exchange is followed by a TLS closure alert")
def test_tls_close_notify():
    p = Peer()
    p.handshake()
    p.send(struct.pack(">BBB", SESS_TERM, 0, 0))
    t, m = p.expect([SESS_TERM], 5)
    assert m["flags"] & 1, m
    p.s.settimeout(5)
    data = p.s.recv(1)          # close_notify: b""; bare TCP FIN: SSLEOFError
    assert data == b"", data
    p.close()


if __name__ == "__main__":
    for test in TESTS:
        test()
        time.sleep(0.5)
    failed = [r for r in results if not r[1]]
    print("\n%d passed, %d failed" % (len(results) - len(failed), len(failed)))
    sys.exit(1 if failed else 0)
