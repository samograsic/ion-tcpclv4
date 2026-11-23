# Can this CLA be bidirectional in ION?

**Yes, and this implementation is.** Every TCPCLv4 session `tcp4cli`
establishes, whichever side opened it, carries bundles in both
directions. The rest of this note explains why that needs a specific
design inside ION, the options, what was built, and what ION itself
still constrains.

## Why it matters

RFC 9174 defines a session as bidirectional: each side may send transfers
at any time, and transfer IDs are independent per direction (§5.2.1). In
practice, peers rely on this:

* **Hardy** routes replies to a peer over the session that peer opened.
  Its `bp ping` is a client only: it opens a session, sends pings, and
  expects echoes on the same connection. With a send-only session from
  ION, every echo is lost.
* **NAT, firewalls and mobile nodes** can dial out but cannot be dialled.
  The only way to deliver bundles to them is over the session they opened.
* **One session instead of two** per pair of nodes halves the connections,
  handshakes and keepalives.

## The obstacle: ION's induct/outduct model

ION expects a convergence layer to provide two separate programs:

* an **induct** daemon (`*cli`) that receives bundles and hands them to
  `bpBeginAcq`/`bpContinueAcq`/`bpEndAcq`, and
* one **outduct** daemon (`*clo`) per neighbor, which pulls bundles with
  `bpDequeue` and reports `bpHandleXmitSuccess`/`Failure`.

`bpclm` moves bundles from a node's egress plan to the **first** outduct
attached to that plan. Nothing in this model binds an incoming
connection to an outgoing path. The previous version of this project
followed the model literally: `tcp4clo` connected and sent, `tcp4cli`
accepted and received. Each TCP connection was then one-way, and the
`tcp4clo` side could not process anything arriving on its own socket.

## Options considered

| Option | Verdict |
|---|---|
| **A. Separate cli/clo processes, one session per direction** (the old design) | Fails RFC-conformant peers that reply on the same session (Hardy), cannot reach NAT'd nodes, and doubles the sessions. |
| **B. Separate processes that pass the socket** (`SCM_RIGHTS`) or share it through shared memory | Possible, but both processes would need to coordinate reads, writes, ACK bookkeeping and keepalives on one stream. That is a lot of cross-process locking for no gain. |
| **C. One daemon owns every session, and outducts are just queues it drains** | **Chosen.** This is how ION's own TCPCLv3 adapter (`bpv7/tcp/tcpcli.c`) has worked since ION 3.x, where `tcpclo` is a deprecated stub. ION's APIs support it directly: `bpDequeue` can be called from any thread of the process that owns the duct, and an outduct can be created at run time with `addOutduct` and `attachPlanDuct`. |

## What was implemented (option C)

1. **Plan-driven dialling.** `tcp4cli` scans the egress plans for outducts
   of its protocol (`tcp4`, or `tcp` in drop-in mode) and keeps one
   session open to each. It reconnects with exponential backoff capped at
   60 s, as RFC 9174 §4.1 asks.
2. **Every session receives.** Each session's receiver thread runs the
   full message loop. XFER_SEGMENTs go into ION's acquisition API, and
   XFER_ACK and XFER_REFUSE settle the sender's custody. It makes no
   difference who opened the session.
3. **Every session can send.** One sender thread per outduct dequeues
   bundles and sends them over an *open session to that neighbor*,
   preferring the one we initiated.
4. **Accepted sessions are bound to routing.** After SESS_INIT the peer's
   Node ID (for example `ipn:5.0`) identifies its egress plan. Then:
   * If the plan already has one of our outducts (a configured neighbor),
     the accepted session is attached to it. This is how a NAT'd peer
     ION has a plan for, but can't reach, still gets its bundles: the
     session it opened drains the configured outduct.
   * Otherwise an **automatic outduct** `#:<n>` is created, along with an
     egress plan if none exists, and attached to the plan. It lives as
     long as the session. When it is removed, ION re-forwards whatever
     was queued on it.
   * Because `bpclm` only ever uses a plan's first duct, a new session
     **reuses** an existing link to the same node whose previous session
     is ending or gone, rather than appending a second duct that would
     never be used. Testing found this bug (T2 in
     `tests/interop_hardy.sh`) and it is fixed.
5. **Custody follows the protocol.** A bundle is reported delivered only
   when the peer has acknowledged the complete transfer. A refusal or a
   lost session re-forwards it (`tests/interop_ion.sh` I4 cuts a 100 MB
   transfer mid-stream and checks that it arrives intact).

### Evidence

* `interop_hardy.sh` T1/T2: Hardy dials ION, and ION's echoes return over
  Hardy's session, including 200 kB multi-segment bundles.
* `interop_hardy.sh` T3: ION dials Hardy, and Hardy's replies return over
  ION's session.
* `interop_hardy.sh` T5: ION has a plan for node 5 pointing at an
  unreachable address. Node 5 dials in, and its replies flow over its own
  session through ION's configured outduct.
* `interop_ion.sh` I1: node 4 has **no** configuration for node 2 at all,
  and `bping` from 4 to 2 works over the session node 2 opened.

## Constraints that remain in ION itself

* **First-duct selection.** `bpclm` uses the first duct of a plan unless
  ION is built with `MULTIDUCTS` and a mission-specific `selectcla.c`. If
  a plan lists, say, a UDP duct before the `tcp4` one, the TCPCLv4 session
  is used only for inbound bundles.
* **Unauthenticated Node IDs.** Binding sessions to plans by Node ID is
  what makes dial-in peers routable. Without TLS, though, a peer can claim
  any Node ID and receive bundles meant for that node. RFC 9174 §4.6
  says unauthenticated Node IDs SHOULD NOT be used for routing. ION's
  TCPCLv3 adapter makes the same trade-off. Adding TLS (§4.4, with
  certificate-based Node ID authentication per §4.4.4) is the fix and is
  the main remaining piece of work.
* **Automatic plans persist.** A plan created for a dial-in peer stays
  after its session ends, so bundles for that node wait for it to dial in
  again. This matches the TCPCLv3 adapter and is usually what a DTN wants.
  It can be removed with `ipnadmin` if not.
* **Upstreaming.** To ship inside ION, the code would go into
  `bpv7/tcp4/` with `Makefile.am` entries and man pages. It needs no
  changes to ION's libraries.
