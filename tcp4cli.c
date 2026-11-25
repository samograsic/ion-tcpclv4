/*
	tcp4cli.c:	ION convergence-layer adapter for the DTN TCP
			Convergence Layer Protocol Version 4 (TCPCLv4,
			RFC 9174).

	Usage (normally started by bpadmin from an induct definition):

		tcp4cli <local host>[:<port>]

	Architecture
	------------
	Following the model of ION's own TCPCLv3 adapter, this single
	daemon implements BOTH directions of the convergence layer:

	*  It listens for sessions initiated by peers (passive role).

	*  It scans the egress plans for outducts of its protocol
	   ("tcp4", or "tcp" when used as a drop-in replacement) and
	   initiates a session to each one (active role), reconnecting
	   with exponential backoff (RFC 9174 section 4.1).

	*  Every TCPCLv4 session is bidirectional (RFC 9174 section
	   5.2).  Each session has one receiver thread that executes
	   the full message protocol: received XFER_SEGMENTs are fed
	   to ION's bundle acquisition API, and received XFER_ACK /
	   XFER_REFUSE messages settle custody of transmitted bundles.

	*  Bundles are transmitted by one sender thread per outduct
	   ("link").  The sender dequeues bundles from the outduct and
	   transmits them over whichever session to that neighbor is
	   open, preferring the session we initiated.  A session
	   accepted from a peer is bound to the peer's egress plan
	   once the peer's Node ID is learned from SESS_INIT; if that
	   plan already has a configured outduct of our protocol, the
	   accepted session can drain it (so a node that cannot be
	   connected to, e.g. behind NAT, still gets its bundles),
	   otherwise an automatic outduct ("#:<n>") is created and
	   attached to the plan for the lifetime of the session.

	*  Transmission success is reported to ION only when the peer
	   has acknowledged the complete transfer (XFER_ACK with END
	   flag and full length); refusals and session loss cause the
	   bundle to be re-forwarded via bpHandleXmitFailure().

	The companion "tcp4clo" program is a stub kept so that outduct
	definitions have a command to cite; outducts of this protocol
	are drained by tcp4cli threads.

	TLS (RFC 9174 section 4.4, built when OpenSSL is available):
	when a certificate is configured, CAN_TLS is advertised and,
	if the peer also sets it, a TLS handshake (active entity as
	client) follows the Contact Header exchange; SESS_INIT and
	everything after it are then protected.  The peer certificate
	is path-validated against the trust anchors and checked
	against the RFC 9174 profile during the handshake; network-
	level identifiers (DNS-ID, IPADDR-ID) are then checked if
	policy asks, and the NODE-ID is checked against the peer's
	SESS_INIT Node ID.  Since accepted sessions are bound to the
	egress plan named by that Node ID, NODE-ID authentication is
	what stops a peer from claiming another node's bundles.

	Tunables (environment variables, read at start-up):

		TCP4CL_KEEPALIVE	keepalive interval, s (15)
		TCP4CL_SEGMENT_MRU	our Segment MRU (1048576)
		TCP4CL_TRANSFER_MRU	our Transfer MRU (1073741824)
		TCP4CL_MAX_SEGMENT	largest segment we send (65536)
		TCP4CL_DEBUG		1 = verbose memos

		TCP4CL_TLS_CERT		our certificate chain (PEM);
					setting it enables TLS
		TCP4CL_TLS_KEY		our private key (PEM; default:
					read from TCP4CL_TLS_CERT)
		TCP4CL_TLS_CA		trust anchors: PEM file or
					hashed directory (default:
					system store)
		TCP4CL_TLS_REQUIRE	1 = refuse sessions without TLS
					("Contact Failure"); default 1
					when a certificate is set, as
					RFC 9174 4.3 recommends
		TCP4CL_TLS_NODE_ID	NODE-ID policy: require
					(default, RFC 9174 4.4.5),
					optional (a mismatch still
					fails), off
		TCP4CL_TLS_NET_ID	DNS-ID/IPADDR-ID policy: off
					(default, RFC 9174 4.4.5),
					optional, require
		TCP4CL_TLS_EKU		compat (default): an EKU must
					allow id-kp-bundleSecurity or
					the TLS role's purpose; strict:
					id-kp-bundleSecurity only

	Copyright (c) 2026.  Based on the structure of ION's tcpcli.c
	(TCPCLv3) by Scott Burleigh, Jet Propulsion Laboratory.

	Author: Samo Grasic, LateLab AB, Sweden
									*/
#include "bpP.h"
#include "tcp4cl.h"

#include <stdarg.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>

#ifdef TCP4CL_TLS
#include "tcp4cl_tls.h"
#include <openssl/err.h>
#include <sys/stat.h>
#endif

#define	TCP4_DEFAULT_PORT	4556
#define	TCP4_BUFSZ		(64 * 1024)
#define	TCP4_CONTACT_TIMEOUT	30	/*	Seconds.		*/
#define	TCP4_CONNECT_TIMEOUT	10	/*	Seconds.		*/
#define	TCP4_ENDING_TIMEOUT	10	/*	Seconds.		*/
#define	TCP4_SEND_TIMEOUT	60	/*	No-progress limit, s.	*/
#define	TCP4_MAX_BACKOFF	60	/*	Seconds (RFC 4.1).	*/
#define	TCP4_RESCAN_INTERVAL	5	/*	Seconds.		*/
#define	TCP4_MAX_PIPELINE	32	/*	Unacked transfers.	*/
#define	TCP4_MAX_EXT_LEN	65536	/*	Ext items we'll read.	*/
#define	TCP4_PAYLOAD_OVERHEAD	2048	/*	Bundle header margin.	*/

typedef enum
{
	S_HANDSHAKE = 0,
	S_OPEN,
	S_ENDING,
	S_CLOSED
} SessState;

typedef struct outxfer
{
	uint64_t	id;
	SdrObject		zco;
	uint64_t	length;
	uint64_t	acked;
	int		sending;	/*	Sender still owns it.	*/
	int		settled;	/*	Out of the pipeline.	*/
	int		refused;
	int		pending;	/*	Result to report when
					 *	sender lets go: -1 none,
					 *	0 failure, 1 success.	*/
	struct outxfer	*next;
} OutXfer;

/*	Small control messages (XFER_ACK, XFER_REFUSE) queued by the
 *	receiver so that it never blocks on the socket while the
 *	sender is mid-segment.  Prevents a write/write deadlock when
 *	both peers transfer bulk data on one session at once.		*/

#define CTLQ_LEN	256
#define CTLQ_MSG	TCP4CL_XFER_ACK_LEN

typedef struct
{
	uint8_t		msg[CTLQ_MSG];
	uint8_t		len;
} CtlMsg;

struct link;

typedef struct session
{
	int		sock;
	int		active;		/*	We connected.		*/
	struct link	*link;		/*	May be NULL.		*/
	char		remote[INET6_ADDRSTRLEN + 8];
	char		target[MAX_CL_DUCT_NAME_LEN + 1];
	char		peerNodeId[1024];
	volatile SessState state;
	time_t		stateSince;
	time_t		lastSend;
	time_t		lastRecv;
	int		sentTerm;	/*	Under sockMutex.	*/
	int		recvTerm;
	int		wasOpen;	/*	Handshake completed.	*/
	volatile int	cancelled;	/*	Abandon before open.	*/
	volatile int	busy;		/*	Blocked in ION acq.	*/
	int		rcvTimeout;	/*	Seconds; 0 = none.	*/

	/*	TLS (RFC 9174 4.4).  When ssl is set, the socket is
	 *	non-blocking and every SSL call is made under sslMutex
	 *	(never held while waiting), so the receiver thread can
	 *	read while a sender is blocked mid-segment.		*/

	int		tls;		/*	TLS in use.		*/
	int		nodeAuthenticated; /*	NODE-ID Success.	*/
#ifdef TCP4CL_TLS
	SSL		*ssl;
	X509		*peerCert;
	pthread_mutex_t	sslMutex;
	int		tlsDead;	/*	A write failed: OpenSSL
					 *	may hold a partial record,
					 *	so never write again.
					 *	Under sockMutex.	*/
#endif

	/*	Queued control messages (see CtlMsg).			*/

	pthread_mutex_t	ctlMutex;
	CtlMsg		ctlq[CTLQ_LEN];
	int		ctlCount;

	/*	Negotiated parameters.					*/

	uint16_t	keepalive;
	uint64_t	peerSegMru;
	uint64_t	peerXferMru;

	/*	Outbound transfers awaiting acknowledgment.		*/

	pthread_mutex_t	sockMutex;	/*	Serializes writes.	*/
	pthread_mutex_t	plMutex;
	pthread_cond_t	plCond;
	OutXfer		*plHead;
	OutXfer		*plTail;
	int		plCount;
	uint64_t	nextXferId;

	/*	Inbound transfer state (receiver thread only).		*/

	int		inXferActive;
	uint64_t	inXferId;
	uint64_t	inXferRecvd;
	int		discardActive;
	uint64_t	discardId;
	uint8_t		discardReason;
	ReqAttendant	attendant;
	int		hasAttendant;

	/*	Thread bookkeeping (protected by gLock).		*/

	pthread_t	receiver;
	int		hasReceiver;
	volatile int	receiverDone;
	int		senderRefs;
	struct session	*next;
} Session;

typedef struct link
{
	char		ductName[MAX_CL_DUCT_NAME_LEN + 1];
	int		isAuto;		/*	Created for a session.	*/
	char		planEid[MAX_EID_LEN];
	VOutduct	*vduct;
	Session		*planned;	/*	Session we initiated.	*/
	Session		*chance;	/*	Session peer initiated.	*/
	int		referenced;	/*	Still cited by a plan.	*/
	int		backoff;
	time_t		nextAttempt;
	pthread_t	sender;
	int		hasSender;
	volatile int	senderStop;
	volatile int	senderExited;	/*	Thread has returned.	*/
	time_t		mruStall;	/*	Last oversize failure.	*/
	struct link	*next;
} Link;

/*	Global state.							*/

static char		gProto[MAX_CL_PROTOCOL_NAME_LEN + 1];
static VInduct		*gInduct;
static char		gNodeId[64];
static int		gListenSock = -1;
static volatile sig_atomic_t	gRunning = 1;
static pthread_mutex_t	gLock = PTHREAD_MUTEX_INITIALIZER;
static Session		*gSessions;
static Link		*gLinks;
static unsigned int	gAutoDuctCounter;

static uint16_t		gKeepalive = 15;
static uint64_t		gSegmentMru = 1048576;
static uint64_t		gTransferMru = 1073741824ULL;
static uint64_t		gMaxSegment = 65536;
static int		gDebug;

/*	TLS policy (see header comment).				*/

#define POLICY_OFF	0
#define POLICY_OPTIONAL	1
#define POLICY_REQUIRE	2

#ifdef TCP4CL_TLS
static SSL_CTX		*gTlsCtx;	/*	NULL: TLS not offered.	*/
#endif
static int		gTlsRequire;
static int		gNodeIdPolicy = POLICY_REQUIRE;
static int		gNetIdPolicy = POLICY_OFF;

static int	tlsConfigured(void)
{
#ifdef TCP4CL_TLS
	return gTlsCtx != NULL;
#else
	return 0;
#endif
}

/*	*	*	Utilities	*	*	*	*	*/

static void	note(const char *fmt, ...)
{
	char	buf[1024];
	va_list	args;

	va_start(args, fmt);
	vsnprintf(buf, sizeof buf, fmt, args);
	va_end(args);
	writeMemo(buf);
}

#define DEBUG(...)	do { if (gDebug) note(__VA_ARGS__); } while (0)

static const char	*sessTag(Session *s)
{
	return s->peerNodeId[0] ? s->peerNodeId : s->remote;
}

static void	handleStop(int signum)
{
	(void) signum;
	gRunning = 0;
	isignal(SIGTERM, handleStop);
}

static uint64_t	envU64(const char *name, uint64_t dflt)
{
	char		*v = getenv(name);
	char		*end;
	unsigned long long n;

	if (v == NULL || *v == '\0') return dflt;
	n = strtoull(v, &end, 10);
	if (*end != '\0') return dflt;
	return (uint64_t) n;
}

/*	Splits "host:port", "[v6addr]:port" or "host" into parts.	*/

static int	parseHostPort(const char *spec, char *host, size_t hostLen,
			unsigned short *port)
{
	const char	*colon;
	const char	*hostStart = spec;
	size_t		len;
	long		p;

	*port = TCP4_DEFAULT_PORT;
	if (*spec == '[')
	{
		const char *close = strchr(spec, ']');

		if (close == NULL) return -1;
		hostStart = spec + 1;
		len = close - hostStart;
		colon = (close[1] == ':') ? close + 1 : NULL;
	}
	else
	{
		colon = strrchr(spec, ':');
		len = colon ? (size_t) (colon - spec) : strlen(spec);
	}

	if (len == 0 || len >= hostLen) return -1;
	memcpy(host, hostStart, len);
	host[len] = '\0';
	if (colon)
	{
		p = strtol(colon + 1, NULL, 10);
		if (p <= 0 || p > 65535) return -1;
		*port = (unsigned short) p;
	}

	return 0;
}

static void	describePeer(struct sockaddr *sa, char *buf, size_t len)
{
	char	addr[INET6_ADDRSTRLEN];
	int	port = 0;

	addr[0] = '\0';
	if (sa->sa_family == AF_INET)
	{
		struct sockaddr_in *in = (struct sockaddr_in *) sa;

		inet_ntop(AF_INET, &in->sin_addr, addr, sizeof addr);
		port = ntohs(in->sin_port);
	}
	else if (sa->sa_family == AF_INET6)
	{
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *) sa;

		inet_ntop(AF_INET6, &in6->sin6_addr, addr, sizeof addr);
		port = ntohs(in6->sin6_port);
	}

	snprintf(buf, len, "%s:%d", addr, port);
}

/*	Bounds each receive call (0 = wait indefinitely).		*/

static void	setRecvTimeout(Session *s, int seconds)
{
	struct timeval	tv;

	s->rcvTimeout = seconds;
	tv.tv_sec = seconds;
	tv.tv_usec = 0;
	setsockopt(s->sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

static void	tuneSocket(int sock)
{
	int		one = 1;
	struct timeval	tv;

	setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
	setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);

	/*	A peer that stops reading must not block a writer
	 *	forever: send() fails after this long without progress.	*/

	tv.tv_sec = TCP4_SEND_TIMEOUT;
	tv.tv_usec = 0;
	setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

#ifdef TCP4CL_TLS

/*	One SSL_read or SSL_write under sslMutex.  The socket is
 *	non-blocking, so the mutex is never held while waiting.
 *	Returns the SSL call's result; *err gets SSL_get_error().	*/

static int	tlsCall(Session *s, int writing, void *buf, size_t len,
			int *err)
{
	int	n;
	int	ilen = len > 0x40000000 ? 0x40000000 : (int) len;

	pthread_mutex_lock(&s->sslMutex);
	ERR_clear_error();
	errno = 0;
	n = writing ? SSL_write(s->ssl, buf, ilen)
			: SSL_read(s->ssl, buf, ilen);
	*err = (n > 0) ? SSL_ERROR_NONE : SSL_get_error(s->ssl, n);
	if (*err != SSL_ERROR_NONE && *err != SSL_ERROR_WANT_READ
	&& *err != SSL_ERROR_WANT_WRITE)
	{
		ERR_clear_error();	/*	Thread-local queue.	*/
	}

	pthread_mutex_unlock(&s->sslMutex);
	return n;
}

/*	Waits up to 1 s for the socket condition an SSL call asked
 *	for.  Returns -1 if the socket failed, else 0.  (Short slices:
 *	the other thread's SSL calls may have consumed the event.)	*/

static int	tlsWait(Session *s, int err)
{
	struct pollfd	pfd;

	pfd.fd = s->sock;
	pfd.events = (err == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, 1000) < 0 && errno != EINTR) return -1;
	if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
	return 0;
}

/*	Receives some octets.  Returns the count, 0 on EOF (close_
 *	notify or TCP close), -1 on error or receive timeout.		*/

static ssize_t	tlsRecv(Session *s, void *buf, size_t len)
{
	time_t	start = time(NULL);
	int	n;
	int	err;

	for (;;)
	{
		n = tlsCall(s, 0, buf, len, &err);
		if (n > 0) return n;
		switch (err)
		{
		case SSL_ERROR_WANT_READ:
		case SSL_ERROR_WANT_WRITE:
			break;

		case SSL_ERROR_ZERO_RETURN:
			return 0;

		case SSL_ERROR_SYSCALL:
			return (n == 0 && errno == 0) ? 0 : -1;

		default:
			return -1;
		}

		if (tlsWait(s, err) < 0) return -1;
		if (s->rcvTimeout > 0 && time(NULL) - start >= s->rcvTimeout)
		{
			errno = ETIMEDOUT;
			return -1;
		}
	}
}

/*	Writes a whole buffer; caller holds sockMutex.  Fails after
 *	TCP4_SEND_TIMEOUT seconds without progress (cf. SO_SNDTIMEO
 *	on plaintext sessions).  Returns 0 or -1.			*/

static int	tlsSendAll(Session *s, const uint8_t *p, size_t len)
{
	time_t	progress = time(NULL);
	int	n;
	int	err;

	while (len > 0)
	{
		n = tlsCall(s, 1, (void *) (uintptr_t) p, len, &err);
		if (n > 0)
		{
			p += n;
			len -= n;
			progress = time(NULL);
			continue;
		}

		if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
		{
			return -1;
		}

		if (tlsWait(s, err) < 0) return -1;
		if (time(NULL) - progress >= TCP4_SEND_TIMEOUT) return -1;
	}

	return 0;
}

#endif	/*	TCP4CL_TLS					*/

/*	Receives some octets: count, 0 on EOF, -1 on error/timeout.	*/

static ssize_t	recvSome(Session *s, void *buf, size_t len)
{
	ssize_t	n;

#ifdef TCP4CL_TLS
	if (s->ssl) return tlsRecv(s, buf, len);
#endif
	do
	{
		n = recv(s->sock, buf, len, 0);
	} while (n < 0 && errno == EINTR);

	return n;
}

/*	Returns 1 on success, 0 on EOF, -1 on error/timeout.		*/

static int	recvAll(Session *s, void *buf, size_t len)
{
	uint8_t	*p = buf;
	ssize_t	n;

	while (len > 0)
	{
		n = recvSome(s, p, len);
		if (n == 0) return 0;
		if (n < 0) return -1;
		p += n;
		len -= n;
	}

	return 1;
}

/*	Discards len octets from the session.				*/

static int	skipAll(Session *s, uint64_t len, uint8_t *scratch)
{
	int	r;
	size_t	chunk;

	while (len > 0)
	{
		chunk = len > TCP4_BUFSZ ? TCP4_BUFSZ : (size_t) len;
		r = recvAll(s, scratch, chunk);
		if (r < 1) return r;
		len -= chunk;
	}

	return 1;
}

/*	Writes a whole message; caller holds sockMutex.  With
 *	dontWait, returns 1 (nothing written) if the socket buffer is
 *	full; once any octet is written the rest is written blocking
 *	(bounded by SO_SNDTIMEO) so that framing is never broken.
 *	Returns 0 on success, -1 on failure.				*/

static int	writeLocked(Session *s, const void *buf, size_t len,
			int dontWait)
{
	const uint8_t	*p = buf;
	ssize_t		n;
	int		flags = MSG_NOSIGNAL | (dontWait ? MSG_DONTWAIT : 0);

	if (s->sock < 0) return -1;
#ifdef TCP4CL_TLS
	if (s->ssl)
	{
		if (s->tlsDead) return -1;

		/*	Once SSL_write has accepted data it owns the
		 *	record, so "don't wait" can only be decided up
		 *	front: give up if the socket isn't writable.	*/

		if (dontWait)
		{
			struct pollfd	pfd;

			pfd.fd = s->sock;
			pfd.events = POLLOUT;
			pfd.revents = 0;
			if (poll(&pfd, 1, 0) == 0) return 1;
		}

		if (tlsSendAll(s, p, len) < 0)
		{
			s->tlsDead = 1;
			shutdown(s->sock, SHUT_RDWR);
			return -1;
		}

		s->lastSend = time(NULL);
		return 0;
	}
#endif
	while (len > 0)
	{
		n = send(s->sock, p, len, flags);
		if (n < 0)
		{
			if (errno == EINTR) continue;
			if ((errno == EAGAIN || errno == EWOULDBLOCK)
			&& (flags & MSG_DONTWAIT) && p == buf)
			{
				return 1;
			}

			return -1;
		}

		flags &= ~MSG_DONTWAIT;
		p += n;
		len -= n;
	}

	s->lastSend = time(NULL);
	return 0;
}

static int	sendAllLocked(Session *s, const void *buf, size_t len)
{
	return writeLocked(s, buf, len, 0);
}

/*	Sends one complete message atomically w.r.t. other writers.	*/

static int	sendMsg(Session *s, const void *buf, size_t len)
{
	int	result;

	pthread_mutex_lock(&s->sockMutex);
	result = sendAllLocked(s, buf, len);
	pthread_mutex_unlock(&s->sockMutex);
	return result;
}

/*	Sends all queued control messages; caller holds sockMutex.	*/

static int	flushCtlLocked(Session *s)
{
	CtlMsg	q[CTLQ_LEN];
	int	n;
	int	i;

	pthread_mutex_lock(&s->ctlMutex);
	n = s->ctlCount;
	memcpy(q, s->ctlq, n * sizeof(CtlMsg));
	s->ctlCount = 0;
	pthread_mutex_unlock(&s->ctlMutex);
	for (i = 0; i < n; i++)
	{
		if (sendAllLocked(s, q[i].msg, q[i].len) < 0) return -1;
	}

	return 0;
}

/*	Flushes the control queue unless another thread is writing
 *	(that thread flushes it at its next message boundary).		*/

static void	flushCtl(Session *s)
{
	if (pthread_mutex_trylock(&s->sockMutex) == 0)
	{
		if (flushCtlLocked(s) < 0) shutdown(s->sock, SHUT_RDWR);
		pthread_mutex_unlock(&s->sockMutex);
	}
}

/*	Queues XFER_ACK / XFER_REFUSE.  The receiver therefore keeps
 *	reading even while our sender is blocked mid-segment.		*/

static int	queueCtl(Session *s, const uint8_t *msg, int len)
{
	int	result = 0;

	pthread_mutex_lock(&s->ctlMutex);
	if (s->ctlCount < CTLQ_LEN)
	{
		memcpy(s->ctlq[s->ctlCount].msg, msg, len);
		s->ctlq[s->ctlCount].len = (uint8_t) len;
		s->ctlCount++;
		pthread_mutex_unlock(&s->ctlMutex);
		flushCtl(s);
		return 0;
	}

	pthread_mutex_unlock(&s->ctlMutex);

	/*	Queue full: drain it, then send this one, blocking.	*/

	pthread_mutex_lock(&s->sockMutex);
	if (flushCtlLocked(s) < 0 || sendAllLocked(s, msg, len) < 0)
	{
		result = -1;
	}

	pthread_mutex_unlock(&s->sockMutex);
	return result;
}

/*	Initiates (or acknowledges) session termination.  If wait is
 *	0 the call never blocks: it gives up when another thread is
 *	writing or the socket buffer is full.  Returns 1 if a
 *	SESS_TERM has now been sent on this session.			*/

static int	sendTerm(Session *s, uint8_t flags, uint8_t reason, int wait)
{
	uint8_t	msg[TCP4CL_SESS_TERM_LEN];
	int	r;

	if (wait) pthread_mutex_lock(&s->sockMutex);
	else if (pthread_mutex_trylock(&s->sockMutex) != 0) return 0;
	if (s->sentTerm)
	{
		pthread_mutex_unlock(&s->sockMutex);
		return 1;
	}

	tcp4cl_encode_sess_term(msg, flags, reason);
	oK(flushCtlLocked(s));
	r = writeLocked(s, msg, sizeof msg, !wait);
	if (r == 0) s->sentTerm = 1;
	pthread_mutex_unlock(&s->sockMutex);
	if (r == 0)
	{
		note("[i] tcp4cli sent SESS_TERM%s (%s) to %s",
			(flags & TCP4CL_TERM_REPLY) ? " reply" : "",
			tcp4cl_term_reason_name(reason), sessTag(s));
	}

	return r == 0;
}

/*	Allowed transitions: HANDSHAKE -> OPEN | ENDING | CLOSED,
 *	OPEN -> ENDING | CLOSED, ENDING -> CLOSED.  (An ending session
 *	never reopens: RFC 9174 6.1.)					*/

static void	setState(Session *s, SessState state)
{
	if (s->state == state) return;
	if (s->state == S_CLOSED) return;
	if (s->state == S_ENDING && state != S_CLOSED) return;
	s->state = state;
	s->stateSince = time(NULL);
	pthread_mutex_lock(&s->plMutex);
	pthread_cond_broadcast(&s->plCond);
	pthread_mutex_unlock(&s->plMutex);
}

static void	beginEnding(Session *s, uint8_t reason, int wait)
{
	oK(sendTerm(s, 0, reason, wait));
	if (s->state == S_OPEN || s->state == S_HANDSHAKE)
	{
		setState(s, S_ENDING);
	}
}

/*	Forces the receiver thread out of recv().			*/

static void	abortSocket(Session *s)
{
	if (s->sock >= 0)
	{
		shutdown(s->sock, SHUT_RDWR);
	}
}

/*	*	*	ION custody hand-off	*	*	*	*/

static void	reportXmit(SdrObject zco, int success, const char *tag)
{
	Sdr	sdr = getIonsdr();
	int	result;

	if (sdr_begin_xn(sdr) < 0)
	{
		putErrmsg("tcp4cli can't begin xn.", tag);
		return;
	}

	result = success ? bpHandleXmitSuccess(zco)
			: bpHandleXmitFailure(zco);
	if (result < 0)
	{
		putErrmsg("tcp4cli failed handling transmission result.", tag);
		sdr_cancel_xn(sdr);
		return;
	}

	if (sdr_end_xn(sdr) < 0)
	{
		putErrmsg("tcp4cli failed ending xn.", tag);
	}
}

/*	Finds an in-flight transfer by ID; caller holds plMutex.	*/

static OutXfer	*findXfer(Session *s, uint64_t id, OutXfer **prev)
{
	OutXfer	*p = NULL;
	OutXfer	*x;

	for (x = s->plHead; x; p = x, x = x->next)
	{
		if (x->id == id)
		{
			if (prev) *prev = p;
			return x;
		}
	}

	return NULL;
}

/*	Unlinks x from the pipeline; caller holds plMutex.		*/

static void	unlinkXfer(Session *s, OutXfer *x, OutXfer *prev)
{
	if (prev) prev->next = x->next;
	else s->plHead = x->next;
	if (s->plTail == x) s->plTail = prev;
	s->plCount--;
	x->settled = 1;
	pthread_cond_broadcast(&s->plCond);
}

/*	*	*	Sender (one per link)	*	*	*	*/

static Session	*pickSession(Link *link)
{
	Session	*s = NULL;

	pthread_mutex_lock(&gLock);
	if (link->planned && link->planned->state == S_OPEN)
	{
		s = link->planned;
	}
	else if (link->chance && link->chance->state == S_OPEN)
	{
		s = link->chance;
	}

	if (s) s->senderRefs++;
	pthread_mutex_unlock(&gLock);
	return s;
}

static void	releaseSession(Session *s)
{
	pthread_mutex_lock(&gLock);
	s->senderRefs--;
	pthread_mutex_unlock(&gLock);
}

/*	Records the peer's Transfer MRU as the outduct's maximum
 *	payload length so that ION fragments oversized bundles
 *	proactively (RFC 9174 section 4.6, Transfer MRU).  Returns 1
 *	if a new, smaller limit was applied, 0 if fragmentation by
 *	ION cannot help any further.					*/

static int	limitPayload(Link *link, uint64_t peerXferMru)
{
	Sdr		sdr = getIonsdr();
	SdrObject		ductObj;
	Outduct		duct;
	unsigned int	limit;
	int		applied = 0;

	if (peerXferMru <= TCP4_PAYLOAD_OVERHEAD + 1024)
	{
		limit = 1024;
	}
	else if (peerXferMru - TCP4_PAYLOAD_OVERHEAD > 0x7FFFFFFF)
	{
		limit = 0x7FFFFFFF;
	}
	else
	{
		limit = (unsigned int) (peerXferMru - TCP4_PAYLOAD_OVERHEAD);
	}

	if (sdr_begin_xn(sdr) < 0) return 0;
	ductObj = sdr_list_data(sdr, link->vduct->outductElt);
	sdr_stage(sdr, (char *) &duct, ductObj, sizeof(Outduct));
	if (duct.maxPayloadLen == 0 || duct.maxPayloadLen > limit)
	{
		duct.maxPayloadLen = limit;
		sdr_write(sdr, ductObj, (char *) &duct, sizeof(Outduct));
		applied = 1;
	}

	if (sdr_end_xn(sdr) < 0) return 0;
	if (applied)
	{
		note("[i] tcp4cli limiting payload on %s to %u (peer Transfer \
MRU).", link->ductName, limit);
	}

	return applied;
}

/*	Transmits one bundle as one TCPCLv4 transfer.  Every bundle
 *	passed in gets exactly one success/failure report to ION:
 *	here, by the receiver thread (XFER_ACK / XFER_REFUSE), or by
 *	failPipeline() when the session is reaped.  Returns 0 if the
 *	session remains usable, -1 if it must be abandoned.		*/

static int	sendTransfer(Link *link, Session *s, SdrObject zco, uint8_t *buf)
{
	Sdr		sdr = getIonsdr();
	uint8_t		hdr[TCP4CL_XFER_SEG_MAX_HDR_LEN];
	int		hdrLen;
	ZcoReader	reader;
	uint64_t	length;
	uint64_t	remaining;
	uint64_t	segCap;
	uint64_t	chunk;
	vast		got;
	uint8_t		flags;
	OutXfer		*x;
	int		aborted = 0;
	int		broken = 0;
	int		pending;

	if (sdr_begin_xn(sdr) < 0)
	{
		putErrmsg("tcp4cli can't begin xn.", link->ductName);
		reportXmit(zco, 0, link->ductName);
		return -1;
	}

	length = zco_length(sdr, zco);
	sdr_exit_xn(sdr);
	if (length > s->peerXferMru)
	{
		/*	RFC 9174 4.6: SHALL NOT exceed peer's Transfer
		 *	MRU.  Have ION re-forward (and fragment) it.  If
		 *	fragmentation cannot help, pace the retries; the
		 *	bundle will eventually expire.			*/

		note("[?] tcp4cli bundle of %llu octets exceeds Transfer MRU \
%llu of %s.", (unsigned long long) length,
			(unsigned long long) s->peerXferMru, sessTag(s));
		pending = limitPayload(link, s->peerXferMru);
		reportXmit(zco, 0, link->ductName);
		if (!pending) snooze(1);
		return 0;
	}

	/*	Throttle: limit the number of unacknowledged transfers.	*/

	pthread_mutex_lock(&s->plMutex);
	while (s->plCount >= TCP4_MAX_PIPELINE && s->state == S_OPEN)
	{
		struct timespec	ts;

		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_sec += 1;
		pthread_cond_timedwait(&s->plCond, &s->plMutex, &ts);
	}

	if (s->state != S_OPEN)
	{
		pthread_mutex_unlock(&s->plMutex);
		reportXmit(zco, 0, link->ductName);
		return -1;
	}

	if (s->nextXferId == UINT64_MAX)
	{
		/*	Transfer ID space exhausted (RFC 9174 5.2.1).	*/

		pthread_mutex_unlock(&s->plMutex);
		reportXmit(zco, 0, link->ductName);
		beginEnding(s, TCP4CL_TERM_RESOURCE_EXHAUSTION, 1);
		return -1;
	}

	x = (OutXfer *) calloc(1, sizeof(OutXfer));
	if (x == NULL)
	{
		pthread_mutex_unlock(&s->plMutex);
		reportXmit(zco, 0, link->ductName);
		putErrmsg("tcp4cli out of memory.", NULL);
		return -1;
	}

	x->id = s->nextXferId++;
	x->zco = zco;
	x->length = length;
	x->sending = 1;
	x->pending = -1;
	if (s->plTail) s->plTail->next = x;
	else s->plHead = x;
	s->plTail = x;
	s->plCount++;
	pthread_mutex_unlock(&s->plMutex);

	DEBUG("[i] tcp4cli sending transfer %llu (%llu octets) to %s",
		(unsigned long long) x->id, (unsigned long long) length,
		sessTag(s));

	segCap = s->peerSegMru < gMaxSegment ? s->peerSegMru : gMaxSegment;
	if (segCap > TCP4_BUFSZ) segCap = TCP4_BUFSZ;
	zco_start_transmitting(zco, &reader);
	zco_track_file_offset(&reader);
	remaining = length;
	flags = TCP4CL_SEG_START;
	while (remaining > 0 || flags == TCP4CL_SEG_START)
	{
		pthread_mutex_lock(&s->plMutex);
		aborted = x->refused || s->state == S_CLOSED;
		pthread_mutex_unlock(&s->plMutex);
		if (aborted) break;

		chunk = remaining > segCap ? segCap : remaining;
		if (chunk == remaining) flags |= TCP4CL_SEG_END;
		if (chunk > 0)
		{
			if (sdr_begin_xn(sdr) < 0)
			{
				broken = 1;
				break;
			}

			got = zco_transmit(sdr, &reader, (vast) chunk,
					(char *) buf);
			if (sdr_end_xn(sdr) < 0 || got != (vast) chunk)
			{
				putErrmsg("tcp4cli incomplete zco_transmit.",
						link->ductName);
				broken = 1;
				break;
			}
		}

		hdrLen = tcp4cl_encode_xfer_seg_hdr(hdr, flags, x->id,
				length, chunk);
		pthread_mutex_lock(&s->sockMutex);
		if (sendAllLocked(s, hdr, hdrLen) < 0
		|| (chunk > 0 && sendAllLocked(s, buf, chunk) < 0)
		|| flushCtlLocked(s) < 0)
		{
			pthread_mutex_unlock(&s->sockMutex);
			note("[?] tcp4cli lost session to %s while sending.",
					sessTag(s));
			broken = 1;
			break;
		}

		pthread_mutex_unlock(&s->sockMutex);
		flushCtl(s);	/*	Anything queued meanwhile.	*/
		remaining -= chunk;
		flags = 0;
	}

	/*	Release x.  If the receiver settled it while we were
	 *	still reading the ZCO, it left the report to us: ION
	 *	destroys the ZCO when the result is reported.		*/

	pthread_mutex_lock(&s->plMutex);
	x->sending = 0;
	pending = -1;
	if (x->settled)
	{
		pending = x->pending;
		free(x);
	}

	pthread_mutex_unlock(&s->plMutex);
	if (pending >= 0)
	{
		reportXmit(zco, pending, sessTag(s));
	}

	if (broken)
	{
		/*	The transfer cannot be completed and the stream
		 *	may hold a partial segment: abandon the session.
		 *	Unsettled transfers are failed back to ION when
		 *	the session is reaped.				*/

		abortSocket(s);
		return -1;
	}

	return 0;
}

static void	*senderMain(void *parm)
{
	Link		*link = (Link *) parm;
	SdrObject		zco;
	BpAncillaryData	ancillary;
	Session		*s;
	uint8_t		*buf;

	buf = (uint8_t *) malloc(TCP4_BUFSZ);
	if (buf == NULL)
	{
		putErrmsg("tcp4cli can't allocate sender buffer.", NULL);
		link->senderExited = 1;
		return NULL;
	}

	/*	Tell ION this outduct is drained by a thread (as ION's
	 *	TCPCLv3 adapter does), so it doesn't start a CLO for it.	*/

	link->vduct->cloThread = pthread_self();
	link->vduct->hasThread = 1;
	DEBUG("[i] tcp4cli sender started for %s", link->ductName);
	while (!link->senderStop && gRunning)
	{
		if (bpDequeue(link->vduct, &zco, &ancillary, -1) < 0)
		{
			putErrmsg("tcp4cli can't dequeue bundle.",
					link->ductName);
			break;
		}

		if (zco == 0)		/*	Outduct stopped.	*/
		{
			if (link->senderStop || !gRunning) break;

			/*	Stopped by an operator or by ION; wait
			 *	and try again.				*/

			snooze(1);
			continue;
		}

		if (zco == 1)		/*	Corrupt bundle.		*/
		{
			continue;
		}

		s = pickSession(link);
		if (s == NULL)
		{
			/*	No usable session after all; let ION
			 *	re-forward the bundle.			*/

			reportXmit(zco, 0, link->ductName);
			snooze(1);
			continue;
		}

		oK(sendTransfer(link, s, zco, buf));
		releaseSession(s);
	}

	link->vduct->hasThread = 0;
	free(buf);
	DEBUG("[i] tcp4cli sender stopped for %s", link->ductName);
	link->senderExited = 1;
	return NULL;
}

/*	Caller holds gLock.						*/

static void	startSender(Link *link)
{
	if (link->hasSender || link->vduct == NULL) return;
	link->senderStop = 0;
	link->senderExited = 0;
	sm_SemUnend(link->vduct->semaphore);
	sm_SemGive(link->vduct->semaphore);
	if (pthread_begin(&link->sender, NULL, senderMain, link, "tcp4cli_sender"))
	{
		putSysErrmsg("tcp4cli can't start sender thread.",
				link->ductName);
		return;
	}

	link->hasSender = 1;
}

/*	Stops (or, if it died, collects) a link's sender thread.
 *	Called only from the main thread, never holding gLock (the
 *	sender may need it).  Its socket writes are bounded by
 *	SO_SNDTIMEO, so the join is bounded too.			*/

static void	stopSender(Link *link)
{
	pthread_t	sender;

	pthread_mutex_lock(&gLock);
	if (!link->hasSender)
	{
		pthread_mutex_unlock(&gLock);
		return;
	}

	link->senderStop = 1;
	sender = link->sender;
	pthread_mutex_unlock(&gLock);
	if (!link->senderExited) sm_SemEnd(link->vduct->semaphore);
	pthread_join(sender, NULL);
	pthread_mutex_lock(&gLock);
	link->hasSender = 0;
	link->senderExited = 0;
	pthread_mutex_unlock(&gLock);
}

/*	*	*	Session establishment	*	*	*	*/

static Session	*newSession(int sock, int active)
{
	Session	*s = (Session *) calloc(1, sizeof(Session));

	if (s == NULL) return NULL;
	s->sock = sock;
	s->active = active;
	s->state = S_HANDSHAKE;
	s->stateSince = s->lastSend = s->lastRecv = time(NULL);
	pthread_mutex_init(&s->sockMutex, NULL);
	pthread_mutex_init(&s->plMutex, NULL);
	pthread_mutex_init(&s->ctlMutex, NULL);
	pthread_cond_init(&s->plCond, NULL);
#ifdef TCP4CL_TLS
	pthread_mutex_init(&s->sslMutex, NULL);
#endif
	return s;
}

/*	Releases everything newSession() and the receiver set up.	*/

static void	freeSession(Session *s)
{
#ifdef TCP4CL_TLS
	if (s->ssl) SSL_free(s->ssl);
	if (s->peerCert) X509_free(s->peerCert);
	pthread_mutex_destroy(&s->sslMutex);
#endif
	if (s->sock >= 0) close(s->sock);
	pthread_mutex_destroy(&s->sockMutex);
	pthread_mutex_destroy(&s->plMutex);
	pthread_mutex_destroy(&s->ctlMutex);
	pthread_cond_destroy(&s->plCond);
	free(s);
}

#ifdef TCP4CL_TLS

/*	Address of the other end of the TCP connection, as text, for
 *	IPADDR-ID authentication.  IPv4-mapped IPv6 addresses are
 *	reported as IPv4.						*/

static int	peerAddress(int sock, char *buf, size_t len)
{
	struct sockaddr_storage	ss;
	socklen_t		ssLen = sizeof ss;

	if (getpeername(sock, (struct sockaddr *) &ss, &ssLen) < 0) return -1;
	if (ss.ss_family == AF_INET)
	{
		struct sockaddr_in	*in = (struct sockaddr_in *) &ss;

		return inet_ntop(AF_INET, &in->sin_addr, buf, len) ? 0 : -1;
	}

	if (ss.ss_family == AF_INET6)
	{
		struct sockaddr_in6	*in6 = (struct sockaddr_in6 *) &ss;

		if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr))
		{
			return inet_ntop(AF_INET, &in6->sin6_addr.s6_addr[12],
					buf, len) ? 0 : -1;
		}

		return inet_ntop(AF_INET6, &in6->sin6_addr, buf, len)
				? 0 : -1;
	}

	return -1;
}

/*	The DNS name the active entity resolved to reach its peer, or
 *	"" if the outduct names an address literal.			*/

static void	resolvedDnsName(Session *s, char *buf, size_t len)
{
	unsigned short	port;
	struct in6_addr	a6;
	struct in_addr	a4;

	buf[0] = '\0';
	if (!s->active || parseHostPort(s->target, buf, len, &port) < 0)
	{
		buf[0] = '\0';
		return;
	}

	if (inet_pton(AF_INET, buf, &a4) == 1
	|| inet_pton(AF_INET6, buf, &a6) == 1)
	{
		buf[0] = '\0';
	}
}

/*	RFC 9174 4.4.3: TLS handshake immediately after the Contact
 *	Header exchange, active entity as client.  Then network-level
 *	authentication (4.4.4.2) per policy.  Returns 0 on success; on
 *	a handshake failure the TCP connection is simply closed
 *	(-1); on an authentication failure SESS_TERM (Contact Failure)
 *	is sent within TLS first (-1).					*/

static int	startTls(Session *s)
{
	char	dns[MAX_CL_DUCT_NAME_LEN + 1];
	char	addr[INET6_ADDRSTRLEN];
	char	why[300];
	char	certId[256];
	int	flags;
	int	waited = 0;
	int	r;
	int	err;
	int	auth;
	time_t	start = time(NULL);

	resolvedDnsName(s, dns, sizeof dns);
	if (peerAddress(s->sock, addr, sizeof addr) < 0) addr[0] = '\0';

	/*	From here on the socket is non-blocking; all waiting
	 *	is done in poll() (see tlsCall).			*/

	flags = fcntl(s->sock, F_GETFL, 0);
	if (flags < 0 || fcntl(s->sock, F_SETFL, flags | O_NONBLOCK) < 0)
	{
		return -1;
	}

	s->ssl = tcp4tls_new(gTlsCtx, s->sock, s->active,
			dns[0] ? dns : NULL);
	if (s->ssl == NULL)
	{
		note("[?] tcp4cli can't create TLS connection for %s",
				s->remote);
		return -1;
	}

	for (;;)
	{
		pthread_mutex_lock(&s->sslMutex);
		ERR_clear_error();
		errno = 0;
		r = SSL_do_handshake(s->ssl);
		err = (r == 1) ? SSL_ERROR_NONE : SSL_get_error(s->ssl, r);
		if (err != SSL_ERROR_NONE && err != SSL_ERROR_WANT_READ
		&& err != SSL_ERROR_WANT_WRITE)
		{
			tcp4tls_last_error(s->ssl, why, sizeof why);
		}

		pthread_mutex_unlock(&s->sslMutex);
		if (r == 1) break;
		if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
		{
			note("[?] tcp4cli TLS handshake with %s failed: %s",
					s->remote, why);
			return -1;
		}

		waited = (int) (time(NULL) - start);
		if (!gRunning || s->cancelled || waited >= TCP4_CONTACT_TIMEOUT
		|| tlsWait(s, err) < 0)
		{
			note("[?] tcp4cli TLS handshake with %s %s.", s->remote,
				waited >= TCP4_CONTACT_TIMEOUT ? "timed out"
				: "abandoned");
			return -1;
		}
	}

	s->tls = 1;
	s->peerCert = tcp4tls_peer_cert(s->ssl);
	tcp4tls_cert_node_id(s->peerCert, certId, sizeof certId);
	note("[i] tcp4cli TLS with %s: %s, %s, peer certificate %s%s",
		s->remote, SSL_get_version(s->ssl),
		SSL_get_cipher_name(s->ssl),
		s->peerCert ? "for " : "not supplied",
		s->peerCert ? (certId[0] ? certId : "<no NODE-ID>") : "");
	if (gNetIdPolicy == POLICY_OFF) return 0;
	auth = tcp4tls_auth_network(s->peerCert, dns[0] ? dns : NULL,
			addr[0] ? addr : NULL);
	if (auth == TCP4TLS_AUTH_SUCCESS
	|| (auth == TCP4TLS_AUTH_ABSENT && gNetIdPolicy != POLICY_REQUIRE))
	{
		DEBUG("[i] tcp4cli %s network-level authentication: %s",
				s->remote, tcp4tls_auth_name(auth));
		return 0;
	}

	note("[?] tcp4cli %s network-level authentication (%s%s%s): %s.",
		s->remote, dns[0] ? dns : "", dns[0] && addr[0] ? ", " : "",
		addr, tcp4tls_auth_name(auth));
	oK(sendTerm(s, 0, TCP4CL_TERM_CONTACT_FAILURE, 1));
	return -1;
}

/*	RFC 9174 4.4.4.3: NODE-ID authentication of the peer's
 *	SESS_INIT Node ID.  Returns 0 if policy accepts the result.	*/

static int	authenticateNodeId(Session *s, const char *nodeId)
{
	int	auth;

	if (!s->tls || gNodeIdPolicy == POLICY_OFF) return 0;
	auth = tcp4tls_auth_node_id(s->peerCert, nodeId);
	if (auth == TCP4TLS_AUTH_SUCCESS)
	{
		s->nodeAuthenticated = 1;
		DEBUG("[i] tcp4cli %s authenticated as %s", s->remote, nodeId);
		return 0;
	}

	if (auth == TCP4TLS_AUTH_ABSENT && gNodeIdPolicy == POLICY_OPTIONAL)
	{
		note("[i] tcp4cli %s: Node ID %s not authenticated (no \
NODE-ID in certificate).", s->remote, nodeId[0] ? nodeId : "<none>");
		return 0;
	}

	note("[?] tcp4cli %s: NODE-ID authentication of %s: %s.", s->remote,
			nodeId[0] ? nodeId : "<none>", tcp4tls_auth_name(auth));
	return -1;
}

/*	Sends the TLS closure alert (RFC 9174 4.4, figure 17) after a
 *	SESS_TERM we sent, unless a writer is busy.  Never blocks.	*/

static void	closeTls(Session *s)
{
	if (s->ssl == NULL || s->sock < 0) return;
	if (pthread_mutex_trylock(&s->sockMutex) != 0) return;
	if (s->sentTerm && !s->tlsDead)
	{
		pthread_mutex_lock(&s->sslMutex);
		oK(SSL_shutdown(s->ssl));
		ERR_clear_error();
		pthread_mutex_unlock(&s->sslMutex);
	}

	pthread_mutex_unlock(&s->sockMutex);
}

#endif	/*	TCP4CL_TLS					*/

static int	connectTo(Session *s)
{
	char		host[MAX_CL_DUCT_NAME_LEN + 1];
	char		portStr[8];
	unsigned short	port;
	struct addrinfo	hints;
	struct addrinfo	*res;
	struct addrinfo	*ai;
	int		sock = -1;
	int		flags;
	int		err;
	socklen_t	errLen;
	struct pollfd	pfd;

	if (parseHostPort(s->target, host, sizeof host, &port) < 0)
	{
		note("[?] tcp4cli bad outduct name: %s", s->target);
		return -1;
	}

	snprintf(portStr, sizeof portStr, "%u", port);
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, portStr, &hints, &res) != 0)
	{
		DEBUG("[?] tcp4cli can't resolve %s", s->target);
		return -1;
	}

	for (ai = res; ai; ai = ai->ai_next)
	{
		sock = socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
		if (sock < 0) continue;
		flags = fcntl(sock, F_GETFL, 0);
		fcntl(sock, F_SETFL, flags | O_NONBLOCK);
		if (connect(sock, ai->ai_addr, ai->ai_addrlen) == 0)
		{
			fcntl(sock, F_SETFL, flags);
			break;
		}

		if (errno == EINPROGRESS)
		{
			int	ready = 0;
			int	waited;

			/*	Wait in 1 s slices so shutdown/cancel
			 *	is never held up by a slow connect.	*/

			pfd.fd = sock;
			pfd.events = POLLOUT;
			for (waited = 0; waited < TCP4_CONNECT_TIMEOUT
				&& gRunning && !s->cancelled; waited++)
			{
				ready = poll(&pfd, 1, 1000);
				if (ready != 0) break;
			}

			if (ready == 1)
			{
				errLen = sizeof err;
				getsockopt(sock, SOL_SOCKET, SO_ERROR, &err,
						&errLen);
				if (err == 0)
				{
					fcntl(sock, F_SETFL, flags);
					break;
				}
			}
		}

		close(sock);
		sock = -1;
	}

	if (sock >= 0)
	{
		describePeer(ai->ai_addr, s->remote, sizeof s->remote);
	}

	freeaddrinfo(res);
	if (sock < 0) return -1;
	tuneSocket(sock);
	s->sock = sock;
	return 0;
}

/*	Receives and parses SESS_INIT.  Returns 1 on success, 0 if
 *	the peer terminated instead, -1 on failure.			*/

static int	recvSessInit(Session *s, Tcp4SessInit *si, uint8_t *scratch)
{
	uint8_t		fixed[TCP4CL_SESS_INIT_FIXED_LEN];
	uint8_t		tail[2];
	uint8_t		extLenBuf[4];
	uint16_t	idLen;
	uint32_t	extLen;
	uint16_t	keep;

	memset(si, 0, sizeof *si);
	if (recvAll(s, fixed, 1) < 1) return -1;
	if (fixed[0] == TCP4CL_SESS_TERM)
	{
		if (recvAll(s, tail, 2) == 1)
		{
			note("[?] tcp4cli %s terminated session during \
negotiation: %s", s->remote, tcp4cl_term_reason_name(tail[1]));
		}

		return 0;
	}

	if (fixed[0] != TCP4CL_SESS_INIT)
	{
		note("[?] tcp4cli expected SESS_INIT from %s, got %s (0x%02x)",
			s->remote, tcp4cl_msg_name(fixed[0]), fixed[0]);
		return -1;
	}

	if (recvAll(s, fixed + 1, sizeof fixed - 1) < 1) return -1;
	keep = tcp4cl_get_u16(fixed + 1);
	si->keepalive = keep;
	si->segmentMru = tcp4cl_get_u64(fixed + 3);
	si->transferMru = tcp4cl_get_u64(fixed + 11);
	idLen = tcp4cl_get_u16(fixed + 19);
	if (idLen >= sizeof si->nodeId)
	{
		si->nodeIdTruncated = 1;
		if (recvAll(s, si->nodeId, sizeof si->nodeId - 1) < 1
		|| skipAll(s, idLen - (sizeof si->nodeId - 1),
				scratch) < 1)
		{
			return -1;
		}

		si->nodeId[sizeof si->nodeId - 1] = '\0';
	}
	else
	{
		if (idLen > 0 && recvAll(s, si->nodeId, idLen) < 1)
		{
			return -1;
		}

		si->nodeId[idLen] = '\0';
	}

	if (recvAll(s, extLenBuf, 4) < 1) return -1;
	extLen = tcp4cl_get_u32(extLenBuf);
	if (extLen > TCP4_MAX_EXT_LEN)
	{
		note("[?] tcp4cli SESS_INIT extensions too long from %s",
				s->remote);
		return -1;
	}

	if (extLen > 0)
	{
		if (recvAll(s, scratch, extLen) < 1) return -1;
		if (tcp4cl_parse_sess_exts(scratch, extLen, si) < 0)
		{
			note("[?] tcp4cli malformed SESS_INIT extensions \
from %s", s->remote);
			return -1;
		}
	}

	return 1;
}

static int	peerIsPlannedNode(Session *s);

/*	Performs the contact header exchange and session parameter
 *	negotiation (RFC 9174 sections 4.2-4.7).  Returns 0 on
 *	success, -1 on failure (session must be closed).		*/

static int	negotiate(Session *s, uint8_t *scratch)
{
	uint8_t		ours[TCP4CL_CONTACT_HDR_LEN];
	uint8_t		theirs[TCP4CL_CONTACT_HDR_LEN];
	uint8_t		init[TCP4CL_SESS_INIT_FIXED_LEN + 64 + 4];
	int		initLen;
	int		check;
	Tcp4SessInit	si;
	int		r;

	int		canTls = 0;

#ifdef TCP4CL_TLS
	canTls = (gTlsCtx != NULL);
#endif
	setRecvTimeout(s, TCP4_CONTACT_TIMEOUT);
	tcp4cl_encode_contact(ours, canTls);
	if (s->active)
	{
		/*	Active entity SHALL send its header first.	*/

		if (sendMsg(s, ours, sizeof ours) < 0) return -1;
	}

	if (recvAll(s, theirs, sizeof theirs) < 1)
	{
		note("[?] tcp4cli no contact header from %s", s->remote);
		return -1;
	}

	check = tcp4cl_check_contact(theirs);
	if (check < 0)
	{
		note("[?] tcp4cli %s is not a TCPCL peer (bad magic).",
				s->remote);
		return -1;
	}

	if (check == 0)
	{
		note("[?] tcp4cli %s speaks TCPCL version %d, not 4.",
				s->remote, theirs[4]);
		if (!s->active)
		{
			/*	RFC 9174 4.3: send our header, then
			 *	terminate with "Version mismatch".	*/

			oK(sendMsg(s, ours, sizeof ours));
			oK(sendTerm(s, 0, TCP4CL_TERM_VERSION_MISMATCH, 1));
		}

		return -1;
	}

	if (!s->active)
	{
		if (sendMsg(s, ours, sizeof ours) < 0) return -1;
	}

	/*	RFC 9174 4.3: Enable TLS is the AND of both CAN_TLS
	 *	flags; if policy finds the result unacceptable the
	 *	session is terminated with "Contact Failure".		*/

	if (!(canTls && (theirs[5] & TCP4CL_CONTACT_CAN_TLS)))
	{
		if (gTlsRequire)
		{
			note("[?] tcp4cli %s %s TLS, which our policy \
requires.", s->remote, canTls ? "does not offer" : "cannot use");
			oK(sendTerm(s, 0, TCP4CL_TERM_CONTACT_FAILURE, 1));
			return -1;
		}

		if (canTls)
		{
			note("[i] tcp4cli %s does not offer TLS; session is \
NOT secured.", s->remote);
		}
	}
#ifdef TCP4CL_TLS
	else if (startTls(s) < 0)
	{
		return -1;
	}
#endif

	initLen = tcp4cl_encode_sess_init(init, sizeof init, gKeepalive,
			gSegmentMru, gTransferMru, gNodeId);
	if (initLen < 0 || sendMsg(s, init, initLen) < 0) return -1;
	r = recvSessInit(s, &si, scratch);
	if (r < 1) return -1;

#ifdef TCP4CL_TLS
	/*	RFC 9174 4.4.4.3: before session parameter negotiation.	*/

	if (authenticateNodeId(s, si.nodeIdTruncated ? "" : si.nodeId) < 0)
	{
		oK(sendTerm(s, 0, TCP4CL_TERM_CONTACT_FAILURE, 1));
		return -1;
	}
#endif
	istrcpy(s->peerNodeId, si.nodeIdTruncated ? "" : si.nodeId,
			sizeof s->peerNodeId);
	if (s->nodeAuthenticated && s->active && !peerIsPlannedNode(s))
	{
		/*	The peer has proven it is some other node: it
		 *	must not receive this plan's bundles.  (Without
		 *	authentication bindSession() only warns.)	*/

		note("[?] tcp4cli %s authenticated as %s, which is not the \
node its egress plan is for; ending session.", s->remote, s->peerNodeId);
		oK(sendTerm(s, 0, TCP4CL_TERM_CONTACT_FAILURE, 1));
		return -1;
	}
	if (si.unknownCriticalExt)
	{
		note("[?] tcp4cli %s sent an unknown critical session \
extension.", s->remote);
		oK(sendTerm(s, 0, TCP4CL_TERM_CONTACT_FAILURE, 1));
		return -1;
	}

	if (si.segmentMru == 0 || si.transferMru == 0)
	{
		note("[?] tcp4cli %s advertised an unusable MRU.", s->remote);
		oK(sendTerm(s, 0, TCP4CL_TERM_CONTACT_FAILURE, 1));
		return -1;
	}

	s->keepalive = si.keepalive < gKeepalive ? si.keepalive : gKeepalive;
	s->peerSegMru = si.segmentMru;
	s->peerXferMru = si.transferMru;
	setRecvTimeout(s, 0);
	note("[i] tcp4cli session %s %s (node %s%s): keepalive %us, peer \
segment MRU %llu, transfer MRU %llu", s->active ? "to" : "from",
		s->remote, s->peerNodeId[0] ? s->peerNodeId : "<none>",
		s->tls ? ", TLS" : "",
		s->keepalive, (unsigned long long) s->peerSegMru,
		(unsigned long long) s->peerXferMru);
	return 0;
}

/*	Derives ION egress plan name from a peer Node ID.		*/

static int	planEidFor(const char *nodeId, char *buf, size_t len)
{
	char	canon[MAX_EID_LEN];
	size_t	n;

	/*	"IPN:0.5.0" and "ipn:5.0" are the same node: use one
	 *	plan name for both.					*/

	if (tcp4cl_node_id_canonical(nodeId, canon, sizeof canon) == 0)
	{
		nodeId = canon;
	}

	n = strlen(nodeId);
	if (n == 0 || n + 3 > len) return -1;
	if (strncmp(nodeId, "ipn:", 4) == 0)
	{
		snprintf(buf, len, "%s", nodeId);
		return 0;
	}

	if (strncmp(nodeId, "dtn:", 4) == 0)
	{
		/*	dtn-scheme plans need a terminating wild-card
		 *	demux to match any destination at that node.	*/

		snprintf(buf, len, "%s", nodeId);
		if (nodeId[n - 1] == '*') return 0;
		istrcat(buf, nodeId[n - 1] == '/' ? "*" : "/*", len);
		return 0;
	}

	return -1;
}

/*	For a session we initiated: 1 unless the peer's Node ID names
 *	a node other than the one its link's egress plan is for (0).	*/

static int	peerIsPlannedNode(Session *s)
{
	char	want[MAX_EID_LEN];
	char	got[MAX_EID_LEN];

	pthread_mutex_lock(&gLock);
	istrcpy(want, s->link ? s->link->planEid : "", sizeof want);
	pthread_mutex_unlock(&gLock);
	if (want[0] == '\0' || s->peerNodeId[0] == '\0') return 1;
	if (tcp4cl_node_id_equal(s->peerNodeId, want)) return 1;
	return planEidFor(s->peerNodeId, got, sizeof got) == 0
			&& strcmp(got, want) == 0;
}

static Link	*findLinkByDuct(const char *ductName)
{
	Link	*l;

	for (l = gLinks; l; l = l->next)
	{
		if (strcmp(l->ductName, ductName) == 0) return l;
	}

	return NULL;
}

/*	Creates an automatic outduct for an accepted session and
 *	attaches it to the egress plan for planEid (creating the
 *	plan if necessary).  Caller holds gLock.			*/

static Link	*createAutoLink(const char *planEid)
{
	VPlan		*vplan;
	PsmAddress	vplanElt;
	VOutduct	*vduct;
	PsmAddress	vductElt;
	Link		*link;
	char		ductName[32];
	char		eid[MAX_EID_LEN];
	int		r;

	snprintf(eid, sizeof eid, "%s", planEid);
	findPlan(eid, &vplan, &vplanElt);
	if (vplanElt == 0)
	{
		r = addPlan(eid, ION_DEFAULT_XMIT_RATE);
		if (r < 1 || bpStartPlan(eid) < 0)
		{
			note("[?] tcp4cli can't add egress plan for %s", eid);
			return NULL;
		}

		note("[i] tcp4cli added egress plan for %s", eid);
	}

	isprintf(ductName, sizeof ductName, "#:%u", ++gAutoDuctCounter);
	if (addOutduct(gProto, ductName, "", 0) < 1)
	{
		putErrmsg("tcp4cli can't add automatic outduct.", ductName);
		return NULL;
	}

	findOutduct(gProto, ductName, &vduct, &vductElt);
	if (vductElt == 0 || attachPlanDuct(eid, vduct->outductElt) < 0)
	{
		putErrmsg("tcp4cli can't attach automatic outduct.", eid);
		oK(removeOutduct(gProto, ductName));
		return NULL;
	}

	link = (Link *) calloc(1, sizeof(Link));
	if (link == NULL)
	{
		oK(removeOutduct(gProto, ductName));
		return NULL;
	}

	istrcpy(link->ductName, ductName, sizeof link->ductName);
	istrcpy(link->planEid, eid, sizeof link->planEid);
	link->isAuto = 1;
	link->vduct = vduct;
	link->next = gLinks;
	gLinks = link;
	return link;
}

static int	rescanPlans(void);

/*	A session that can still carry new transfers (or soon will).	*/

static int	isLive(Session *s)
{
	return s && (s->state == S_OPEN || s->state == S_HANDSHAKE);
}

/*	Finds a link to planEid whose accepted-session slot is free or
 *	held by a session that is ending/closed.  Configured links are
 *	preferred: ION's bpclm always uses the FIRST duct of a plan, so
 *	adding another duct behind an existing one would strand bundles
 *	on the first.  Caller holds gLock.				*/

static Link	*findBindableLink(const char *planEid)
{
	Link	*link;
	int	pass;

	for (pass = 0; pass < 2; pass++)
	{
		for (link = gLinks; link; link = link->next)
		{
			if (link->isAuto != pass) continue;
			if (!link->isAuto && !link->referenced) continue;
			if (strcmp(link->planEid, planEid) != 0) continue;
			if (!isLive(link->chance)) return link;
		}
	}

	return NULL;
}

/*	Binds an established session to a link so that bundles for
 *	the peer can flow over it.  Caller holds gLock.		*/

static void	bindSession(Session *s)
{
	char	planEid[MAX_EID_LEN];
	Link	*link;

	if (s->active)		/*	Already bound to its link.	*/
	{
		if (s->link && s->peerNodeId[0] && s->link->planEid[0]
		&& planEidFor(s->peerNodeId, planEid, sizeof planEid) == 0
		&& strcmp(planEid, s->link->planEid) != 0)
		{
			note("[?] tcp4cli %s expected node %s, peer says %s",
				s->link->ductName, s->link->planEid,
				s->peerNodeId);
		}

		return;
	}

	if (planEidFor(s->peerNodeId, planEid, sizeof planEid) < 0)
	{
		note("[i] tcp4cli session from %s has no usable Node ID; \
it will carry inbound bundles only.", s->remote);
		return;
	}

	/*	When NODE-ID authentication is required, an accepted
	 *	session whose Node ID is unauthenticated (plaintext,
	 *	TCP4CL_TLS_REQUIRE=0) must not receive any node's
	 *	bundles: it could be claiming to be anyone.		*/

	if (tlsConfigured() && gNodeIdPolicy == POLICY_REQUIRE
	&& !s->nodeAuthenticated)
	{
		note("[?] tcp4cli session from %s claims node %s without \
authentication; it will carry inbound bundles only.", s->remote,
				s->peerNodeId);
		return;
	}

	/*	Reuse an existing link to this node if possible.  The
	 *	plans may have changed since the last periodic scan
	 *	(e.g., ipnadmin runs after bpadmin starts us), so scan
	 *	again before resorting to a new automatic outduct.	*/

	link = findBindableLink(planEid);
	if (link == NULL)
	{
		oK(rescanPlans());
		link = findBindableLink(planEid);
	}

	if (link)
	{
		/*	The previous (ending/closed) session loses its
		 *	link so that it never touches it again: the link
		 *	may be retired before that session is reaped.	*/

		if (link->chance) link->chance->link = NULL;
		link->chance = s;
		s->link = link;
		note("[i] tcp4cli session from %s serves outduct %s",
				sessTag(s), link->ductName);
		return;
	}

	link = createAutoLink(planEid);
	if (link == NULL)
	{
		note("[?] tcp4cli session from %s will carry inbound \
bundles only.", sessTag(s));
		return;
	}

	link->chance = s;
	s->link = link;
	note("[i] tcp4cli session from %s serves new outduct %s for %s",
			sessTag(s), link->ductName, planEid);
}

/*	*	*	Inbound message handling	*	*	*/

static int	sendRefuse(Session *s, uint8_t reason, uint64_t id)
{
	uint8_t	msg[TCP4CL_XFER_REFUSE_LEN];

	DEBUG("[i] tcp4cli refusing transfer %llu from %s: %s",
			(unsigned long long) id, sessTag(s),
			tcp4cl_refuse_reason_name(reason));
	tcp4cl_encode_xfer_refuse(msg, reason, id);
	return queueCtl(s, msg, sizeof msg);
}

/*	Refuses transfer id and arranges for the rest of its segments
 *	to be discarded (and refused, RFC 9174 5.2.4).			*/

static int	refuseXfer(Session *s, uint8_t reason, uint64_t id)
{
	note("[i] tcp4cli refusing transfer %llu from %s: %s",
			(unsigned long long) id, sessTag(s),
			tcp4cl_refuse_reason_name(reason));
	s->discardActive = 1;
	s->discardId = id;
	s->discardReason = reason;
	return sendRefuse(s, reason, id);
}

/*	Returns 1 to continue, 0 on EOF, -1 on failure.		*/

static int	handleSegment(Session *s, AcqWorkArea *work, uint8_t *buf)
{
	uint8_t		fixed[TCP4CL_XFER_SEG_FIXED_LEN - 1];
	uint8_t		lenBuf[8];
	uint8_t		ack[TCP4CL_XFER_ACK_LEN];
	uint8_t		flags;
	uint64_t	id;
	uint64_t	dataLen;
	uint64_t	remaining;
	uint64_t	declaredLen = 0;
	uint32_t	extLen;
	int		unknownCrit = 0;
	int		extBad = 0;
	int		accept = 0;
	int		refuse = -1;
	size_t		chunk;
	int		r;

	if ((r = recvAll(s, fixed, sizeof fixed)) < 1) return r;
	flags = fixed[0];
	id = tcp4cl_get_u64(fixed + 1);
	if (flags & TCP4CL_SEG_START)
	{
		if ((r = recvAll(s, lenBuf, 4)) < 1) return r;
		extLen = tcp4cl_get_u32(lenBuf);
		if (extLen > TCP4_MAX_EXT_LEN)
		{
			note("[?] tcp4cli oversized transfer extensions from \
%s", sessTag(s));
			return -1;
		}

		if (extLen > 0)
		{
			if ((r = recvAll(s, buf, extLen)) < 1) return r;
			if (tcp4cl_parse_xfer_exts(buf, extLen, &declaredLen,
					&unknownCrit) < 0)
			{
				extBad = 1;
			}
		}
	}

	if ((r = recvAll(s, lenBuf, 8)) < 1) return r;
	dataLen = tcp4cl_get_u64(lenBuf);
	if (dataLen > gSegmentMru)
	{
		DEBUG("[?] tcp4cli segment of %llu exceeds our Segment MRU",
				(unsigned long long) dataLen);
	}

	/*	Decide what to do with this segment.			*/

	if (flags & TCP4CL_SEG_START)
	{
		if (s->inXferActive)
		{
			note("[?] tcp4cli transfer %llu from %s abandoned \
without END.", (unsigned long long) s->inXferId, sessTag(s));
			bpCancelAcq(work);
			s->inXferActive = 0;
		}

		s->discardActive = 0;
		if (s->state != S_OPEN)
		{
			refuse = TCP4CL_REFUSE_SESS_TERMINATING;
		}
		else if (extBad || unknownCrit)
		{
			refuse = TCP4CL_REFUSE_EXT_FAILURE;
		}
		else if (declaredLen > gTransferMru)
		{
			refuse = TCP4CL_REFUSE_NOT_ACCEPTABLE;
		}
		else if (bpBeginAcq(work, 0, NULL) < 0)
		{
			putErrmsg("tcp4cli can't begin acquisition.", NULL);
			return -1;
		}
		else
		{
			s->inXferActive = 1;
			s->inXferId = id;
			s->inXferRecvd = 0;
			accept = 1;
		}

		if (refuse >= 0
		&& refuseXfer(s, (uint8_t) refuse, id) < 0) return -1;
	}
	else if (s->inXferActive && id == s->inXferId)
	{
		accept = 1;
	}
	else if (s->discardActive && id == s->discardId)
	{
		/*	Later segment of a refused transfer: these
		 *	SHALL also be refused (RFC 9174 5.2.4).		*/

		if (sendRefuse(s, s->discardReason, id) < 0) return -1;
	}
	else
	{
		note("[?] tcp4cli unexpected segment for transfer %llu from \
%s", (unsigned long long) id, sessTag(s));
		if (refuseXfer(s, TCP4CL_REFUSE_UNKNOWN, id) < 0) return -1;
	}

	/*	Consume the data.					*/

	remaining = dataLen;
	while (remaining > 0)
	{
		chunk = remaining > TCP4_BUFSZ ? TCP4_BUFSZ : remaining;
		if ((r = recvAll(s, buf, chunk)) < 1) return r;
		s->lastRecv = time(NULL);	/*	Data is arriving.	*/
		remaining -= chunk;
		if (!accept) continue;
		s->inXferRecvd += chunk;
		if (s->inXferRecvd > gTransferMru)
		{
			bpCancelAcq(work);
			s->inXferActive = 0;
			accept = 0;
			if (refuseXfer(s, TCP4CL_REFUSE_NOT_ACCEPTABLE, id) < 0)
			{
				return -1;
			}

			continue;
		}

		/*	May block while ION's ZCO space is exhausted;
		 *	that is not peer idleness.			*/

		s->busy = 1;
		r = bpContinueAcq(work, (char *) buf, (int) chunk,
				&s->attendant, 0);
		s->busy = 0;
		s->lastRecv = time(NULL);
		if (r < 0)
		{
			putErrmsg("tcp4cli can't continue acquisition.", NULL);
			return -1;
		}
	}

	if (!accept)
	{
		if (flags & TCP4CL_SEG_END) s->discardActive = 0;
		return 1;
	}

	if (flags & TCP4CL_SEG_END)
	{
		s->inXferActive = 0;
		if (s->inXferRecvd == 0)
		{
			/*	A zero-length transfer is not a bundle.	*/

			bpCancelAcq(work);
			return refuseXfer(s, TCP4CL_REFUSE_NOT_ACCEPTABLE, id)
					< 0 ? -1 : 1;
		}

		s->busy = 1;
		r = bpEndAcq(work);
		s->busy = 0;
		s->lastRecv = time(NULL);
		if (r < 0)
		{
			putErrmsg("tcp4cli can't end acquisition.", NULL);
			return -1;
		}

		DEBUG("[i] tcp4cli received transfer %llu (%llu octets) from \
%s", (unsigned long long) id, (unsigned long long) s->inXferRecvd,
			sessTag(s));
	}

	/*	RFC 9174 5.2.3: acknowledge each segment once fully
	 *	processed, mirroring its flags, with the cumulative
	 *	length received so far.					*/

	tcp4cl_encode_xfer_ack(ack, flags, id, s->inXferRecvd);
	if (queueCtl(s, ack, sizeof ack) < 0) return -1;
	return 1;
}

/*	Removes transfer x from the pipeline with the given result.
 *	If the sender is still reading x's ZCO, the report to ION is
 *	deferred to the sender (ION destroys the ZCO on report).
 *	Caller holds plMutex.  Returns 1 if the caller must report.	*/

static int	settleXfer(Session *s, OutXfer *x, OutXfer *prev, int success)
{
	unlinkXfer(s, x, prev);
	if (x->sending)
	{
		x->pending = success;
		return 0;
	}

	free(x);
	return 1;
}

static int	handleAck(Session *s)
{
	uint8_t		body[TCP4CL_XFER_ACK_LEN - 1];
	uint8_t		flags;
	uint64_t	id;
	uint64_t	acked;
	OutXfer		*x;
	OutXfer		*prev = NULL;
	SdrObject		zco = 0;
	int		report = 0;
	int		r;

	if ((r = recvAll(s, body, sizeof body)) < 1) return r;
	flags = body[0];
	id = tcp4cl_get_u64(body + 1);
	acked = tcp4cl_get_u64(body + 9);
	pthread_mutex_lock(&s->plMutex);
	x = findXfer(s, id, &prev);
	if (x == NULL)
	{
		pthread_mutex_unlock(&s->plMutex);
		DEBUG("[?] tcp4cli XFER_ACK for unknown transfer %llu",
				(unsigned long long) id);
		return 1;
	}

	if (acked > x->acked) x->acked = acked;
	if ((flags & TCP4CL_SEG_END) && x->acked >= x->length)
	{
		zco = x->zco;
		report = settleXfer(s, x, prev, 1);
	}

	pthread_mutex_unlock(&s->plMutex);
	if (zco)
	{
		DEBUG("[i] tcp4cli transfer %llu acknowledged by %s",
				(unsigned long long) id, sessTag(s));
	}

	if (report) reportXmit(zco, 1, sessTag(s));
	return 1;
}

static int	handleRefuse(Session *s)
{
	uint8_t		body[TCP4CL_XFER_REFUSE_LEN - 1];
	uint8_t		reason;
	uint64_t	id;
	OutXfer		*x;
	OutXfer		*prev = NULL;
	SdrObject		zco = 0;
	int		success;
	int		report = 0;
	int		r;

	if ((r = recvAll(s, body, sizeof body)) < 1) return r;
	reason = body[0];
	id = tcp4cl_get_u64(body + 1);

	/*	"Completed" means the peer already has the bundle, so
	 *	treat it as delivered; otherwise ION re-forwards it.	*/

	success = (reason == TCP4CL_REFUSE_COMPLETED);
	pthread_mutex_lock(&s->plMutex);
	x = findXfer(s, id, &prev);
	if (x)
	{
		x->refused = 1;
		zco = x->zco;
		report = settleXfer(s, x, prev, success);
	}

	pthread_mutex_unlock(&s->plMutex);
	if (zco)
	{
		note("[i] tcp4cli %s refused transfer %llu: %s", sessTag(s),
			(unsigned long long) id,
			tcp4cl_refuse_reason_name(reason));
	}

	if (report) reportXmit(zco, success, sessTag(s));
	return 1;
}

static int	handleTerm(Session *s)
{
	uint8_t	body[2];
	int	r;

	if ((r = recvAll(s, body, 2)) < 1) return r;
	s->recvTerm = 1;
	note("[i] tcp4cli received SESS_TERM%s (%s) from %s",
			(body[0] & TCP4CL_TERM_REPLY) ? " reply" : "",
			tcp4cl_term_reason_name(body[1]), sessTag(s));
	if (!s->sentTerm)
	{
		oK(sendTerm(s, TCP4CL_TERM_REPLY, body[1], 1));
	}

	if (s->state == S_OPEN) setState(s, S_ENDING);
	return 1;
}

static int	handleReject(Session *s)
{
	uint8_t	body[2];
	int	r;

	if ((r = recvAll(s, body, 2)) < 1) return r;
	note("[?] tcp4cli %s rejected our %s message (reason %u).",
			sessTag(s), tcp4cl_msg_name(body[1]), body[0]);
	return 1;
}

static void	rejectAndEnd(Session *s, uint8_t type, uint8_t reason)
{
	uint8_t	msg[TCP4CL_MSG_REJECT_LEN];

	note("[?] tcp4cli %s message 0x%02x from %s; ending session.",
		reason == TCP4CL_REJECT_UNKNOWN_TYPE ? "unknown" : "unexpected",
		type, sessTag(s));
	tcp4cl_encode_msg_reject(msg, reason, type);
	oK(sendMsg(s, msg, sizeof msg));

	/*	We cannot know how long the offending message is, so
	 *	the stream cannot be resynchronized.			*/

	oK(sendTerm(s, 0, TCP4CL_TERM_UNKNOWN, 1));
}

static void	messageLoop(Session *s, AcqWorkArea *work, uint8_t *buf)
{
	uint8_t	type;
	int	r;

	while (gRunning)
	{
		r = recvAll(s, &type, 1);
		if (r < 1) break;
		s->lastRecv = time(NULL);
		switch (type)
		{
		case TCP4CL_XFER_SEGMENT:
			r = handleSegment(s, work, buf);
			break;

		case TCP4CL_XFER_ACK:
			r = handleAck(s);
			break;

		case TCP4CL_XFER_REFUSE:
			r = handleRefuse(s);
			break;

		case TCP4CL_KEEPALIVE:
			r = 1;
			break;

		case TCP4CL_SESS_TERM:
			r = handleTerm(s);
			break;

		case TCP4CL_MSG_REJECT:
			r = handleReject(s);
			break;

		case TCP4CL_SESS_INIT:
			rejectAndEnd(s, type, TCP4CL_REJECT_UNEXPECTED);
			r = 0;
			break;

		default:
			rejectAndEnd(s, type, TCP4CL_REJECT_UNKNOWN_TYPE);
			r = 0;
		}

		if (r < 1) break;
		s->lastRecv = time(NULL);
	}
}

/*	One receiver thread per session: connects (if active),
 *	negotiates, then runs the message loop until the session
 *	ends.  Never frees the session; the clock reaps it.		*/

static void	*receiverMain(void *parm)
{
	Session		*s = (Session *) parm;
	AcqWorkArea	*work = NULL;
	uint8_t		*buf;
	Link		*link;

	buf = (uint8_t *) malloc(TCP4_BUFSZ);
	if (buf == NULL)
	{
		putErrmsg("tcp4cli can't allocate receive buffer.", NULL);
		goto done;
	}

	if (s->active && connectTo(s) < 0)
	{
		DEBUG("[?] tcp4cli can't connect to %s", s->target);
		goto done;
	}

	if (negotiate(s, buf) < 0)
	{
		goto done;
	}

	work = bpGetAcqArea(gInduct);
	if (work == NULL)
	{
		putErrmsg("tcp4cli can't get acquisition work area.", NULL);
		oK(sendTerm(s, 0, TCP4CL_TERM_RESOURCE_EXHAUSTION, 1));
		goto done;
	}

	if (ionStartAttendant(&s->attendant) < 0)
	{
		putErrmsg("tcp4cli can't start reception attendant.", NULL);
		oK(sendTerm(s, 0, TCP4CL_TERM_RESOURCE_EXHAUSTION, 1));
		goto done;
	}

	s->hasAttendant = 1;
	pthread_mutex_lock(&gLock);
	if (s->cancelled || s->state != S_HANDSHAKE || !gRunning)
	{
		/*	Told to end while negotiating: never open.	*/

		pthread_mutex_unlock(&gLock);
		oK(sendTerm(s, 0, TCP4CL_TERM_UNKNOWN, 1));
		goto done;
	}

	bindSession(s);
	s->wasOpen = 1;
	setState(s, S_OPEN);
	link = s->link;
	if (link)
	{
		if (s->active) link->backoff = 1;
		startSender(link);
	}

	pthread_mutex_unlock(&gLock);
	messageLoop(s, work, buf);

done:
	if (s->inXferActive && work)
	{
		bpCancelAcq(work);
		s->inXferActive = 0;
	}

	if (work) bpReleaseAcqArea(work);
	if (s->wasOpen)
	{
		note("[i] tcp4cli session %s %s ended.",
				s->active ? "to" : "from", sessTag(s));
	}

	pthread_mutex_lock(&gLock);
	setState(s, S_CLOSED);
	pthread_mutex_unlock(&gLock);
#ifdef TCP4CL_TLS
	closeTls(s);
#endif
	abortSocket(s);
	if (buf) free(buf);
	s->receiverDone = 1;
	return NULL;
}

/*	Caller holds gLock.						*/

static Session	*launchSession(int sock, int active, Link *link)
{
	Session	*s = newSession(sock, active);

	if (s == NULL) return NULL;
	if (link)
	{
		s->link = link;
		istrcpy(s->target, link->ductName, sizeof s->target);
		istrcpy(s->remote, link->ductName, sizeof s->remote);
	}

	if (pthread_begin(&s->receiver, NULL, receiverMain, s,
			"tcp4cli_receiver"))
	{
		putSysErrmsg("tcp4cli can't start receiver thread.", NULL);
		s->sock = -1;		/*	Caller closes it.	*/
		freeSession(s);
		return NULL;
	}

	s->hasReceiver = 1;
	s->next = gSessions;
	gSessions = s;
	return s;
}

/*	*	*	Listener thread		*	*	*	*/

static void	*listenerMain(void *parm)
{
	struct sockaddr_storage	peer;
	socklen_t		peerLen;
	int			sock;
	Session			*s;
	char			desc[INET6_ADDRSTRLEN + 8];

	(void) parm;
	while (gRunning)
	{
		peerLen = sizeof peer;
		sock = accept(gListenSock, (struct sockaddr *) &peer, &peerLen);
		if (sock < 0)
		{
			if (errno == EINTR) continue;
			if (!gRunning) break;
			putSysErrmsg("tcp4cli accept() failed", NULL);
			snooze(1);
			continue;
		}

		if (!gRunning)
		{
			close(sock);
			break;
		}

		tuneSocket(sock);
		describePeer((struct sockaddr *) &peer, desc, sizeof desc);
		DEBUG("[i] tcp4cli accepted connection from %s", desc);
		pthread_mutex_lock(&gLock);
		s = launchSession(sock, 0, NULL);
		if (s) istrcpy(s->remote, desc, sizeof s->remote);
		pthread_mutex_unlock(&gLock);
		if (s == NULL) close(sock);
	}

	return NULL;
}

static int	openListener(const char *ductName)
{
	char		host[MAX_CL_DUCT_NAME_LEN + 1];
	char		portStr[8];
	unsigned short	port;
	struct addrinfo	hints;
	struct addrinfo	*res;
	int		sock;
	int		one = 1;

	if (parseHostPort(ductName, host, sizeof host, &port) < 0)
	{
		putErrmsg("tcp4cli: bad induct name.", ductName);
		return -1;
	}

	snprintf(portStr, sizeof portStr, "%u", port);
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_PASSIVE;
	if (getaddrinfo(host, portStr, &hints, &res) != 0)
	{
		putErrmsg("tcp4cli can't resolve induct address.", ductName);
		return -1;
	}

	sock = socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);
	if (sock < 0)
	{
		freeaddrinfo(res);
		putSysErrmsg("tcp4cli can't create listener socket", NULL);
		return -1;
	}

	setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(sock, res->ai_addr, res->ai_addrlen) < 0
	|| listen(sock, SOMAXCONN) < 0)
	{
		freeaddrinfo(res);
		close(sock);
		putSysErrmsg("tcp4cli can't bind/listen", ductName);
		return -1;
	}

	freeaddrinfo(res);
	return sock;
}

/*	*	*	Clock functions		*	*	*	*/

/*	Ensures a Link exists for every outduct of our protocol that
 *	is cited by an egress plan.  Caller holds gLock.		*/

static int	rescanPlans(void)
{
	Sdr		sdr = getIonsdr();
	PsmPartition	wm = getIonwm();
	BpVdb		*vdb = getBpVdb();
	ClProtocol	clp;
	SdrObject		protocolElt;
	SdrObject		protocolObj;
	PsmAddress	vplanElt;
	VPlan		*vplan;
	SdrObject		planObj;
	SdrObject		ductElt;
	SdrObject		outductElt;
	VOutduct	*vduct;
	PsmAddress	vductElt;
	Link		*link;
			OBJ_POINTER(BpPlan, plan);
			OBJ_POINTER(Outduct, outduct);

	for (link = gLinks; link; link = link->next)
	{
		if (!link->isAuto) link->referenced = 0;
	}

	CHKERR(sdr_begin_xn(sdr));
	fetchProtocol(gProto, &clp, &protocolElt);
	if (protocolElt == 0)
	{
		sdr_exit_xn(sdr);
		return 0;
	}

	protocolObj = sdr_list_data(sdr, protocolElt);
	for (vplanElt = sm_list_first(wm, vdb->plans); vplanElt;
			vplanElt = sm_list_next(wm, vplanElt))
	{
		vplan = (VPlan *) psp(wm, sm_list_data(wm, vplanElt));
		planObj = sdr_list_data(sdr, vplan->planElt);
		GET_OBJ_POINTER(sdr, BpPlan, plan, planObj);
		for (ductElt = sdr_list_first(sdr, plan->ducts); ductElt;
				ductElt = sdr_list_next(sdr, ductElt))
		{
			outductElt = sdr_list_data(sdr, ductElt);
			GET_OBJ_POINTER(sdr, Outduct, outduct,
					sdr_list_data(sdr, outductElt));
			if (outduct->protocol != protocolObj
			|| outduct->name[0] == '#')
			{
				continue;
			}

			findOutduct(gProto, outduct->name, &vduct, &vductElt);
			if (vductElt == 0) continue;
			link = findLinkByDuct(outduct->name);
			if (link && link->vduct != vduct)
			{
				/*	Outduct was deleted and re-added
				 *	by an operator: the old volatile
				 *	state is gone.  Not usable until its
				 *	sender (if any) has been retired.	*/

				if (link->hasSender) continue;
				link->vduct = vduct;
			}

			if (link == NULL)
			{
				link = (Link *) calloc(1, sizeof(Link));
				if (link == NULL) continue;
				istrcpy(link->ductName, outduct->name,
						sizeof link->ductName);
				link->vduct = vduct;
				link->backoff = 1;
				link->nextAttempt = 0;
				link->next = gLinks;
				gLinks = link;
				note("[i] tcp4cli will maintain a session for \
outduct %s (plan %s).", link->ductName, vplan->neighborEid);
			}

			istrcpy(link->planEid, vplan->neighborEid,
					sizeof link->planEid);
			link->referenced = 1;
		}
	}

	sdr_exit_xn(sdr);
	return 0;
}

/*	Fails every unsettled outbound transfer of a dead session
 *	back to ION for re-forwarding.					*/

static void	failPipeline(Session *s)
{
	OutXfer	*x;
	OutXfer	*next;
	int	n = 0;

	pthread_mutex_lock(&s->plMutex);
	x = s->plHead;
	s->plHead = s->plTail = NULL;
	s->plCount = 0;
	pthread_mutex_unlock(&s->plMutex);
	for (; x; x = next)
	{
		next = x->next;
		if (!x->settled)
		{
			reportXmit(x->zco, 0, sessTag(s));
			n++;
		}

		free(x);
	}

	if (n > 0)
	{
		note("[i] tcp4cli re-forwarding %d unacknowledged bundle(s) \
from session with %s", n, sessTag(s));
	}
}

static void	destroySession(Session *s)
{
	if (s->hasReceiver) pthread_join(s->receiver, NULL);
	failPipeline(s);
	if (s->hasAttendant) ionStopAttendant(&s->attendant);
	freeSession(s);
}

/*	One pass of periodic housekeeping.  Runs only on the main
 *	thread, which is also the only thread that frees sessions and
 *	links; so pointers collected under gLock stay valid after it
 *	is released, until this function frees them at the end.
 *	No socket is ever written while gLock is held.			*/

#define MAX_DEFERRED	256

static void	tick(int doRescan)
{
	time_t		now = time(NULL);
	Session		*s;
	Session		**sp;
	Link		*link;
	Link		**lp;
	Session		*dead[MAX_DEFERRED];
	Session		*kaList[MAX_DEFERRED];
	Session		*idleList[MAX_DEFERRED];
	Session		*endList[MAX_DEFERRED];
	Session		*flushList[MAX_DEFERRED];
	Session		*closeList[MAX_DEFERRED];
	Link		*stopping[MAX_DEFERRED];
	Link		*doomed[MAX_DEFERRED];
	int		nDead = 0, nKa = 0, nIdle = 0, nEnd = 0, nFlush = 0;
	int		nClose = 0;
	int		nStopping = 0, nDoomed = 0;
	int		i;
	int		hasOpen;
	uint8_t		ka = TCP4CL_KEEPALIVE;
	Sdr		sdr = getIonsdr();
	VOutduct	*vduct;
	PsmAddress	vductElt;

	pthread_mutex_lock(&gLock);
	if (doRescan) oK(rescanPlans());

	/*	Session timers: decide, act later.			*/

	for (s = gSessions; s; s = s->next)
	{
		switch (s->state)
		{
		case S_HANDSHAKE:
			if (now - s->stateSince > TCP4_CONTACT_TIMEOUT
					+ TCP4_CONNECT_TIMEOUT)
			{
				s->cancelled = 1;
				abortSocket(s);
			}

			break;

		case S_OPEN:
			if (nFlush < MAX_DEFERRED) flushList[nFlush++] = s;
			if (s->keepalive == 0) break;
			if (!s->busy
			&& now - s->lastRecv > 2 * (time_t) s->keepalive)
			{
				/*	RFC 9174 5.1.1 idle timeout.	*/

				if (nIdle < MAX_DEFERRED) idleList[nIdle++] = s;
			}
			else if (now - s->lastSend >= (time_t) s->keepalive)
			{
				if (nKa < MAX_DEFERRED) kaList[nKa++] = s;
			}

			break;

		case S_ENDING:
			pthread_mutex_lock(&s->plMutex);
			hasOpen = s->plCount > 0;
			pthread_mutex_unlock(&s->plMutex);
			if (!hasOpen && !s->inXferActive && s->recvTerm
				&& s->sentTerm && nClose < MAX_DEFERRED)
			{
				/*	Graceful end: TLS closure alert
				 *	first, outside gLock.		*/

				closeList[nClose++] = s;
			}
			else if (now - s->stateSince > TCP4_ENDING_TIMEOUT)
			{
				abortSocket(s);
			}

			break;

		default:
			break;
		}
	}

	/*	Reap finished sessions (freed at the end of the pass).	*/

	for (sp = &gSessions; *sp; )
	{
		s = *sp;
		if (s->receiverDone && s->senderRefs == 0
				&& nDead < MAX_DEFERRED)
		{
			*sp = s->next;
			link = s->link;
			if (link)
			{
				if (link->planned == s)
				{
					link->planned = NULL;
					if (!s->wasOpen)
					{
						link->backoff *= 2;
						if (link->backoff
							> TCP4_MAX_BACKOFF)
						{
							link->backoff =
							TCP4_MAX_BACKOFF;
						}
					}

					link->nextAttempt = now + link->backoff;
				}

				if (link->chance == s) link->chance = NULL;
				s->link = NULL;
			}

			dead[nDead++] = s;
			continue;
		}

		sp = &s->next;
	}

	/*	Links: start/stop senders, initiate sessions, retire.	*/

	for (lp = &gLinks; *lp; )
	{
		link = *lp;
		hasOpen = (link->planned && link->planned->state == S_OPEN)
			|| (link->chance && link->chance->state == S_OPEN);
		if (link->hasSender && (link->senderExited || !hasOpen))
		{
			/*	Stop it, or collect it if it died; it is
			 *	restarted next pass if still needed.	*/

			if (nStopping < MAX_DEFERRED)
			{
				stopping[nStopping++] = link;
			}
		}
		else if (hasOpen)
		{
			startSender(link);
		}

		if (!link->isAuto && link->referenced && gRunning
		&& link->planned == NULL
		&& !(link->chance && link->chance->state == S_OPEN)
		&& now >= link->nextAttempt)
		{
			link->planned = launchSession(-1, 1, link);
			if (link->planned == NULL)
			{
				link->nextAttempt = now + link->backoff;
			}
		}

		if (!link->isAuto && !link->referenced && link->planned)
		{
			if (link->planned->state == S_OPEN)
			{
				if (nEnd < MAX_DEFERRED)
				{
					endList[nEnd++] = link->planned;
				}
			}
			else if (link->planned->state == S_HANDSHAKE)
			{
				link->planned->cancelled = 1;
				abortSocket(link->planned);
			}
		}

		if ((link->isAuto || !link->referenced)
		&& link->planned == NULL && link->chance == NULL
		&& nDoomed < MAX_DEFERRED)
		{
			*lp = link->next;
			doomed[nDoomed++] = link;
			continue;
		}

		lp = &link->next;
	}

	pthread_mutex_unlock(&gLock);

	/*	Socket writes, never blocking this thread.		*/

	for (i = 0; i < nClose; i++)
	{
#ifdef TCP4CL_TLS
		closeTls(closeList[i]);
#endif
		abortSocket(closeList[i]);
	}

	for (i = 0; i < nFlush; i++) flushCtl(flushList[i]);
	for (i = 0; i < nKa; i++)
	{
		s = kaList[i];

		/*	If another thread is writing, a keepalive is
		 *	not needed.  A full buffer means the peer is
		 *	slow; the idle timer on its side covers that.	*/

		if (pthread_mutex_trylock(&s->sockMutex) == 0)
		{
			if (writeLocked(s, &ka, 1, 1) < 0) abortSocket(s);
			pthread_mutex_unlock(&s->sockMutex);
		}
	}

	for (i = 0; i < nIdle; i++)
	{
		s = idleList[i];
		note("[?] tcp4cli idle timeout on session with %s.",
				sessTag(s));
		oK(sendTerm(s, 0, TCP4CL_TERM_IDLE_TIMEOUT, 0));
		setState(s, S_ENDING);
		abortSocket(s);
	}

	for (i = 0; i < nEnd; i++)
	{
		beginEnding(endList[i], TCP4CL_TERM_UNKNOWN, 0);
	}

	/*	Thread joins (bounded by SO_SNDTIMEO).			*/

	for (i = 0; i < nStopping; i++)
	{
		link = stopping[i];
		pthread_mutex_lock(&gLock);
		hasOpen = (link->planned && link->planned->state == S_OPEN)
			|| (link->chance && link->chance->state == S_OPEN);
		pthread_mutex_unlock(&gLock);
		if (!hasOpen || link->senderExited) stopSender(link);
	}

	for (i = 0; i < nDead; i++)
	{
		destroySession(dead[i]);
	}

	for (i = 0; i < nDoomed; i++)
	{
		link = doomed[i];
		stopSender(link);
		if (link->isAuto)
		{
			/*	Flushes queued bundles back to ION
			 *	for re-forwarding, detaches from plan.	*/

			oK(removeOutduct(gProto, link->ductName));
			DEBUG("[i] tcp4cli removed automatic outduct %s",
					link->ductName);
		}
		else if (sdr_begin_xn(sdr) == 0)
		{
			/*	Configured duct no longer in any plan.
			 *	If it still exists, leave its semaphore
			 *	usable (it may have been deleted).	*/

			findOutduct(gProto, link->ductName, &vduct, &vductElt);
			if (vductElt) sm_SemUnend(vduct->semaphore);
			sdr_exit_xn(sdr);
		}

		free(link);
	}
}

static void	shutDown(void)
{
	Session	**open = NULL;
	Session	*s;
	Link	*l;
	int	n = 0;
	int	i;
	int	busy;

	/*	Terminate all sessions cleanly (without blocking on
	 *	any peer), then give peers a moment to reply.		*/

	pthread_mutex_lock(&gLock);
	for (s = gSessions; s; s = s->next) n++;
	if (n > 0) open = (Session **) calloc(n, sizeof(Session *));
	n = 0;
	for (s = gSessions; s && open; s = s->next)
	{
		if (s->state == S_OPEN) open[n++] = s;
		if (s->state == S_HANDSHAKE)
		{
			s->cancelled = 1;
			abortSocket(s);
		}
	}

	pthread_mutex_unlock(&gLock);
	for (i = 0; i < n; i++)
	{
		beginEnding(open[i], TCP4CL_TERM_UNKNOWN, 0);
	}

	free(open);
	for (i = 0; i < 20; i++)
	{
		busy = 0;
		pthread_mutex_lock(&gLock);
		for (s = gSessions; s; s = s->next)
		{
			if (!s->receiverDone) busy = 1;
		}

		pthread_mutex_unlock(&gLock);
		if (!busy) break;
		microsnooze(100000);
	}

	pthread_mutex_lock(&gLock);
	for (s = gSessions; s; s = s->next)
	{
		s->cancelled = 1;
		abortSocket(s);
		if (s->hasAttendant) ionPauseAttendant(&s->attendant);
	}

	pthread_mutex_unlock(&gLock);

	/*	Let tick() reap sessions and retire every link.  Each
	 *	reaped session fails its unacknowledged bundles back to
	 *	ION, so nothing is left in limbo.			*/

	for (i = 0; i < 150; i++)
	{
		pthread_mutex_lock(&gLock);
		busy = (gSessions != NULL || gLinks != NULL);
		for (l = gLinks; l; l = l->next)
		{
			l->referenced = 0;
		}

		pthread_mutex_unlock(&gLock);
		if (!busy) break;
		tick(0);
		microsnooze(100000);
	}

	if (busy)
	{
		note("[?] tcp4cli: some sessions did not end within 15 s.");
		for (l = gLinks; l; l = l->next) stopSender(l);
	}
}

/*	*	*	TLS configuration	*	*	*	*/

/*	Parses an "off|optional|require" setting.  Returns -1 if the
 *	value is not one of those.					*/

static int	envPolicy(const char *name, int dflt)
{
	char	*v = getenv(name);

	if (v == NULL || *v == '\0') return dflt;
	if (strcmp(v, "off") == 0) return POLICY_OFF;
	if (strcmp(v, "optional") == 0) return POLICY_OPTIONAL;
	if (strcmp(v, "require") == 0) return POLICY_REQUIRE;
	putErrmsg("tcp4cli: setting must be off, optional or require.", name);
	return -1;
}

/*	Reads TCP4CL_TLS_* (see header comment).  Returns 0, or -1 if
 *	the configuration is unusable (the daemon then refuses to run
 *	rather than silently running without the security asked for).	*/

static int	configureTls(void)
{
	char	*cert = getenv("TCP4CL_TLS_CERT");
	char	*req = getenv("TCP4CL_TLS_REQUIRE");
	int	haveCert = (cert && *cert);

	if (req && *req && strcmp(req, "0") != 0 && strcmp(req, "1") != 0)
	{
		putErrmsg("tcp4cli: TCP4CL_TLS_REQUIRE must be 0 or 1.", req);
		return -1;
	}

	gTlsRequire = req && *req ? (strcmp(req, "1") == 0) : haveCert;
	gNodeIdPolicy = envPolicy("TCP4CL_TLS_NODE_ID", POLICY_REQUIRE);
	gNetIdPolicy = envPolicy("TCP4CL_TLS_NET_ID", POLICY_OFF);
	if (gNodeIdPolicy < 0 || gNetIdPolicy < 0) return -1;
	if (gTlsRequire && !haveCert)
	{
		putErrmsg("tcp4cli: TCP4CL_TLS_REQUIRE needs TCP4CL_TLS_CERT.",
				NULL);
		return -1;
	}

	if (!haveCert) return 0;
#ifndef TCP4CL_TLS
	putErrmsg("tcp4cli was built without TLS support (OpenSSL); \
unset TCP4CL_TLS_CERT or rebuild.", cert);
	return -1;
#else
	{
		Tcp4TlsConfig	cfg;
		char		err[300];
		char		*ca = getenv("TCP4CL_TLS_CA");
		char		*eku = getenv("TCP4CL_TLS_EKU");
		char		*key = getenv("TCP4CL_TLS_KEY");
		char		ownId[256];
		struct stat	st;

		memset(&cfg, 0, sizeof cfg);
		cfg.certFile = cert;
		cfg.keyFile = (key && *key) ? key : NULL;
		if (ca && *ca)
		{
			if (stat(ca, &st) == 0 && S_ISDIR(st.st_mode))
			{
				cfg.caPath = ca;
			}
			else
			{
				cfg.caFile = ca;
			}
		}

		if (eku && *eku && strcmp(eku, "strict") != 0
		&& strcmp(eku, "compat") != 0)
		{
			putErrmsg("tcp4cli: TCP4CL_TLS_EKU must be compat or \
strict.", eku);
			return -1;
		}

		cfg.strictEku = (eku && strcmp(eku, "strict") == 0);
		gTlsCtx = tcp4tls_ctx_new(&cfg, err, sizeof err);
		if (gTlsCtx == NULL)
		{
			putErrmsg("tcp4cli: TLS setup failed.", err);
			return -1;
		}

		tcp4tls_cert_node_id(SSL_CTX_get0_certificate(gTlsCtx), ownId,
				sizeof ownId);
		if (ownId[0] == '\0')
		{
			note("[?] tcp4cli: our TLS certificate has no NODE-ID \
(RFC 9174 4.4.2); peers requiring node authentication will refuse us.");
		}
		else if (!tcp4cl_node_id_equal(ownId, gNodeId))
		{
			note("[?] tcp4cli: our TLS certificate's NODE-ID %s is \
not our node ID %s.", ownId, gNodeId);
		}

		note("[i] tcp4cli TLS %s; NODE-ID authentication %s, \
network-level %s, EKU %s.", gTlsRequire ? "required" : "offered",
			gNodeIdPolicy == POLICY_REQUIRE ? "required"
			: gNodeIdPolicy == POLICY_OPTIONAL ? "optional" : "off",
			gNetIdPolicy == POLICY_REQUIRE ? "required"
			: gNetIdPolicy == POLICY_OPTIONAL ? "optional" : "off",
			cfg.strictEku ? "strict" : "compat");
		return 0;
	}
#endif
}

/*	*	*	Main	*	*	*	*	*	*/

#if defined (ION_LWT)
int	tcp4cli(saddr a1, saddr a2, saddr a3, saddr a4, saddr a5,
		saddr a6, saddr a7, saddr a8, saddr a9, saddr a10)
{
	char		*ductName = (char *) a1;
#else
int	main(int argc, char *argv[])
{
	char		*ductName = (argc > 1 ? argv[1] : NULL);
#endif
	VInduct		*vduct;
	PsmAddress	vductElt;
	pthread_t	listener;
	time_t		lastRescan = 0;
	time_t		now;
	char		proto4[] = "tcp4", proto3[] = "tcp";
	char		*candidates[] = { proto4, proto3 };
	int		i;

	if (ductName == NULL)
	{
		PUTS("Usage: tcp4cli <local host name>[:<port number>]");
		return 0;
	}

	if (bp_attach() < 0)
	{
		putErrmsg("tcp4cli can't attach to BP.", NULL);
		return 1;
	}

	/*	Accept an induct of protocol "tcp4" or, as a drop-in
	 *	replacement for ION's TCPCLv3 adapter, "tcp".		*/

	vduct = NULL;
	for (i = 0; i < 2 && vduct == NULL; i++)
	{
		findInduct(candidates[i], ductName, &vduct, &vductElt);
		if (vductElt == 0) vduct = NULL;
		else istrcpy(gProto, candidates[i], sizeof gProto);
	}

	if (vduct == NULL)
	{
		putErrmsg("No tcp4 (or tcp) induct with this name.", ductName);
		return 1;
	}

	if (vduct->cliPid != ERROR && vduct->cliPid != sm_TaskIdSelf())
	{
		putErrmsg("tcp4cli task is already started for this duct.",
				itoa(vduct->cliPid));
		return 1;
	}

	gInduct = vduct;
	gKeepalive = (uint16_t) envU64("TCP4CL_KEEPALIVE", gKeepalive);
	gSegmentMru = envU64("TCP4CL_SEGMENT_MRU", gSegmentMru);
	gTransferMru = envU64("TCP4CL_TRANSFER_MRU", gTransferMru);
	gMaxSegment = envU64("TCP4CL_MAX_SEGMENT", gMaxSegment);
	gDebug = (int) envU64("TCP4CL_DEBUG", 0);
	if (gSegmentMru == 0) gSegmentMru = 1;
	if (gMaxSegment == 0) gMaxSegment = 1;
#ifdef ION_HAS_FQNN
	{
		/*	ION >= 4.2: RFC 9758 fully-qualified node
		 *	numbers ("N" or "allocator.N").			*/

		char	nbrBuf[48];

		putFqn(nbrBuf, getOwnFqnn());
		isprintf(gNodeId, sizeof gNodeId, "ipn:%s.0", nbrBuf);
	}
#else
	isprintf(gNodeId, sizeof gNodeId, "ipn:" UVAST_FIELDSPEC ".0",
			getOwnNodeNbr());
#endif

	if (configureTls() < 0)
	{
		bp_detach();
		return 1;
	}

	gListenSock = openListener(ductName);
	if (gListenSock < 0)
	{
		return 1;
	}

	isignal(SIGTERM, handleStop);
	isignal(SIGINT, handleStop);
	signal(SIGPIPE, SIG_IGN);
	if (pthread_begin(&listener, NULL, listenerMain, NULL,
			"tcp4cli_listener"))
	{
		putSysErrmsg("tcp4cli can't start listener thread", NULL);
		close(gListenSock);
		return 1;
	}

	note("[i] tcp4cli (TCPCLv4, RFC 9174) is running on %s as %s, \
protocol '%s'.", ductName, gNodeId, gProto);

	while (gRunning)
	{
		now = time(NULL);
		tick(now - lastRescan >= TCP4_RESCAN_INTERVAL);
		if (now - lastRescan >= TCP4_RESCAN_INTERVAL) lastRescan = now;
		snooze(1);	/*	bpadmin stops us with SIGTERM.	*/
	}

	note("[i] tcp4cli shutting down.");
	shutdown(gListenSock, SHUT_RDWR);
	close(gListenSock);
	pthread_join(listener, NULL);
	shutDown();
	writeErrmsgMemos();
	writeMemo("[i] tcp4cli has ended.");
	bp_detach();
	return 0;
}
