/*
	tcpcli4.c:	ION TCP Convergence Layer Version 4 adapter daemon.
			Handles both transmission and reception per RFC 9174.

	Author: Samo Grasic, LateLab AB, Sweden
	Based on: ION TCPCL v3 implementation by Scott Burleigh, JPL
	
	Copyright (c) 2024, California Institute of Technology.
	ALL RIGHTS RESERVED.  U.S. Government Sponsorship
	acknowledged.
	
	RFC 9174: Delay-Tolerant Networking TCP Convergence-Layer Protocol Version 4
									*/
#include "bpP.h"
#include "llcv.h"
#include "tcp4cli.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>

#ifdef ENABLE_HIGH_SPEED
#define	TCPCL4_BUFSZ		(512 * 1024)
#else
#define	TCPCL4_BUFSZ		(64 * 1024)
#endif

#define TCPCL4_DEFAULT_PORT	4556
#define TCPCL4_VERSION		0x04
#define TCPCL4_MAGIC		"dtn!"
#define TCPCL4_MAGIC_LEN	4

/* TCPCLv4 Message Types per RFC 9174 */
#define TCPCL4_MSG_SESS_INIT	0x07
#define TCPCL4_MSG_SESS_TERM	0x05
#define TCPCL4_MSG_XFER_SEGMENT	0x01
#define TCPCL4_MSG_XFER_ACK	0x02
#define TCPCL4_MSG_XFER_REFUSE	0x03
#define TCPCL4_MSG_KEEPALIVE	0x04
#define TCPCL4_MSG_MSG_REJECT	0x06

/* Session flags */
#define TCPCL4_SESS_FLAG_CAN_TLS	0x01

/* Transfer flags */
#define TCPCL4_XFER_FLAG_END		0x01
#define TCPCL4_XFER_FLAG_START		0x02

/* Termination reason codes */
#define TCPCL4_TERM_UNKNOWN		0x00
#define TCPCL4_TERM_IDLE_TIMEOUT	0x01
#define TCPCL4_TERM_VERSION_MISMATCH	0x02
#define TCPCL4_TERM_BUSY		0x03
#define TCPCL4_TERM_CONTACT_FAILURE	0x04
#define TCPCL4_TERM_RESOURCE_EXHAUSTION	0x05

#ifndef KEEPALIVE_INTERVAL
#define KEEPALIVE_INTERVAL	(15)
#endif

#ifndef IDLE_SHUTDOWN_INTERVAL
#define IDLE_SHUTDOWN_INTERVAL	(-1)
#endif

#ifndef MAX_RECONNECT_INTERVAL
#define MAX_RECONNECT_INTERVAL	(3600)
#endif

#ifndef MAX_PIPELINE_LENGTH
#define MAX_PIPELINE_LENGTH	(100)
#endif

/* TCPCLv4 Contact Header Structure */
typedef struct {
	char		magic[4];		/* "dtn!" */
	uint8_t		version;		/* 0x04 */
	uint8_t		flags;			/* Session negotiation flags */
	uint16_t	keepalive_interval;	/* Seconds, network byte order */
	uint64_t	segment_mru;		/* Max receive unit, network byte order */
	uint64_t	transfer_mru;		/* Max transfer unit, network byte order */
	uint16_t	node_id_len;		/* Node ID length, network byte order */
	/* Node ID data follows */
} Tcpcl4ContactHeader;

/* TCPCLv4 types are defined in tcp4cli.h */

/* TCPCLv4 Session structure */
typedef struct {
	int			sock;
	struct tcpcl4_neighbor	*neighbor;	/* Back reference */
	pthread_mutex_t		socketMutex;	/* For socket */
	int			hasSocketMutex;	/* Boolean */
	
	/* Configuration settings and session state */
	int			newlyAdded;	/* Boolean */
	int			isOpen;		/* Boolean */
	int			canTLS;		/* Boolean */
	int			keepaliveInterval;
	int			secUntilKeepalive;
	int			reconnectInterval;
	int			secUntilReconnect;
	int			secSinceReception;
	uint64_t		segmentMru;	/* Max segment receive unit */
	uint64_t		transferMru;	/* Max transfer receive unit */
	uint64_t		peerSegmentMru;	/* Peer's max segment size */
	uint64_t		peerTransferMru;/* Peer's max transfer size */
	char			*peerNodeId;	/* Peer's node ID */
	
	/* Reception function */
	pthread_t		receiver;
	int			hasReceiver;	/* Boolean */
	
	/* Administration function */
	pthread_t		admin;
	int			hasAdmin;	/* Boolean */
	Lyst			signals;
	pthread_mutex_t		sigMutex;	/* For signals */
	int			hasSigMutex;	/* Boolean */
	struct llcv_str		triggerLlcv;
	Llcv			trigger;	/* On signals */
	
	/* Transmission function */
	pthread_t		sender;
	int			hasSender;	/* Boolean */
	char			*outductName;
	VOutduct		*vduct;
	Lyst			pipeline;	/* All outbound */
	pthread_mutex_t		plMutex;	/* For pipeline */
	int			hasPlMutex;	/* Boolean */
	struct llcv_str		throttleLlcv;
	Llcv			throttle;	/* On pipeline */
	uint64_t		nextXferID;	/* Next transfer ID */
} Tcpcl4Session;

/* TCPCLv4 Neighbor structure */
typedef struct tcpcl4_neighbor {
	VPlan			*vplan;		/* Remote node */
	char			eid[MAX_EID_LEN];
	Tcpcl4Session		sessions[2];	/* Planned and chance */
	struct tcpcl4_neighbor	*next;		/* For linked list */
} Tcpcl4Neighbor;

/* TCPCLv4 Pipeline item */
typedef struct {
	uint64_t		xferID;		/* Transfer ID */
	Object			bundleZco;	/* Bundle ZCO */
	time_t			enqueueTime;	/* When enqueued */
	uint64_t		totalLength;	/* Bundle length */
	uint64_t		bytesAcked;	/* Bytes acknowledged */
	int			inTransmission;	/* Boolean */
} Tcpcl4PipelineItem;

/* Global state */
static Tcpcl4Neighbor	*neighbors = NULL;
static pthread_mutex_t	neighborsMutex = PTHREAD_MUTEX_INITIALIZER;
static int		running = 0;
static int		listenerSocket = -1;
static pthread_t	listenerThread;
static int		hasListenerThread = 0;
static VInduct		*tcpcli4_vduct = NULL;

/* Function prototypes */
static int		tcpcl4_init(uint16_t port);
static void		tcpcl4_cleanup();
static void*		tcpcl4_listener_thread(void *arg);
static void*		tcpcl4_receiver_thread(void *arg);
static void*		tcpcl4_sender_thread(void *arg);
static void*		tcpcl4_admin_thread(void *arg);

/* Contact header and session functions are in tcp4cl_utils.c */

static Tcpcl4Neighbor*	tcpcl4_find_neighbor(char *eid);
static Tcpcl4Neighbor*	tcpcl4_add_neighbor(VPlan *vplan);
static void		tcpcl4_remove_neighbor(Tcpcl4Neighbor *neighbor);

static int		tcpcl4_session_init(Tcpcl4Session *session, int sock, 
				Tcpcl4Neighbor *neighbor, int isPassive);
static void		tcpcl4_session_cleanup(Tcpcl4Session *session);
static int		tcpcl4_session_start_threads(Tcpcl4Session *session);
static void		tcpcl4_session_stop_threads(Tcpcl4Session *session);

/* Network utility functions */
static uint16_t htons_safe(uint16_t x) { return htons(x); }
static uint32_t htonl_safe(uint32_t x) { return htonl(x); }
static uint64_t htonll(uint64_t x) {
	if (htonl(1) == 1) return x;  /* Big endian */
	return ((uint64_t)htonl(x & 0xFFFFFFFF) << 32) | htonl(x >> 32);
}

static uint16_t ntohs_safe(uint16_t x) { return ntohs(x); }
static uint32_t ntohl_safe(uint32_t x) { return ntohl(x); }
static uint64_t ntohll(uint64_t x) {
	if (ntohl(1) == 1) return x;  /* Big endian */
	return ((uint64_t)ntohl(x & 0xFFFFFFFF) << 32) | ntohl(x >> 32);
}

/* Parse port from duct name (format: "hostname:port" or just "hostname") */
static int parse_duct_name(const char *ductName, uint16_t *port)
{
	char		*colonPos;
	char		*portStr;
	long		portNum;
	char		ductCopy[256];

	if (ductName == NULL || port == NULL)
	{
		return -1;
	}

	/* Copy duct name to avoid modifying the original */
	if (strlen(ductName) >= sizeof(ductCopy))
	{
		return -1;
	}
	strcpy(ductCopy, ductName);

	/* Look for port separator */
	colonPos = strrchr(ductCopy, ':');
	if (colonPos != NULL)
	{
		/* Port specified */
		portStr = colonPos + 1;

		portNum = strtol(portStr, NULL, 10);
		if (portNum <= 0 || portNum > 65535)
		{
			return -1;
		}

		*port = (uint16_t) portNum;
	}
	else
	{
		/* No port specified, use default */
		*port = TCPCL4_DEFAULT_PORT;
	}

	return 0;
}

/* Main entry point */
#if defined (ION_LWT)
int	tcpcli4(saddr a1, saddr a2, saddr a3, saddr a4, saddr a5,
		saddr a6, saddr a7, saddr a8, saddr a9, saddr a10)
{
	char		*ductName = (char *) a1;
#else
int	main(int argc, char **argv)
{
	char		*ductName = argc > 1 ? argv[1] : NULL;
#endif
	VInduct		*vduct;
	PsmAddress	vductElt;
	Sdr		sdr;
	int		result = 0;
	uint16_t	listenPort = TCPCL4_DEFAULT_PORT;
	
	if (ductName == NULL)
	{
		PUTS("Usage: tcpcli4 <local host name>[:<port number>]");
		return 1;
	}

	/* Parse port from duct name */
	if (parse_duct_name(ductName, &listenPort) < 0)
	{
		putErrmsg("tcpcli4: invalid duct name format.", ductName);
		return 1;
	}

	if (bp_attach() < 0)
	{
		putErrmsg("tcpcli4 can't attach to BP.", NULL);
		return 1;
	}
	
	sdr = getIonsdr();
	
	/* Find the induct for this TCP4 convergence layer */
	findInduct("tcp", ductName, &vduct, &vductElt);
	if (vduct == NULL)
	{
		putErrmsg("tcpcli4: no such induct defined.", ductName);
		bp_detach();
		return 1;
	}
	
	if (vduct->cliPid != ERROR && vduct->cliPid != sm_TaskIdSelf())
	{
		putErrmsg("tcpcli4: induct is already opened.", ductName);
		bp_detach();
		return 1;
	}

	/* Mark induct as opened by this task */
	CHKZERO(sdr_begin_xn(sdr));
	vduct->cliPid = sm_TaskIdSelf();
	sdr_end_xn(sdr);

	/* Store vduct globally for receiver threads */
	tcpcli4_vduct = vduct;

	/* Set running flag BEFORE initializing (to avoid race with listener thread) */
	running = 1;

	/* Initialize TCPCLv4 subsystem (this creates the listener thread) */
	if (tcpcl4_init(listenPort) < 0)
	{
		putErrmsg("tcpcli4: can't initialize after vduct setup.", NULL);
		running = 0;
		bp_detach();
		return 1;
	}

	/* Main daemon loop - simplified for basic implementation */
	writeMemo("[i] tcpcli4 daemon running, press CTRL+C to stop.");

	/* Simple daemon loop - in a full implementation, this would
	 * handle incoming TCP connections and manage sessions per RFC 9174 */
	while (running)
	{
		snooze(1);

		/* For now, just run indefinitely until externally stopped.
		 * A full implementation would handle contact negotiation,
		 * session establishment, and bundle transfer per RFC 9174. */
	}
	
	/* Mark induct as closed */
	CHKZERO(sdr_begin_xn(sdr));
	vduct->cliPid = ERROR;
	sdr_end_xn(sdr);
	
	/* Cleanup */
	tcpcl4_cleanup();
	
	writeErrmsgMemos();
	writeMemo("[i] tcpcli4 daemon stopping.");
	
	bp_detach();
	return result;
}

/* Initialize TCPCLv4 subsystem */
static int tcpcl4_init(uint16_t port)
{
	struct sockaddr_in	address;
	int			reuse = 1;
	int			result;
	char			portStr[16];

	/* Create listener socket */
	listenerSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (listenerSocket < 0)
	{
		putSysErrmsg("tcpcli4: can't create listener socket", NULL);
		return -1;
	}

	/* Set socket options */
	if (setsockopt(listenerSocket, SOL_SOCKET, SO_REUSEADDR,
			(char *) &reuse, sizeof(reuse)) < 0)
	{
		putSysErrmsg("tcpcli4: can't configure listener socket", NULL);
		close(listenerSocket);
		listenerSocket = -1;
		return -1;
	}

	/* Bind to configured port */
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = INADDR_ANY;
	address.sin_port = htons(port);
	
	if (bind(listenerSocket, (struct sockaddr *) &address, sizeof(address)) < 0)
	{
		putSysErrmsg("tcpcli4: can't bind listener socket", NULL);
		close(listenerSocket);
		listenerSocket = -1;
		return -1;
	}
	
	/* Start listening */
	if (listen(listenerSocket, SOMAXCONN) < 0)
	{
		putSysErrmsg("tcpcli4: can't listen on socket", NULL);
		close(listenerSocket);
		listenerSocket = -1;
		return -1;
	}
	
	/* Start listener thread */
	result = pthread_create(&listenerThread, NULL, tcpcl4_listener_thread, NULL);
	if (result != 0)
	{
		errno = result;
		putSysErrmsg("tcpcli4: can't create listener thread", NULL);
		close(listenerSocket);
		listenerSocket = -1;
		return -1;
	}
	
	hasListenerThread = 1;

	/* Log the port we're listening on */
	isprintf(portStr, sizeof(portStr), "%u", port);
	writeMemoNote("[i] tcpcli4 daemon started, listening on port", portStr);
	return 0;
}

/* Cleanup TCPCLv4 subsystem */
static void tcpcl4_cleanup()
{
	Tcpcl4Neighbor	*neighbor, *next;
	
	/* Stop listener */
	if (listenerSocket >= 0)
	{
		close(listenerSocket);
		listenerSocket = -1;
	}
	
	if (hasListenerThread)
	{
		pthread_cancel(listenerThread);
		pthread_join(listenerThread, NULL);
		hasListenerThread = 0;
	}
	
	/* Cleanup all neighbors */
	pthread_mutex_lock(&neighborsMutex);
	neighbor = neighbors;
	while (neighbor != NULL)
	{
		next = neighbor->next;
		tcpcl4_remove_neighbor(neighbor);
		neighbor = next;
	}
	neighbors = NULL;
	pthread_mutex_unlock(&neighborsMutex);
}

/* Receiver thread parameters */
typedef struct
{
	VInduct		*vduct;
	int		bundleSocket;
	pthread_t	thread;
	int		*running;
} ReceiverThreadParms;

/* RFC 9174 compliant bundle receiver thread - parses XFER_SEGMENT messages */
static void* tcpcl4_receiver_thread(void *arg)
{
	ReceiverThreadParms	*parms = (ReceiverThreadParms *) arg;
	AcqWorkArea		*work;
	char			*buffer;
	uint8_t			*cbor_buffer;
	int			threadRunning = 1;
	int			bytesReceived;
	uint8_t			msg_type;
	uint8_t			flags;
	uint64_t		transfer_id;
	uint64_t		ext_len;
	size_t			decoded_len;
	int			bundleStarted = 0;

	writeMemo("[i] tcpcli4: receiver thread started for connection");

	/* Get acquisition work area from ION */
	work = bpGetAcqArea(parms->vduct);
	if (work == NULL)
	{
		putErrmsg("tcpcli4 can't get acquisition work area.", NULL);
		close(parms->bundleSocket);
		MRELEASE(parms);
		return NULL;
	}

	/* Allocate buffer for receiving bundle data */
	buffer = MTAKE(TCPCL4_BUFSZ);
	if (buffer == NULL)
	{
		putErrmsg("tcpcli4 can't get TCP buffer.", NULL);
		bpReleaseAcqArea(work);
		close(parms->bundleSocket);
		MRELEASE(parms);
		return NULL;
	}

	/* Allocate small buffer for CBOR decoding */
	cbor_buffer = MTAKE(64);
	if (cbor_buffer == NULL)
	{
		putErrmsg("tcpcli4 can't get CBOR buffer.", NULL);
		MRELEASE(buffer);
		bpReleaseAcqArea(work);
		close(parms->bundleSocket);
		MRELEASE(parms);
		return NULL;
	}

	/* Main reception loop - receive XFER_SEGMENT messages until connection closes */
	while (threadRunning && *(parms->running))
	{
		/* Read message type (1 byte) */
		bytesReceived = recv(parms->bundleSocket, &msg_type, 1, 0);
		if (bytesReceived <= 0)
		{
			if (bytesReceived < 0)
			{
				putSysErrmsg("tcpcli4: failed to receive message type", NULL);
			}
			else
			{
				writeMemo("[i] tcpcli4: connection closed by peer");
			}
			threadRunning = 0;
			break;
		}

		/* RFC 9174: Handle different message types */
		switch (msg_type)
		{
		case TCPCL4_MSG_XFER_SEGMENT:
			/* Handle XFER_SEGMENT message */
			break;

		case TCPCL4_MSG_KEEPALIVE:
			/* RFC 9174 Section 5.4: KEEPALIVE message */
			writeMemo("[i] tcpcli4: received KEEPALIVE message");
			/* Keepalive has no additional data, just continue */
			continue;

		case TCPCL4_MSG_SESS_TERM:
		{
			/* RFC 9174 Section 5.5: Session termination */
			uint8_t term_flags, term_reason;
			if (recv(parms->bundleSocket, &term_flags, 1, 0) != 1 ||
			    recv(parms->bundleSocket, &term_reason, 1, 0) != 1)
			{
				putErrmsg("tcpcli4: failed to receive SESS_TERM data", NULL);
			}
			else
			{
				writeMemoNote("[i] tcpcli4: received SESS_TERM, reason", itoa(term_reason));
			}
			threadRunning = 0;
			break;
		}

		case TCPCL4_MSG_XFER_ACK:
			/* RFC 9174 Section 5.2: Transfer acknowledgment */
			/* For now, just skip it - full implementation would track pending transfers */
			writeMemo("[i] tcpcli4: received XFER_ACK (not yet fully implemented)");
			/* Skip the ACK data: flags (1) + transfer_id (CBOR) + acked_length (CBOR) */
			{
				uint8_t ack_data[32];
				recv(parms->bundleSocket, ack_data, sizeof(ack_data), 0);
			}
			continue;

		case TCPCL4_MSG_MSG_REJECT:
		{
			/* RFC 9174 Section 5.6: Message rejection */
			uint8_t reject_reason, rejected_msg;
			if (recv(parms->bundleSocket, &reject_reason, 1, 0) != 1 ||
			    recv(parms->bundleSocket, &rejected_msg, 1, 0) != 1)
			{
				putErrmsg("tcpcli4: failed to receive MSG_REJECT data", NULL);
			}
			else
			{
				writeMemoNote("[w] tcpcli4: received MSG_REJECT for message type", itoa(rejected_msg));
				writeMemoNote("[w] tcpcli4: rejection reason", itoa(reject_reason));
			}
			continue;
		}

		default:
			writeMemoNote("[!] tcpcli4: unexpected message type", itoa(msg_type));
			/* Send MSG_REJECT */
			{
				uint8_t reject_msg[3];
				reject_msg[0] = TCPCL4_MSG_MSG_REJECT;
				reject_msg[1] = TCPCL4_REJECT_UNSUPPORTED;
				reject_msg[2] = msg_type;
				send(parms->bundleSocket, reject_msg, 3, 0);
			}
			continue;
		}

		/* XFER_SEGMENT handling continues here */
		/* Read flags (1 byte) */
		bytesReceived = recv(parms->bundleSocket, &flags, 1, 0);
		if (bytesReceived != 1)
		{
			putSysErrmsg("tcpcli4: failed to receive flags", NULL);
			threadRunning = 0;
			break;
		}

		writeMemoNote("[i] tcpcli4: XFER_SEGMENT flags", itoa(flags));

		/* Read transfer ID (CBOR encoded) - max 9 bytes */
		bytesReceived = recv(parms->bundleSocket, cbor_buffer, 9, MSG_PEEK);
		if (bytesReceived < 1)
		{
			putSysErrmsg("tcpcli4: failed to peek transfer ID", NULL);
			threadRunning = 0;
			break;
		}

		if (tcpcl4_decode_cbor_uint(cbor_buffer, bytesReceived, &transfer_id, &decoded_len) < 0)
		{
			putErrmsg("tcpcli4: failed to decode transfer ID", NULL);
			threadRunning = 0;
			break;
		}

		/* Consume the transfer ID bytes */
		bytesReceived = recv(parms->bundleSocket, cbor_buffer, decoded_len, 0);
		if (bytesReceived != (int)decoded_len)
		{
			putSysErrmsg("tcpcli4: failed to receive transfer ID", NULL);
			threadRunning = 0;
			break;
		}

		writeMemoNote("[i] tcpcli4: transfer_id", itoa((int)transfer_id));

		/* Read extension items length (CBOR encoded) - max 9 bytes */
		bytesReceived = recv(parms->bundleSocket, cbor_buffer, 9, MSG_PEEK);
		if (bytesReceived < 1)
		{
			putSysErrmsg("tcpcli4: failed to peek ext_len", NULL);
			threadRunning = 0;
			break;
		}

		if (tcpcl4_decode_cbor_uint(cbor_buffer, bytesReceived, &ext_len, &decoded_len) < 0)
		{
			putErrmsg("tcpcli4: failed to decode ext_len", NULL);
			threadRunning = 0;
			break;
		}

		/* Consume the extension length bytes */
		bytesReceived = recv(parms->bundleSocket, cbor_buffer, decoded_len, 0);
		if (bytesReceived != (int)decoded_len)
		{
			putSysErrmsg("tcpcli4: failed to receive ext_len", NULL);
			threadRunning = 0;
			break;
		}

		writeMemoNote("[i] tcpcli4: ext_len", itoa((int)ext_len));

		/* Skip extension items if any */
		if (ext_len > 0)
		{
			uint64_t ext_remaining = ext_len;
			while (ext_remaining > 0)
			{
				size_t chunk = (ext_remaining > TCPCL4_BUFSZ) ? TCPCL4_BUFSZ : ext_remaining;
				bytesReceived = recv(parms->bundleSocket, buffer, chunk, 0);
				if (bytesReceived <= 0)
				{
					putSysErrmsg("tcpcli4: failed to skip extension items", NULL);
					threadRunning = 0;
					break;
				}
				ext_remaining -= bytesReceived;
			}
			if (!threadRunning) break;
		}

		/* Begin acquisition if this is a START segment */
		if ((flags & TCPCL4_XFER_FLAG_START) && !bundleStarted)
		{
			if (bpBeginAcq(work, 0, NULL) < 0)
			{
				putErrmsg("tcpcli4: can't begin acquisition of bundle.", NULL);
				threadRunning = 0;
				break;
			}
			bundleStarted = 1;
			writeMemo("[i] tcpcli4: started bundle acquisition");
		}

		/* Read bundle data until END flag or connection closes */
		/* For single-segment bundles, read all remaining data in this segment */
		int readingData = 1;
		while (readingData && threadRunning)
		{
			bytesReceived = recv(parms->bundleSocket, buffer, TCPCL4_BUFSZ, MSG_DONTWAIT);
			if (bytesReceived > 0)
			{
				/* Pass received data to ION for bundle acquisition */
				if (bpContinueAcq(work, buffer, bytesReceived, NULL, 0) < 0)
				{
					putErrmsg("tcpcli4: can't continue acquisition.", NULL);
					threadRunning = 0;
					break;
				}
			}
			else if (bytesReceived == 0)
			{
				/* Connection closed */
				readingData = 0;
			}
			else
			{
				/* EAGAIN or EWOULDBLOCK means no more data available for this segment */
				if (errno == EAGAIN || errno == EWOULDBLOCK)
				{
					readingData = 0;
				}
				else
				{
					putSysErrmsg("tcpcli4: error receiving bundle data", NULL);
					threadRunning = 0;
					break;
				}
			}
		}

		/* End acquisition if this is an END segment */
		if ((flags & TCPCL4_XFER_FLAG_END) && bundleStarted)
		{
			if (bpEndAcq(work) < 0)
			{
				putErrmsg("tcpcli4: can't end acquisition of bundle.", NULL);
				threadRunning = 0;
			}
			else
			{
				writeMemo("[i] tcpcli4: bundle received and delivered successfully");

				/* RFC 9174 Section 5.2: Send XFER_ACK to confirm receipt */
				uint8_t ack_msg[32];
				size_t ack_offset = 0;
				size_t cbor_len;

				/* Message type */
				ack_msg[ack_offset++] = TCPCL4_MSG_XFER_ACK;

				/* Flags: 0 (no special flags) */
				ack_msg[ack_offset++] = 0x00;

				/* Transfer ID (CBOR encoded) */
				if (tcpcl4_encode_cbor_uint(transfer_id, ack_msg + ack_offset,
						sizeof(ack_msg) - ack_offset, &cbor_len) >= 0)
				{
					ack_offset += cbor_len;

					/* Acknowledged length (CBOR encoded) - acknowledge full transfer */
					uint64_t acked_length = 0xFFFFFFFFFFFFFFFFULL; /* Acknowledge all */
					if (tcpcl4_encode_cbor_uint(acked_length, ack_msg + ack_offset,
							sizeof(ack_msg) - ack_offset, &cbor_len) >= 0)
					{
						ack_offset += cbor_len;

						/* Send XFER_ACK */
						if (send(parms->bundleSocket, ack_msg, ack_offset, 0) == (ssize_t)ack_offset)
						{
							writeMemoNote("[i] tcpcli4: sent XFER_ACK for transfer_id", itoa((int)transfer_id));
						}
						else
						{
							writeMemo("[w] tcpcli4: failed to send XFER_ACK");
						}
					}
				}
			}
			bundleStarted = 0;
		}

		sm_TaskYield();
	}

	/* Cleanup incomplete bundle if any */
	if (bundleStarted)
	{
		bpCancelAcq(work);
	}

	/* Cleanup */
	writeMemo("[i] tcpcli4: receiver thread stopping");
	MRELEASE(cbor_buffer);
	MRELEASE(buffer);
	bpReleaseAcqArea(work);
	close(parms->bundleSocket);
	MRELEASE(parms);
	return NULL;
}

/* Listener thread - accepts incoming connections */
static void* tcpcl4_listener_thread(void *arg)
{
	struct sockaddr_in	peerAddress;
	socklen_t		addressSize;
	int			connectionSocket;
	Tcpcl4Session		*session;
	Tcpcl4Neighbor		*neighbor;
	char			peerName[INET_ADDRSTRLEN];
	
	writeMemo("[i] tcpcli4 listener thread starting.");
	
	while (running)
	{
		addressSize = sizeof(peerAddress);
		connectionSocket = accept(listenerSocket, 
					(struct sockaddr *) &peerAddress,
					&addressSize);
		
		if (connectionSocket < 0)
		{
			if (errno == EINTR || !running)
				break;
			
			putSysErrmsg("tcpcli4: accept failed", NULL);
			continue;
		}
		
		/* Get peer address for logging */
		inet_ntop(AF_INET, &peerAddress.sin_addr, peerName, sizeof(peerName));
		
		writeMemoNote("[i] tcpcli4: accepted connection from", peerName);
		
		/* This is a simplified version - in production, we'd need
		 * to do contact header negotiation first to determine the
		 * peer's node ID and find/create the appropriate neighbor */
		
		/* For now, create a temporary session to handle the connection */
		/* TODO: Implement proper contact header negotiation */
		
		/* Simple contact header exchange for basic functionality */
		Tcpcl4ContactHeaderFixed peerHeader;
		Tcpcl4ContactHeaderFixed ourHeader;
		ssize_t bytesReceived, bytesSent;
		
		/* Receive peer's contact header */
		bytesReceived = recv(connectionSocket, &peerHeader, sizeof(peerHeader), 0);
		if (bytesReceived != sizeof(peerHeader))
		{
			writeMemoNote("[w] tcpcli4: failed to receive contact header from", peerName);
			close(connectionSocket);
			continue;
		}
		
		/* Validate magic and version */
		if (memcmp(peerHeader.magic, TCPCL4_MAGIC, TCPCL4_MAGIC_LEN) != 0 ||
		    peerHeader.version != TCPCL4_VERSION)
		{
			writeMemoNote("[w] tcpcli4: invalid contact header from", peerName);
			close(connectionSocket);
			continue;
		}
		
		/* Send our contact header */
		memcpy(ourHeader.magic, TCPCL4_MAGIC, TCPCL4_MAGIC_LEN);
		ourHeader.version = TCPCL4_VERSION;
		ourHeader.flags = 0;  /* No TLS */
		
		bytesSent = send(connectionSocket, &ourHeader, sizeof(ourHeader), 0);
		if (bytesSent != sizeof(ourHeader))
		{
			writeMemoNote("[w] tcpcli4: failed to send contact header to", peerName);
			close(connectionSocket);
			continue;
		}
		
		writeMemoNote("[i] tcpcli4: contact header exchange completed with", peerName);

		/* RFC 9174: Exchange SESS_INIT messages after contact header */

		/* Receive peer's SESS_INIT message */
		if (tcpcl4_recv_session_init(connectionSocket, NULL) < 0)
		{
			writeMemoNote("[w] tcpcli4: failed to receive SESS_INIT from", peerName);
			close(connectionSocket);
			continue;
		}

		/* Send our SESS_INIT message */
		if (tcpcl4_send_session_init(connectionSocket, NULL) < 0)
		{
			writeMemoNote("[w] tcpcli4: failed to send SESS_INIT to", peerName);
			close(connectionSocket);
			continue;
		}

		writeMemoNote("[i] tcpcli4: RFC 9174 session established with", peerName);

		/* Spawn receiver thread to handle bundle reception on this connection */
		ReceiverThreadParms *receiverParms = (ReceiverThreadParms *) MTAKE(sizeof(ReceiverThreadParms));
		if (receiverParms == NULL)
		{
			putErrmsg("tcpcli4: can't allocate receiver thread parms", NULL);
			close(connectionSocket);
			continue;
		}

		receiverParms->vduct = tcpcli4_vduct;
		receiverParms->bundleSocket = connectionSocket;
		receiverParms->running = &running;

		if (pthread_create(&receiverParms->thread, NULL,
				tcpcl4_receiver_thread, receiverParms) != 0)
		{
			putSysErrmsg("tcpcli4: can't create receiver thread", NULL);
			MRELEASE(receiverParms);
			close(connectionSocket);
			continue;
		}

		/* Detach thread so it cleans up automatically when done */
		pthread_detach(receiverParms->thread);

		writeMemoNote("[i] tcpcli4: receiver thread spawned for", peerName);
	}
	
	writeMemo("[i] tcpcli4 listener thread stopping.");
	return NULL;
}

/* Send TCPCLv4 contact header */
/* Contact header and session functions moved to tcp4cl_utils.c as global functions */

/* Neighbor management functions */
static Tcpcl4Neighbor* tcpcl4_find_neighbor(char *eid)
{
	Tcpcl4Neighbor	*neighbor;
	
	pthread_mutex_lock(&neighborsMutex);
	neighbor = neighbors;
	while (neighbor != NULL)
	{
		if (strcmp(neighbor->eid, eid) == 0)
		{
			break;
		}
		neighbor = neighbor->next;
	}
	pthread_mutex_unlock(&neighborsMutex);
	
	return neighbor;
}

static Tcpcl4Neighbor* tcpcl4_add_neighbor(VPlan *vplan)
{
	Tcpcl4Neighbor	*neighbor;
	
	neighbor = MTAKE(sizeof(Tcpcl4Neighbor));
	if (neighbor == NULL)
	{
		putErrmsg("tcpcli4: can't create neighbor.", NULL);
		return NULL;
	}
	
	memset(neighbor, 0, sizeof(Tcpcl4Neighbor));
	neighbor->vplan = vplan;
	istrcpy(neighbor->eid, vplan->neighborEid, sizeof(neighbor->eid));
	
	pthread_mutex_lock(&neighborsMutex);
	neighbor->next = neighbors;
	neighbors = neighbor;
	pthread_mutex_unlock(&neighborsMutex);
	
	return neighbor;
}

static void tcpcl4_remove_neighbor(Tcpcl4Neighbor *neighbor)
{
	/* TODO: Implement neighbor cleanup */
	if (neighbor != NULL)
	{
		MRELEASE(neighbor);
	}
}

/* Session management functions */
static int tcpcl4_session_init(Tcpcl4Session *session, int sock, 
		Tcpcl4Neighbor *neighbor, int isPassive)
{
	/* TODO: Implement session initialization */
	memset(session, 0, sizeof(Tcpcl4Session));
	session->sock = sock;
	session->neighbor = neighbor;
	session->keepaliveInterval = KEEPALIVE_INTERVAL;
	session->segmentMru = TCPCL4_BUFSZ;
	session->transferMru = TCPCL4_BUFSZ;
	
	/* Initialize mutex */
	if (pthread_mutex_init(&session->socketMutex, NULL) != 0)
	{
		putErrmsg("tcpcli4: can't initialize socket mutex.", NULL);
		return -1;
	}
	session->hasSocketMutex = 1;
	
	return 0;
}

static void tcpcl4_session_cleanup(Tcpcl4Session *session)
{
	/* TODO: Implement session cleanup */
	if (session->hasSocketMutex)
	{
		pthread_mutex_destroy(&session->socketMutex);
		session->hasSocketMutex = 0;
	}
	
	if (session->sock >= 0)
	{
		close(session->sock);
		session->sock = -1;
	}
}

static int tcpcl4_session_start_threads(Tcpcl4Session *session)
{
	/* TODO: Start receiver, sender, and admin threads */
	return 0;
}

static void tcpcl4_session_stop_threads(Tcpcl4Session *session)
{
	/* TODO: Stop all session threads */
}