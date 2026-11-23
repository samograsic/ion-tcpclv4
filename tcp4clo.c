/*
	tcpclo4.c:	ION TCP Convergence Layer Version 4 output adapter daemon.
			Handles outbound bundle transmission per RFC 9174.

	Author: Samo Grasic, LateLab AB, Sweden
	Based on: ION TCPCL v3 implementation by Scott Burleigh, JPL
	
	Copyright (c) 2024, California Institute of Technology.
	ALL RIGHTS RESERVED.  U.S. Government Sponsorship
	acknowledged.
	
	RFC 9174: Delay-Tolerant Networking TCP Convergence-Layer Protocol Version 4
									*/
#include "tcp4cli.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>

/* TCPCLv4 Outduct state */
typedef struct {
	char		*ductName;		/* Outduct name */
	VOutduct	*vduct;			/* Volatile outduct reference */
	int		sock;			/* Connection socket */
	int		connected;		/* Connection state */
	pthread_t	senderThread;		/* Bundle transmission thread */
	int		hasSenderThread;	/* Boolean */
	pthread_mutex_t	mutex;			/* State protection */
	int		hasMutex;		/* Boolean */
	Lyst		transfers;		/* Active transfers */
	uint64_t	nextTransferID;		/* Next transfer ID */
	Tcpcl4SessionConfig localConfig;	/* Local session config */
	Tcpcl4SessionConfig peerConfig;		/* Peer session config */
	int		sessionEstablished;	/* Boolean */
	time_t		lastActivity;		/* For keepalive/timeout */
} Tcpcl4OutductState;

static int	tcpclo4_parse_duct_name(char *ductName, char *hostname, 
			size_t hostname_size, uint16_t *port);
static int	tcpclo4_establish_connection(Tcpcl4OutductState *state, 
			char *hostname, uint16_t port);
static int	tcpclo4_negotiate_session(Tcpcl4OutductState *state);
static void*	tcpclo4_sender_thread(void *arg);
static int	tcpclo4_send_bundle(Tcpcl4OutductState *state, Object bundleZco,
			BpAncillaryData *ancillaryData);
static void	tcpclo4_cleanup_state(Tcpcl4OutductState *state);

/* Main entry point */
#if defined (ION_LWT)
int	tcpclo4(saddr a1, saddr a2, saddr a3, saddr a4, saddr a5,
		saddr a6, saddr a7, saddr a8, saddr a9, saddr a10)
{
	char	*ductName = (char *) a1;
#else
int	main(int argc, char **argv)
{
	char	*ductName = argc > 1 ? argv[1] : NULL;
#endif
	Tcpcl4OutductState	state;
	VOutduct		*vduct;
	PsmAddress		ductElt;
	Sdr			sdr;
	char			hostname[256];
	uint16_t		port = TCPCL4_DEFAULT_PORT;
	int			result = 0;
	
	if (ductName == NULL)
	{
		PUTS("Usage: tcpclo4 <remote host>[:<port>]");
		PUTS("Note: tcpclo4 is for compatibility. TCPv4 outducts are normally");
		PUTS("      drained by tcpcli4 threads per ION architecture.");
		return 1;
	}
	
	if (bp_attach() < 0)
	{
		putErrmsg("tcpclo4 can't attach to BP.", NULL);
		return 1;
	}
	
	/* Parse duct name to extract hostname and port */
	if (tcpclo4_parse_duct_name(ductName, hostname, sizeof(hostname), &port) < 0)
	{
		putErrmsg("tcpclo4: invalid duct name.", ductName);
		bp_detach();
		return 1;
	}
	
	/* Find the outduct */
	findOutduct("tcp", ductName, &vduct, &ductElt);
	if (vduct == NULL)
	{
		putErrmsg("tcpclo4: no such outduct.", ductName);
		bp_detach();
		return 1;
	}
	
	if (vduct->cloPid != ERROR && vduct->cloPid != sm_TaskIdSelf())
	{
		putErrmsg("tcpclo4: outduct is already open.", ductName);
		bp_detach();
		return 1;
	}
	
	/* Initialize outduct state */
	memset(&state, 0, sizeof(state));
	state.ductName = ductName;
	state.vduct = vduct;
	state.sock = -1;
	state.connected = 0;
	
	if (pthread_mutex_init(&state.mutex, NULL) != 0)
	{
		putErrmsg("tcpclo4: can't initialize mutex.", NULL);
		bp_detach();
		return 1;
	}
	state.hasMutex = 1;
	
	/* Create transfers list */
	state.transfers = lyst_create_using(getIonMemoryMgr());
	if (state.transfers == NULL)
	{
		putErrmsg("tcpclo4: can't create transfers list.", NULL);
		tcpclo4_cleanup_state(&state);
		bp_detach();
		return 1;
	}
	
	/* Load default configuration */
	state.localConfig.keepalive_interval = TCPCL4_DEFAULT_KEEPALIVE_INTERVAL;
	state.localConfig.segment_mru = TCPCL4_DEFAULT_SEGMENT_MRU;
	state.localConfig.transfer_mru = TCPCL4_DEFAULT_TRANSFER_MRU;
	state.localConfig.can_tls = 0;  /* No TLS support for now */
	state.localConfig.node_id = "ipn:268484800.0";  /* Set local node ID */
	
	sdr = getIonsdr();
	
	/* Mark outduct as opened by this task */
	CHKZERO(sdr_begin_xn(sdr));
	vduct->cloPid = sm_TaskIdSelf();
	sdr_end_xn(sdr);
	
	/* Connect to peer */
	if (tcpclo4_establish_connection(&state, hostname, port) < 0)
	{
		putErrmsg("tcpclo4: can't establish connection.", hostname);
		result = -1;
	}
	else if (tcpclo4_negotiate_session(&state) < 0)
	{
		putErrmsg("tcpclo4: can't negotiate session.", hostname);
		result = -1;
	}
	else
	{
		/* Start sender thread */
		if (pthread_create(&state.senderThread, NULL, 
				tcpclo4_sender_thread, &state) != 0)
		{
			putErrmsg("tcpclo4: can't create sender thread.", NULL);
			result = -1;
		}
		else
		{
			state.hasSenderThread = 1;
			
			/* Wait for sender thread to complete */
			pthread_join(state.senderThread, NULL);
		}
	}
	
	/* Cleanup */
	tcpclo4_cleanup_state(&state);
	
	/* Mark outduct as closed */
	CHKZERO(sdr_begin_xn(sdr));
	vduct->cloPid = ERROR;
	sdr_end_xn(sdr);
	
	writeErrmsgMemos();
	writeMemoNote("[i] tcpclo4 outduct ended", ductName);
	
	bp_detach();
	return result;
}

/* Parse duct name to extract hostname and port */
static int tcpclo4_parse_duct_name(char *ductName, char *hostname, 
		size_t hostname_size, uint16_t *port)
{
	char	*colonPos;
	char	*portStr;
	long	portNum;
	
	if (ductName == NULL || hostname == NULL || port == NULL)
	{
		return -1;
	}
	
	/* Look for port separator */
	colonPos = strrchr(ductName, ':');
	if (colonPos != NULL)
	{
		/* Port specified */
		*colonPos = '\0';  /* Temporarily terminate hostname */
		portStr = colonPos + 1;
		
		portNum = strtol(portStr, NULL, 10);
		if (portNum <= 0 || portNum > 65535)
		{
			*colonPos = ':';  /* Restore duct name */
			return -1;
		}
		
		*port = (uint16_t) portNum;
		
		/* Copy hostname */
		if (strlen(ductName) >= hostname_size)
		{
			*colonPos = ':';  /* Restore duct name */
			return -1;
		}
		
		strcpy(hostname, ductName);
		*colonPos = ':';  /* Restore duct name */
	}
	else
	{
		/* No port specified, use default */
		*port = TCPCL4_DEFAULT_PORT;
		
		if (strlen(ductName) >= hostname_size)
		{
			return -1;
		}
		
		strcpy(hostname, ductName);
	}
	
	return 0;
}

/* Establish TCP connection to peer */
static int tcpclo4_establish_connection(Tcpcl4OutductState *state, 
		char *hostname, uint16_t port)
{
	struct sockaddr_in	address;
	struct hostent		*host;
	int			result;
	
	/* Create socket */
	state->sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (state->sock < 0)
	{
		putSysErrmsg("tcpclo4: can't create socket", NULL);
		return -1;
	}
	
	/* Set socket options */
	if (tcpcl4_set_socket_options(state->sock) < 0)
	{
		close(state->sock);
		state->sock = -1;
		return -1;
	}
	
	/* Resolve hostname */
	host = gethostbyname(hostname);
	if (host == NULL)
	{
		putErrmsg("tcpclo4: can't resolve hostname.", hostname);
		close(state->sock);
		state->sock = -1;
		return -1;
	}
	
	/* Prepare address */
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_port = htons(port);
	memcpy(&address.sin_addr.s_addr, host->h_addr_list[0], host->h_length);
	
	/* Connect */
	result = connect(state->sock, (struct sockaddr *) &address, sizeof(address));
	if (result < 0)
	{
		putSysErrmsg("tcpclo4: can't connect to peer", hostname);
		close(state->sock);
		state->sock = -1;
		return -1;
	}
	
	state->connected = 1;
	state->lastActivity = time(NULL);
	
	writeMemoNote("[i] tcpclo4: connected to", hostname);
	return 0;
}

/* Negotiate TCPCLv4 session with peer */
static int tcpclo4_negotiate_session(Tcpcl4OutductState *state)
{
	/* RFC 9174 compliant session negotiation */
	Tcpcl4ContactHeaderFixed ourHeader;
	Tcpcl4ContactHeaderFixed peerHeader;
	ssize_t bytesSent, bytesReceived;

	/* Step 1: Send our contact header (6 bytes) */
	memcpy(ourHeader.magic, TCPCL4_MAGIC, TCPCL4_MAGIC_LEN);
	ourHeader.version = TCPCL4_VERSION;
	ourHeader.flags = 0;  /* No TLS */

	bytesSent = send(state->sock, &ourHeader, sizeof(ourHeader), 0);
	if (bytesSent != sizeof(ourHeader))
	{
		putSysErrmsg("tcpclo4: failed to send contact header", NULL);
		return -1;
	}

	/* Step 2: Receive peer's contact header (6 bytes) */
	bytesReceived = recv(state->sock, &peerHeader, sizeof(peerHeader), 0);
	if (bytesReceived != sizeof(peerHeader))
	{
		putSysErrmsg("tcpclo4: failed to receive contact header", NULL);
		return -1;
	}

	/* Validate magic and version */
	if (memcmp(peerHeader.magic, TCPCL4_MAGIC, TCPCL4_MAGIC_LEN) != 0 ||
	    peerHeader.version != TCPCL4_VERSION)
	{
		putErrmsg("tcpclo4: invalid contact header from peer", NULL);
		return -1;
	}

	writeMemo("[i] tcpclo4: contact header exchanged");

	/* Step 3: Send our SESS_INIT message (RFC 9174 Section 4.2) */
	if (tcpcl4_send_session_init(state->sock, &state->localConfig) < 0)
	{
		putErrmsg("tcpclo4: failed to send SESS_INIT", NULL);
		return -1;
	}

	/* Step 4: Receive peer's SESS_INIT message */
	if (tcpcl4_recv_session_init(state->sock, &state->peerConfig) < 0)
	{
		putErrmsg("tcpclo4: failed to receive SESS_INIT", NULL);
		return -1;
	}

	/* Session fully established after SESS_INIT exchange */
	state->sessionEstablished = 1;
	state->lastActivity = time(NULL);

	writeMemo("[i] tcpclo4: RFC 9174 session established");
	return 0;
}

/* Bundle transmission thread */
static void* tcpclo4_sender_thread(void *arg)
{
	Tcpcl4OutductState	*state = (Tcpcl4OutductState *) arg;
	Sdr			sdr;
	Object			bundleZco;
	BpAncillaryData		ancillaryData;
	int			stewardship = 0;
	time_t			currentTime;
	
	writeMemoNote("[i] tcpclo4 sender thread starting for", state->ductName);
	
	sdr = getIonsdr();
	
	/* Main transmission loop */
	while (state->connected && state->sessionEstablished)
	{
		/* Check for bundle to send */
		if (bpDequeue(state->vduct, &bundleZco, &ancillaryData, stewardship) < 0)
		{
			putErrmsg("tcpclo4: bundle dequeue failed.", NULL);
			break;
		}
		
		if (bundleZco == 0)  /* No bundle available */
		{
			/* Check for keepalive timeout */
			currentTime = time(NULL);
			if (currentTime - state->lastActivity >= state->localConfig.keepalive_interval)
			{
				if (tcpcl4_send_keepalive(state->sock) == 0)
				{
					state->lastActivity = currentTime;
				}
				else
				{
					putErrmsg("tcpclo4: keepalive failed.", NULL);
					break;
				}
			}
			
			/* Brief pause before checking again */
			snooze(1);
			continue;
		}
		
		/* Send the bundle */
		if (tcpclo4_send_bundle(state, bundleZco, &ancillaryData) < 0)
		{
			putErrmsg("tcpclo4: bundle transmission failed.", NULL);
			
			/* Return bundle to limbo */
			CHKZERO(sdr_begin_xn(sdr));
			bpHandleXmitFailure(bundleZco);
			sdr_end_xn(sdr);
			break;
		}
		
		state->lastActivity = time(NULL);
	}
	
	/* Send session termination */
	if (state->connected)
	{
		tcpcl4_send_session_term(state->sock, TCPCL4_TERM_IDLE_TIMEOUT);
	}
	
	writeMemoNote("[i] tcpclo4 sender thread stopping for", state->ductName);
	return NULL;
}

/* Send a bundle using RFC 9174 XFER_SEGMENT message */
static int tcpclo4_send_bundle(Tcpcl4OutductState *state, Object bundleZco,
		BpAncillaryData *ancillaryData)
{
	Sdr		sdr = getIonsdr();
	ZcoReader	reader;
	vast		bundleLength;
	char		buffer[65536];  /* 64KB buffer for bundle data */
	uint8_t		header[64];     /* XFER_SEGMENT header */
	size_t		header_offset = 0;
	size_t		cbor_len;
	uint64_t	transfer_id;
	uint8_t		flags;
	ssize_t		bytesSent;
	vast		bytesRemaining;
	vast		chunkSize;
	vast		bytesRead;

	/* Get bundle length */
	CHKZERO(sdr_begin_xn(sdr));
	bundleLength = zco_length(sdr, bundleZco);
	sdr_end_xn(sdr);

	if (bundleLength <= 0)
	{
		putErrmsg("tcpclo4: invalid bundle length.", NULL);
		return -1;
	}

	writeMemoNote("[i] tcpclo4: sending bundle of length", itoa((int)bundleLength));

	/* Assign transfer ID */
	transfer_id = state->nextTransferID++;

	/* Build RFC 9174 XFER_SEGMENT message header */

	/* Message type: XFER_SEGMENT (0x01) */
	header[header_offset++] = TCPCL4_MSG_XFER_SEGMENT;

	/* Flags: START | END for single-segment bundle */
	flags = TCPCL4_XFER_FLAG_START | TCPCL4_XFER_FLAG_END;
	header[header_offset++] = flags;

	writeMemoNote("[i] tcpclo4: XFER_SEGMENT transfer_id", itoa((int)transfer_id));
	writeMemoNote("[i] tcpclo4: XFER_SEGMENT flags", itoa(flags));

	/* Transfer ID (CBOR encoded) */
	if (tcpcl4_encode_cbor_uint(transfer_id, header + header_offset,
			sizeof(header) - header_offset, &cbor_len) < 0)
	{
		putErrmsg("tcpclo4: failed to encode transfer ID", NULL);
		return -1;
	}
	header_offset += cbor_len;

	/* Extension items length = 0 (CBOR encoded as single byte 0x00) */
	header[header_offset++] = 0x00;

	writeMemoNote("[i] tcpclo4: XFER_SEGMENT header size", itoa((int)header_offset));

	/* Send XFER_SEGMENT header */
	bytesSent = send(state->sock, header, header_offset, 0);
	if (bytesSent != (ssize_t)header_offset)
	{
		if (bytesSent < 0)
		{
			putSysErrmsg("tcpclo4: failed to send XFER_SEGMENT header", NULL);
		}
		else
		{
			putErrmsg("tcpclo4: partial XFER_SEGMENT header send", NULL);
		}
		return -1;
	}

	/* Initialize ZCO reader for bundle data */
	CHKZERO(sdr_begin_xn(sdr));
	zco_start_transmitting(bundleZco, &reader);
	sdr_end_xn(sdr);

	/* Send bundle data in chunks */
	bytesRemaining = bundleLength;
	while (bytesRemaining > 0)
	{
		chunkSize = bytesRemaining;
		if (chunkSize > 65536)
		{
			chunkSize = 65536;
		}

		/* Read chunk from ZCO */
		CHKZERO(sdr_begin_xn(sdr));
		bytesRead = zco_transmit(sdr, &reader, chunkSize, buffer);
		sdr_end_xn(sdr);

		if (bytesRead != chunkSize)
		{
			putErrmsg("tcpclo4: bundle read error.", NULL);
			return -1;
		}

		/* Send chunk over TCP */
		bytesSent = send(state->sock, buffer, (size_t)bytesRead, 0);
		if (bytesSent != bytesRead)
		{
			if (bytesSent < 0)
			{
				putSysErrmsg("tcpclo4: failed to send bundle data", NULL);
			}
			else
			{
				putErrmsg("tcpclo4: partial bundle data send", NULL);
			}
			return -1;
		}

		bytesRemaining -= bytesRead;
	}

	/* Bundle transmitted successfully */
	writeMemo("[i] tcpclo4: bundle sent successfully");

	CHKZERO(sdr_begin_xn(sdr));
	if (bpHandleXmitSuccess(bundleZco) < 0)
	{
		putErrmsg("tcpclo4: can't handle xmit success", NULL);
		sdr_end_xn(sdr);
		return -1;
	}
	sdr_end_xn(sdr);

	return 0;
}

/* Cleanup outduct state */
static void tcpclo4_cleanup_state(Tcpcl4OutductState *state)
{
	LystElt		elt;
	Tcpcl4Transfer	*transfer;
	
	if (state == NULL)
		return;
	
	/* Stop sender thread */
	if (state->hasSenderThread)
	{
		pthread_cancel(state->senderThread);
		pthread_join(state->senderThread, NULL);
		state->hasSenderThread = 0;
	}
	
	/* Close socket */
	if (state->sock >= 0)
	{
		close(state->sock);
		state->sock = -1;
	}
	
	state->connected = 0;
	
	/* Cleanup transfers */
	if (state->transfers != NULL)
	{
		pthread_mutex_lock(&state->mutex);
		while ((elt = lyst_first(state->transfers)) != NULL)
		{
			transfer = (Tcpcl4Transfer *) lyst_data(elt);
			lyst_delete(elt);
			tcpcl4_destroy_transfer(transfer);
		}
		lyst_destroy(state->transfers);
		state->transfers = NULL;
		pthread_mutex_unlock(&state->mutex);
	}
	
	/* Cleanup mutex */
	if (state->hasMutex)
	{
		pthread_mutex_destroy(&state->mutex);
		state->hasMutex = 0;
	}
	
	/* Cleanup configs */
	tcpcl4_free_config(&state->localConfig);
	tcpcl4_free_config(&state->peerConfig);
}