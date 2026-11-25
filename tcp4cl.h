/*
	tcp4cl.h:	RFC 9174 (TCPCLv4) wire-protocol definitions and
			encode/decode helpers for the ION TCPCLv4
			convergence-layer adapter.

	This header (and tcp4cl_proto.c) has no ION dependencies so
	that the wire format can be unit tested in isolation.

	All multi-octet fields are big-endian (network byte order),
	fixed width, exactly as specified in RFC 9174 sections 4-6.
	TCPCLv4 does NOT use CBOR or SDNVs anywhere on the wire.

	Author: Samo Grasic, LateLab AB, Sweden
									*/
#ifndef _TCP4CL_H_
#define _TCP4CL_H_

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*	Contact Header (RFC 9174 section 4.2)				*/

#define TCP4CL_MAGIC			"dtn!"
#define TCP4CL_MAGIC_LEN		4
#define TCP4CL_VERSION			4
#define TCP4CL_CONTACT_HDR_LEN		6
#define TCP4CL_CONTACT_CAN_TLS		0x01

/*	Message types (RFC 9174 section 9.5)				*/

#define TCP4CL_XFER_SEGMENT		0x01
#define TCP4CL_XFER_ACK			0x02
#define TCP4CL_XFER_REFUSE		0x03
#define TCP4CL_KEEPALIVE		0x04
#define TCP4CL_SESS_TERM		0x05
#define TCP4CL_MSG_REJECT		0x06
#define TCP4CL_SESS_INIT		0x07

/*	XFER_SEGMENT / XFER_ACK flags (section 5.2.2, Table 5)		*/

#define TCP4CL_SEG_END			0x01
#define TCP4CL_SEG_START		0x02

/*	SESS_TERM flags (section 6.1, Table 8)				*/

#define TCP4CL_TERM_REPLY		0x01

/*	SESS_TERM reason codes (section 6.1, Table 9)			*/

#define TCP4CL_TERM_UNKNOWN		0x00
#define TCP4CL_TERM_IDLE_TIMEOUT	0x01
#define TCP4CL_TERM_VERSION_MISMATCH	0x02
#define TCP4CL_TERM_BUSY		0x03
#define TCP4CL_TERM_CONTACT_FAILURE	0x04
#define TCP4CL_TERM_RESOURCE_EXHAUSTION	0x05

/*	XFER_REFUSE reason codes (section 5.2.4, Table 6)		*/

#define TCP4CL_REFUSE_UNKNOWN		0x00
#define TCP4CL_REFUSE_COMPLETED		0x01
#define TCP4CL_REFUSE_NO_RESOURCES	0x02
#define TCP4CL_REFUSE_RETRANSMIT	0x03
#define TCP4CL_REFUSE_NOT_ACCEPTABLE	0x04
#define TCP4CL_REFUSE_EXT_FAILURE	0x05
#define TCP4CL_REFUSE_SESS_TERMINATING	0x06

/*	MSG_REJECT reason codes (section 5.1.2, Table 4)		*/

#define TCP4CL_REJECT_UNKNOWN_TYPE	0x01
#define TCP4CL_REJECT_UNSUPPORTED	0x02
#define TCP4CL_REJECT_UNEXPECTED	0x03

/*	Extension items (sections 4.8 and 5.2.5)			*/

#define TCP4CL_EXT_FLAG_CRITICAL	0x01
#define TCP4CL_EXT_ITEM_HDR_LEN		5	/*	flags+type+len	*/
#define TCP4CL_XFER_EXT_TRANSFER_LENGTH	0x0001

/*	Fixed-size portions of messages, INCLUDING the type octet.	*/

#define TCP4CL_SESS_INIT_FIXED_LEN	(1 + 2 + 8 + 8 + 2)
#define TCP4CL_XFER_SEG_FIXED_LEN	(1 + 1 + 8)
#define TCP4CL_XFER_ACK_LEN		(1 + 1 + 8 + 8)
#define TCP4CL_XFER_REFUSE_LEN		(1 + 1 + 8)
#define TCP4CL_SESS_TERM_LEN		(1 + 1 + 1)
#define TCP4CL_MSG_REJECT_LEN		(1 + 1 + 1)
#define TCP4CL_KEEPALIVE_LEN		1

/*	Largest XFER_SEGMENT header we ever emit: fixed part, ext
 *	items length, one Transfer Length extension item, data
 *	length.								*/

#define TCP4CL_XFER_SEG_MAX_HDR_LEN	(TCP4CL_XFER_SEG_FIXED_LEN + 4 \
					+ TCP4CL_EXT_ITEM_HDR_LEN + 8 + 8)

/*	Big-endian helpers.						*/

static inline void	tcp4cl_put_u16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t) (v >> 8);
	p[1] = (uint8_t) v;
}

static inline void	tcp4cl_put_u32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t) (v >> 24);
	p[1] = (uint8_t) (v >> 16);
	p[2] = (uint8_t) (v >> 8);
	p[3] = (uint8_t) v;
}

static inline void	tcp4cl_put_u64(uint8_t *p, uint64_t v)
{
	tcp4cl_put_u32(p, (uint32_t) (v >> 32));
	tcp4cl_put_u32(p + 4, (uint32_t) v);
}

static inline uint16_t	tcp4cl_get_u16(const uint8_t *p)
{
	return (uint16_t) ((p[0] << 8) | p[1]);
}

static inline uint32_t	tcp4cl_get_u32(const uint8_t *p)
{
	return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16)
		| ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

static inline uint64_t	tcp4cl_get_u64(const uint8_t *p)
{
	return ((uint64_t) tcp4cl_get_u32(p) << 32) | tcp4cl_get_u32(p + 4);
}

/*	Parsed SESS_INIT (section 4.6).					*/

typedef struct
{
	uint16_t	keepalive;
	uint64_t	segmentMru;
	uint64_t	transferMru;
	char		nodeId[1024];	/*	NUL-terminated.		*/
	int		nodeIdTruncated;/*	Boolean.		*/
	int		unknownCriticalExt;	/*	Boolean.	*/
} Tcp4SessInit;

/*	Encoders.  Each writes into buf (which must be large enough
 *	for the documented length) and returns the number of octets
 *	written, or -1 on invalid arguments.				*/

extern int	tcp4cl_encode_contact(uint8_t *buf, int canTls);

/*	Encodes SESS_INIT with no session extension items.  bufLen
 *	must be at least TCP4CL_SESS_INIT_FIXED_LEN + strlen(nodeId)
 *	+ 4.								*/
extern int	tcp4cl_encode_sess_init(uint8_t *buf, size_t bufLen,
			uint16_t keepalive, uint64_t segmentMru,
			uint64_t transferMru, const char *nodeId);

/*	Encodes an XFER_SEGMENT header (everything up to but not
 *	including the data octets).  If flags contains START, the
 *	transfer extension items length is emitted and, if
 *	totalLength is non-zero, a Transfer Length extension item
 *	(section 5.2.5.1) is included.  buf must be at least
 *	TCP4CL_XFER_SEG_MAX_HDR_LEN octets.				*/
extern int	tcp4cl_encode_xfer_seg_hdr(uint8_t *buf, uint8_t flags,
			uint64_t transferId, uint64_t totalLength,
			uint64_t dataLength);

extern int	tcp4cl_encode_xfer_ack(uint8_t *buf, uint8_t flags,
			uint64_t transferId, uint64_t ackedLength);
extern int	tcp4cl_encode_xfer_refuse(uint8_t *buf, uint8_t reason,
			uint64_t transferId);
extern int	tcp4cl_encode_sess_term(uint8_t *buf, uint8_t flags,
			uint8_t reason);
extern int	tcp4cl_encode_msg_reject(uint8_t *buf, uint8_t reason,
			uint8_t rejectedHeader);

/*	Validates a received Contact Header.  Returns 1 if magic and
 *	version are good, 0 if magic is good but the version is not
 *	4, -1 if the magic is wrong.					*/
extern int	tcp4cl_check_contact(const uint8_t *hdr);

/*	Parses the session extension items block of a SESS_INIT.
 *	Sets si->unknownCriticalExt if any item is critical (all
 *	session extension types are unknown to us).  Returns 0 on
 *	success, -1 if the items list is malformed (item lengths
 *	disagree with the block length).				*/
extern int	tcp4cl_parse_sess_exts(const uint8_t *items, uint32_t len,
			Tcp4SessInit *si);

/*	Parses the transfer extension items block of a START
 *	XFER_SEGMENT.  *transferLength is set from a Transfer Length
 *	extension if one is present (else left untouched), and
 *	*unknownCritical is set to 1 if an unrecognized item has the
 *	CRITICAL flag set.  Returns 0 on success, -1 if malformed
 *	(including multiple Transfer Length items, section 5.2.5.1).	*/
extern int	tcp4cl_parse_xfer_exts(const uint8_t *items, uint32_t len,
			uint64_t *transferLength, int *unknownCritical);

/*	Human-readable names, for logging.				*/
extern const char	*tcp4cl_msg_name(uint8_t type);
extern const char	*tcp4cl_term_reason_name(uint8_t reason);
extern const char	*tcp4cl_refuse_reason_name(uint8_t reason);

/*	Node IDs (RFC 9171 section 4.2.5.2, RFC 9758), as used for
 *	NODE-ID certificate authentication (RFC 9174 section 4.4.1).
 *
 *	tcp4cl_is_node_id returns 1 if uri is a node ID: "ipn:N.0" or
 *	"ipn:A.N.0" (decimal, no leading zeros) or "dtn://name/".
 *
 *	tcp4cl_node_id_equal returns 1 if a and b are both node IDs
 *	that name the same node after scheme-based normalization
 *	(case-insensitive scheme; "ipn:N.0" == "ipn:0.N.0").		*/

extern int	tcp4cl_is_node_id(const char *uri);
extern int	tcp4cl_node_id_equal(const char *a, const char *b);

/*	Writes the normalized form of a node ID ("ipn:N.0" when the
 *	allocator is 0, "ipn:A.N.0" otherwise, "dtn://name/") into
 *	buf.  Returns 0, or -1 if uri is not a node ID or buf is too
 *	small.								*/

extern int	tcp4cl_node_id_canonical(const char *uri, char *buf,
			size_t len);

#ifdef __cplusplus
}
#endif

#endif	/* _TCP4CL_H_ */
