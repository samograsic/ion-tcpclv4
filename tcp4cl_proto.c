/*
	tcp4cl_proto.c:	RFC 9174 (TCPCLv4) message encoders and
			parsers.  No ION dependencies; see tcp4cl.h.
									*/
#include "tcp4cl.h"
#include <string.h>

int	tcp4cl_encode_contact(uint8_t *buf, int canTls)
{
	if (buf == NULL) return -1;
	memcpy(buf, TCP4CL_MAGIC, TCP4CL_MAGIC_LEN);
	buf[4] = TCP4CL_VERSION;
	buf[5] = canTls ? TCP4CL_CONTACT_CAN_TLS : 0;
	return TCP4CL_CONTACT_HDR_LEN;
}

int	tcp4cl_check_contact(const uint8_t *hdr)
{
	if (hdr == NULL) return -1;
	if (memcmp(hdr, TCP4CL_MAGIC, TCP4CL_MAGIC_LEN) != 0) return -1;
	if (hdr[4] != TCP4CL_VERSION) return 0;
	return 1;
}

int	tcp4cl_encode_sess_init(uint8_t *buf, size_t bufLen,
		uint16_t keepalive, uint64_t segmentMru,
		uint64_t transferMru, const char *nodeId)
{
	size_t	idLen = nodeId ? strlen(nodeId) : 0;
	size_t	total = TCP4CL_SESS_INIT_FIXED_LEN + idLen + 4;
	uint8_t	*p = buf;

	if (buf == NULL || idLen > 0xFFFF || bufLen < total) return -1;
	*p++ = TCP4CL_SESS_INIT;
	tcp4cl_put_u16(p, keepalive);		p += 2;
	tcp4cl_put_u64(p, segmentMru);		p += 8;
	tcp4cl_put_u64(p, transferMru);		p += 8;
	tcp4cl_put_u16(p, (uint16_t) idLen);	p += 2;
	if (idLen > 0)
	{
		memcpy(p, nodeId, idLen);
		p += idLen;
	}

	tcp4cl_put_u32(p, 0);			p += 4;	/* No exts. */
	return (int) (p - buf);
}

int	tcp4cl_encode_xfer_seg_hdr(uint8_t *buf, uint8_t flags,
		uint64_t transferId, uint64_t totalLength, uint64_t dataLength)
{
	uint8_t	*p = buf;

	if (buf == NULL) return -1;
	*p++ = TCP4CL_XFER_SEGMENT;
	*p++ = flags;
	tcp4cl_put_u64(p, transferId);		p += 8;
	if (flags & TCP4CL_SEG_START)
	{
		/*	Transfer Length extension SHOULD NOT be sent
		 *	for single-segment transfers (5.2.5.1).	*/

		if (totalLength > 0 && !(flags & TCP4CL_SEG_END))
		{
			tcp4cl_put_u32(p, TCP4CL_EXT_ITEM_HDR_LEN + 8);
			p += 4;
			*p++ = 0;	/*	Not critical.		*/
			tcp4cl_put_u16(p, TCP4CL_XFER_EXT_TRANSFER_LENGTH);
			p += 2;
			tcp4cl_put_u16(p, 8);		p += 2;
			tcp4cl_put_u64(p, totalLength);	p += 8;
		}
		else
		{
			tcp4cl_put_u32(p, 0);		p += 4;
		}
	}

	tcp4cl_put_u64(p, dataLength);		p += 8;
	return (int) (p - buf);
}

int	tcp4cl_encode_xfer_ack(uint8_t *buf, uint8_t flags,
		uint64_t transferId, uint64_t ackedLength)
{
	if (buf == NULL) return -1;
	buf[0] = TCP4CL_XFER_ACK;
	buf[1] = flags;
	tcp4cl_put_u64(buf + 2, transferId);
	tcp4cl_put_u64(buf + 10, ackedLength);
	return TCP4CL_XFER_ACK_LEN;
}

int	tcp4cl_encode_xfer_refuse(uint8_t *buf, uint8_t reason,
		uint64_t transferId)
{
	if (buf == NULL) return -1;
	buf[0] = TCP4CL_XFER_REFUSE;
	buf[1] = reason;
	tcp4cl_put_u64(buf + 2, transferId);
	return TCP4CL_XFER_REFUSE_LEN;
}

int	tcp4cl_encode_sess_term(uint8_t *buf, uint8_t flags, uint8_t reason)
{
	if (buf == NULL) return -1;
	buf[0] = TCP4CL_SESS_TERM;
	buf[1] = flags;
	buf[2] = reason;
	return TCP4CL_SESS_TERM_LEN;
}

int	tcp4cl_encode_msg_reject(uint8_t *buf, uint8_t reason,
		uint8_t rejectedHeader)
{
	if (buf == NULL) return -1;
	buf[0] = TCP4CL_MSG_REJECT;
	buf[1] = reason;
	buf[2] = rejectedHeader;
	return TCP4CL_MSG_REJECT_LEN;
}

int	tcp4cl_parse_sess_exts(const uint8_t *items, uint32_t len,
		Tcp4SessInit *si)
{
	uint32_t	off = 0;
	uint16_t	itemLen;

	while (off < len)
	{
		if (len - off < TCP4CL_EXT_ITEM_HDR_LEN) return -1;
		itemLen = tcp4cl_get_u16(items + off + 3);
		if (len - off - TCP4CL_EXT_ITEM_HDR_LEN < itemLen) return -1;

		/*	No session extension types are defined by
		 *	RFC 9174, so every item is unknown to us.	*/

		if (items[off] & TCP4CL_EXT_FLAG_CRITICAL)
		{
			if (si) si->unknownCriticalExt = 1;
		}

		off += TCP4CL_EXT_ITEM_HDR_LEN + itemLen;
	}

	return 0;
}

int	tcp4cl_parse_xfer_exts(const uint8_t *items, uint32_t len,
		uint64_t *transferLength, int *unknownCritical)
{
	uint32_t	off = 0;
	uint8_t		flags;
	uint16_t	type;
	uint16_t	itemLen;
	int		sawLength = 0;

	while (off < len)
	{
		if (len - off < TCP4CL_EXT_ITEM_HDR_LEN) return -1;
		flags = items[off];
		type = tcp4cl_get_u16(items + off + 1);
		itemLen = tcp4cl_get_u16(items + off + 3);
		if (len - off - TCP4CL_EXT_ITEM_HDR_LEN < itemLen) return -1;
		if (type == TCP4CL_XFER_EXT_TRANSFER_LENGTH)
		{
			if (sawLength || itemLen != 8) return -1;
			sawLength = 1;
			if (transferLength)
			{
				*transferLength = tcp4cl_get_u64(items + off
						+ TCP4CL_EXT_ITEM_HDR_LEN);
			}
		}
		else if (flags & TCP4CL_EXT_FLAG_CRITICAL)
		{
			if (unknownCritical) *unknownCritical = 1;
		}

		off += TCP4CL_EXT_ITEM_HDR_LEN + itemLen;
	}

	return 0;
}

const char	*tcp4cl_msg_name(uint8_t type)
{
	switch (type)
	{
	case TCP4CL_XFER_SEGMENT:	return "XFER_SEGMENT";
	case TCP4CL_XFER_ACK:		return "XFER_ACK";
	case TCP4CL_XFER_REFUSE:	return "XFER_REFUSE";
	case TCP4CL_KEEPALIVE:		return "KEEPALIVE";
	case TCP4CL_SESS_TERM:		return "SESS_TERM";
	case TCP4CL_MSG_REJECT:		return "MSG_REJECT";
	case TCP4CL_SESS_INIT:		return "SESS_INIT";
	default:			return "unknown";
	}
}

const char	*tcp4cl_term_reason_name(uint8_t reason)
{
	switch (reason)
	{
	case TCP4CL_TERM_UNKNOWN:		return "Unknown";
	case TCP4CL_TERM_IDLE_TIMEOUT:		return "Idle timeout";
	case TCP4CL_TERM_VERSION_MISMATCH:	return "Version mismatch";
	case TCP4CL_TERM_BUSY:			return "Busy";
	case TCP4CL_TERM_CONTACT_FAILURE:	return "Contact Failure";
	case TCP4CL_TERM_RESOURCE_EXHAUSTION:	return "Resource Exhaustion";
	default:				return "Unknown";
	}
}

const char	*tcp4cl_refuse_reason_name(uint8_t reason)
{
	switch (reason)
	{
	case TCP4CL_REFUSE_UNKNOWN:		return "Unknown";
	case TCP4CL_REFUSE_COMPLETED:		return "Completed";
	case TCP4CL_REFUSE_NO_RESOURCES:	return "No Resources";
	case TCP4CL_REFUSE_RETRANSMIT:		return "Retransmit";
	case TCP4CL_REFUSE_NOT_ACCEPTABLE:	return "Not Acceptable";
	case TCP4CL_REFUSE_EXT_FAILURE:		return "Extension Failure";
	case TCP4CL_REFUSE_SESS_TERMINATING:	return "Session Terminating";
	default:				return "Unknown";
	}
}
