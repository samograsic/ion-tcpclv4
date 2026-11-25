/*
	test_proto.c:	unit tests for the TCPCLv4 wire encoders and
			parsers in tcp4cl_proto.c.  Expected octets are
			written out by hand from the message layouts in
			RFC 9174 sections 4.2, 4.6, 5.1, 5.2 and 6.1.

	Author: Samo Grasic, LateLab AB, Sweden
									*/
#include "tcp4cl.h"
#include <stdio.h>
#include <string.h>

static int	failures;
static int	checks;

#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
	printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static int	same(const uint8_t *a, const uint8_t *b, int len)
{
	return memcmp(a, b, len) == 0;
}

static void	test_contact(void)
{
	uint8_t	buf[6];
	uint8_t	expect[] = { 'd', 't', 'n', '!', 0x04, 0x00 };
	uint8_t	tls[] = { 'd', 't', 'n', '!', 0x04, 0x01 };
	uint8_t	v3[] = { 'd', 't', 'n', '!', 0x03, 0x00 };
	uint8_t	bad[] = { 'D', 'T', 'N', '!', 0x04, 0x00 };

	CHECK(tcp4cl_encode_contact(buf, 0) == 6);
	CHECK(same(buf, expect, 6));
	CHECK(tcp4cl_encode_contact(buf, 1) == 6);
	CHECK(same(buf, tls, 6));
	CHECK(tcp4cl_check_contact(expect) == 1);
	CHECK(tcp4cl_check_contact(v3) == 0);
	CHECK(tcp4cl_check_contact(bad) == -1);
}

static void	test_sess_init(void)
{
	uint8_t	buf[64];
	uint8_t	expect[] = {
		0x07,					/* type	*/
		0x00, 0x0f,				/* ka 15	*/
		0, 0, 0, 0, 0, 0x10, 0x00, 0x00,	/* seg MRU	*/
		0, 0, 0, 0, 0x40, 0x00, 0x00, 0x00,	/* xfer MRU	*/
		0x00, 0x07,				/* id len	*/
		'i', 'p', 'n', ':', '2', '.', '0',
		0x00, 0x00, 0x00, 0x00			/* no exts	*/
	};
	int	n;

	n = tcp4cl_encode_sess_init(buf, sizeof buf, 15, 0x100000,
			0x40000000, "ipn:2.0");
	CHECK(n == (int) sizeof expect);
	CHECK(same(buf, expect, sizeof expect));
	CHECK(tcp4cl_encode_sess_init(buf, 10, 15, 1, 1, "ipn:2.0") == -1);

	/*	Zero-length Node ID is allowed (RFC 9174 4.6).		*/
	n = tcp4cl_encode_sess_init(buf, sizeof buf, 0, 1, 1, "");
	CHECK(n == TCP4CL_SESS_INIT_FIXED_LEN + 4);
	CHECK(buf[19] == 0 && buf[20] == 0);
}

static void	test_xfer_segment(void)
{
	uint8_t	buf[TCP4CL_XFER_SEG_MAX_HDR_LEN];
	uint8_t	single[] = {
		0x01, 0x03,				/* START|END	*/
		0, 0, 0, 0, 0, 0, 0, 0x2a,		/* xfer id 42	*/
		0, 0, 0, 0,				/* ext len 0	*/
		0, 0, 0, 0, 0, 0, 0x01, 0x00		/* data 256	*/
	};
	uint8_t	first[] = {
		0x01, 0x02,				/* START	*/
		0, 0, 0, 0, 0, 0, 0, 0x01,
		0, 0, 0, 0x0d,				/* ext len 13	*/
		0x00, 0x00, 0x01, 0x00, 0x08,		/* TL item hdr	*/
		0, 0, 0, 0, 0, 0x01, 0x86, 0xa0,	/* total 100000	*/
		0, 0, 0, 0, 0, 0, 0x10, 0x00		/* data 4096	*/
	};
	uint8_t	middle[] = {
		0x01, 0x00,
		0, 0, 0, 0, 0, 0, 0, 0x01,
		0, 0, 0, 0, 0, 0, 0x10, 0x00		/* no ext len	*/
	};
	uint8_t	last[] = {
		0x01, 0x01,				/* END		*/
		0, 0, 0, 0, 0, 0, 0, 0x01,
		0, 0, 0, 0, 0, 0, 0x06, 0xa0
	};
	int	n;

	n = tcp4cl_encode_xfer_seg_hdr(buf, TCP4CL_SEG_START | TCP4CL_SEG_END,
			42, 256, 256);
	CHECK(n == (int) sizeof single);
	CHECK(same(buf, single, sizeof single));

	n = tcp4cl_encode_xfer_seg_hdr(buf, TCP4CL_SEG_START, 1, 100000, 4096);
	CHECK(n == (int) sizeof first);
	CHECK(same(buf, first, sizeof first));
	CHECK(n <= TCP4CL_XFER_SEG_MAX_HDR_LEN);

	n = tcp4cl_encode_xfer_seg_hdr(buf, 0, 1, 100000, 4096);
	CHECK(n == (int) sizeof middle);
	CHECK(same(buf, middle, sizeof middle));

	n = tcp4cl_encode_xfer_seg_hdr(buf, TCP4CL_SEG_END, 1, 100000, 1696);
	CHECK(n == (int) sizeof last);
	CHECK(same(buf, last, sizeof last));
}

static void	test_small_messages(void)
{
	uint8_t	buf[32];
	uint8_t	ack[] = {
		0x02, 0x01,
		0, 0, 0, 0, 0, 0, 0, 0x07,
		0, 0, 0, 0, 0, 0, 0x07, 0x08		/* 1800	*/
	};
	uint8_t	refuse[] = { 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0x09 };
	uint8_t	term[] = { 0x05, 0x01, 0x01 };
	uint8_t	reject[] = { 0x06, 0x01, 0x99 };

	CHECK(tcp4cl_encode_xfer_ack(buf, TCP4CL_SEG_END, 7, 1800) == 18);
	CHECK(same(buf, ack, sizeof ack));
	CHECK(tcp4cl_encode_xfer_refuse(buf, TCP4CL_REFUSE_NOT_ACCEPTABLE, 9)
			== 10);
	CHECK(same(buf, refuse, sizeof refuse));
	CHECK(tcp4cl_encode_sess_term(buf, TCP4CL_TERM_REPLY,
			TCP4CL_TERM_IDLE_TIMEOUT) == 3);
	CHECK(same(buf, term, sizeof term));
	CHECK(tcp4cl_encode_msg_reject(buf, TCP4CL_REJECT_UNKNOWN_TYPE, 0x99)
			== 3);
	CHECK(same(buf, reject, sizeof reject));
}

static void	test_ext_parsing(void)
{
	Tcp4SessInit	si;
	uint64_t	tl = 0;
	int		crit = 0;
	uint8_t		benign[] = { 0x00, 0x12, 0x34, 0x00, 0x02, 0xaa, 0xbb };
	uint8_t		critical[] = { 0x01, 0x12, 0x34, 0x00, 0x00 };
	uint8_t		shortItem[] = { 0x00, 0x12, 0x34, 0x00, 0x05, 0xaa };
	uint8_t		tlen[] = { 0x00, 0x00, 0x01, 0x00, 0x08,
				   0, 0, 0, 0, 0, 0, 0x30, 0x39 };
	uint8_t		twoTl[26];

	memset(&si, 0, sizeof si);
	CHECK(tcp4cl_parse_sess_exts(benign, sizeof benign, &si) == 0);
	CHECK(si.unknownCriticalExt == 0);
	CHECK(tcp4cl_parse_sess_exts(critical, sizeof critical, &si) == 0);
	CHECK(si.unknownCriticalExt == 1);
	CHECK(tcp4cl_parse_sess_exts(shortItem, sizeof shortItem, &si) == -1);
	CHECK(tcp4cl_parse_sess_exts(benign, 3, &si) == -1);

	CHECK(tcp4cl_parse_xfer_exts(tlen, sizeof tlen, &tl, &crit) == 0);
	CHECK(tl == 12345 && crit == 0);
	CHECK(tcp4cl_parse_xfer_exts(critical, sizeof critical, &tl, &crit)
			== 0);
	CHECK(crit == 1);
	memcpy(twoTl, tlen, 13);
	memcpy(twoTl + 13, tlen, 13);
	CHECK(tcp4cl_parse_xfer_exts(twoTl, sizeof twoTl, &tl, &crit) == -1);
}

static void	test_endian(void)
{
	uint8_t	b[8];

	tcp4cl_put_u64(b, 0x0102030405060708ULL);
	CHECK(b[0] == 1 && b[7] == 8);
	CHECK(tcp4cl_get_u64(b) == 0x0102030405060708ULL);
	tcp4cl_put_u16(b, 0xBEEF);
	CHECK(tcp4cl_get_u16(b) == 0xBEEF);
	tcp4cl_put_u32(b, 0xDEADBEEF);
	CHECK(tcp4cl_get_u32(b) == 0xDEADBEEF);
}

static void	test_node_ids(void)
{
	CHECK(tcp4cl_is_node_id("ipn:2.0"));
	CHECK(tcp4cl_is_node_id("ipn:977.2.0"));
	CHECK(tcp4cl_is_node_id("dtn://node-a/"));
	CHECK(!tcp4cl_is_node_id("ipn:2.7"));		/*	Not service 0.	*/
	CHECK(!tcp4cl_is_node_id("ipn:02.0"));		/*	Leading zero.	*/
	CHECK(!tcp4cl_is_node_id("ipn:2"));
	CHECK(!tcp4cl_is_node_id("ipn:1.2.3.0"));
	CHECK(!tcp4cl_is_node_id("ipn:18446744073709551616.0"));
	CHECK(!tcp4cl_is_node_id("dtn://node-a/svc"));
	CHECK(!tcp4cl_is_node_id("dtn://node-a"));
	CHECK(!tcp4cl_is_node_id("dtn:none"));
	CHECK(!tcp4cl_is_node_id("http://x/"));
	CHECK(tcp4cl_node_id_equal("ipn:2.0", "ipn:2.0"));
	CHECK(tcp4cl_node_id_equal("ipn:2.0", "ipn:0.2.0"));
	CHECK(tcp4cl_node_id_equal("IPN:2.0", "ipn:2.0"));
	CHECK(!tcp4cl_node_id_equal("ipn:2.0", "ipn:3.0"));
	CHECK(!tcp4cl_node_id_equal("ipn:2.0", "ipn:1.2.0"));
	CHECK(tcp4cl_node_id_equal("dtn://a/", "DTN://a/"));
	CHECK(!tcp4cl_node_id_equal("dtn://a/", "dtn://A/"));
	CHECK(!tcp4cl_node_id_equal("ipn:2.7", "ipn:2.7"));
	CHECK(!tcp4cl_node_id_equal("", ""));
	CHECK(!tcp4cl_is_node_id("ipn:0.0"));		/*	Null EID.	*/
	CHECK(!tcp4cl_is_node_id("ipn:0.0.0"));
	{
		char	buf[64];

		CHECK(tcp4cl_node_id_canonical("IPN:0.5.0", buf, sizeof buf)
				== 0 && strcmp(buf, "ipn:5.0") == 0);
		CHECK(tcp4cl_node_id_canonical("ipn:977.5.0", buf, sizeof buf)
				== 0 && strcmp(buf, "ipn:977.5.0") == 0);
		CHECK(tcp4cl_node_id_canonical("DTN://a/", buf, sizeof buf)
				== 0 && strcmp(buf, "dtn://a/") == 0);
		CHECK(tcp4cl_node_id_canonical("ipn:5.1", buf, sizeof buf)
				== -1);
		CHECK(tcp4cl_node_id_canonical("ipn:5.0", buf, 4) == -1);
	}
}

int	main(void)
{
	test_contact();
	test_sess_init();
	test_xfer_segment();
	test_small_messages();
	test_ext_parsing();
	test_endian();
	test_node_ids();
	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
