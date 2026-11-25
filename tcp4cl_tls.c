/*
	tcp4cl_tls.c:	TLS context and certificate policy for the ION
			TCPCLv4 convergence-layer adapter (RFC 9174
			section 4.4).  See tcp4cl_tls.h.

	Author: Samo Grasic, LateLab AB, Sweden
									*/
#include "tcp4cl_tls.h"
#include "tcp4cl.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

#define OID_ON_BUNDLE_EID	"1.3.6.1.5.5.7.8.11"	/*	id-on 11 */
#define OID_KP_BUNDLE_SECURITY	"1.3.6.1.5.5.7.3.35"	/*	id-kp 35 */

/*	BCP 195 (RFC 9325) TLS 1.2 suites: forward secrecy and AEAD
 *	only.  TLS 1.3 suites are OpenSSL's defaults (all AEAD).	*/

#define TLS12_CIPHERS	"ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL"

static ASN1_OBJECT	*gBundleEid;
static ASN1_OBJECT	*gBundleSecurity;
static int		gStrictEku;

/*	Certificate problem found by verifyCb on this thread during
 *	the current handshake.						*/

static __thread char	tVerifyErr[256];

/*	Returns a description of why an otherwise valid end-entity
 *	certificate is unacceptable under the RFC 9174 profile, or
 *	NULL if it is acceptable.  peerIsClient: we are the TLS server
 *	(passive entity) checking the active entity's certificate.	*/

static const char	*profileProblem(X509 *cert, int peerIsClient)
{
	EXTENDED_KEY_USAGE	*eku;
	uint32_t		ku;
	int			crit = -1;
	int			found = 0;
	int			i;

	if (X509_get_version(cert) != 2)	/*	v3 is 2.	*/
	{
		return "not an X.509 version 3 certificate";
	}

	ku = X509_get_key_usage(cert);
	if (ku != UINT32_MAX && !(ku & KU_DIGITAL_SIGNATURE))
	{
		return "key usage does not allow digitalSignature";
	}

	eku = X509_get_ext_d2i(cert, NID_ext_key_usage, &crit, NULL);
	if (eku == NULL)
	{
		/*	-1: absent (fine); otherwise malformed or
		 *	repeated.					*/

		return crit == -1 ? NULL : "malformed extended key usage";
	}

	for (i = 0; i < sk_ASN1_OBJECT_num(eku) && !found; i++)
	{
		ASN1_OBJECT	*o = sk_ASN1_OBJECT_value(eku, i);
		int		nid = OBJ_obj2nid(o);

		if (OBJ_cmp(o, gBundleSecurity) == 0)
		{
			found = 1;
		}
		else if (!gStrictEku)
		{
			found = nid == NID_anyExtendedKeyUsage
				|| nid == (peerIsClient ? NID_client_auth
						: NID_server_auth);
		}
	}

	EXTENDED_KEY_USAGE_free(eku);
	if (found) return NULL;
	return gStrictEku ? "extended key usage lacks id-kp-bundleSecurity"
		: peerIsClient ? "extended key usage allows neither \
id-kp-bundleSecurity nor id-kp-clientAuth"
		: "extended key usage allows neither id-kp-bundleSecurity \
nor id-kp-serverAuth";
}

/*	RFC 9174 4.4.4.1: path validation failures and certificates
 *	the profile disallows fail the handshake with bad_certificate
 *	(OpenSSL sends that alert for X509_V_ERR_CERT_REJECTED).	*/

static int	verifyCb(int ok, X509_STORE_CTX *xs)
{
	int		depth = X509_STORE_CTX_get_error_depth(xs);
	X509		*cert = X509_STORE_CTX_get_current_cert(xs);
	SSL		*ssl;
	const char	*why;

	if (!ok)
	{
		if (tVerifyErr[0] == '\0')
		{
			snprintf(tVerifyErr, sizeof tVerifyErr,
				"peer certificate (depth %d) rejected: %s",
				depth, X509_verify_cert_error_string(
					X509_STORE_CTX_get_error(xs)));
		}

		X509_STORE_CTX_set_error(xs, X509_V_ERR_CERT_REJECTED);
		return 0;
	}

	if (depth != 0 || cert == NULL) return 1;
	ssl = X509_STORE_CTX_get_ex_data(xs,
			SSL_get_ex_data_X509_STORE_CTX_idx());
	why = profileProblem(cert, ssl ? SSL_is_server(ssl) : 0);
	if (why == NULL) return 1;
	snprintf(tVerifyErr, sizeof tVerifyErr,
			"peer certificate rejected: %s", why);
	X509_STORE_CTX_set_error(xs, X509_V_ERR_CERT_REJECTED);
	return 0;
}

static void	opensslError(const char *what, char *err, size_t errLen)
{
	char		buf[200];
	unsigned long	e = ERR_get_error();

	if (e) ERR_error_string_n(e, buf, sizeof buf);
	else snprintf(buf, sizeof buf, "%s", strerror(errno));
	snprintf(err, errLen, "%s: %s", what, buf);
	ERR_clear_error();
}

SSL_CTX	*tcp4tls_ctx_new(const Tcp4TlsConfig *cfg, char *err, size_t errLen)
{
	SSL_CTX		*ctx;
	const char	*keyFile;
	long		opts;

	if (gBundleEid == NULL)
	{
		gBundleEid = OBJ_txt2obj(OID_ON_BUNDLE_EID, 1);
		gBundleSecurity = OBJ_txt2obj(OID_KP_BUNDLE_SECURITY, 1);
		if (gBundleEid == NULL || gBundleSecurity == NULL)
		{
			opensslError("OID setup", err, errLen);
			return NULL;
		}
	}

	gStrictEku = cfg->strictEku;
	ctx = SSL_CTX_new(TLS_method());
	if (ctx == NULL)
	{
		opensslError("SSL_CTX_new", err, errLen);
		return NULL;
	}

	opts = SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET;
#ifdef SSL_OP_NO_RENEGOTIATION
	opts |= SSL_OP_NO_RENEGOTIATION;
#endif
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
	opts |= SSL_OP_IGNORE_UNEXPECTED_EOF;	/*	EOF is EOF.	*/
#endif
	SSL_CTX_set_options(ctx, opts);
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
	SSL_CTX_set_num_tickets(ctx, 0);
#endif

	/*	The adapter writes from one thread while another reads,
	 *	each call under a mutex on a non-blocking socket; a
	 *	write may therefore be retried with a different buffer
	 *	address, and may complete in parts.			*/

	SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE
			| SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)
	|| !SSL_CTX_set_cipher_list(ctx, TLS12_CIPHERS))
	{
		opensslError("TLS parameters", err, errLen);
		goto fail;
	}

	if (SSL_CTX_use_certificate_chain_file(ctx, cfg->certFile) != 1)
	{
		opensslError(cfg->certFile, err, errLen);
		goto fail;
	}

	keyFile = cfg->keyFile ? cfg->keyFile : cfg->certFile;
	if (SSL_CTX_use_PrivateKey_file(ctx, keyFile, SSL_FILETYPE_PEM) != 1
	|| SSL_CTX_check_private_key(ctx) != 1)
	{
		opensslError(keyFile, err, errLen);
		goto fail;
	}

	if (cfg->caFile || cfg->caPath)
	{
		if (SSL_CTX_load_verify_locations(ctx, cfg->caFile,
				cfg->caPath) != 1)
		{
			opensslError(cfg->caFile ? cfg->caFile : cfg->caPath,
					err, errLen);
			goto fail;
		}
	}
	else if (SSL_CTX_set_default_verify_paths(ctx) != 1)
	{
		opensslError("system trust store", err, errLen);
		goto fail;
	}

	/*	Key purpose is checked by profileProblem() (RFC 9174
	 *	4.4.2 allows id-kp-bundleSecurity without the TLS
	 *	purposes OpenSSL would otherwise insist on).		*/

	X509_VERIFY_PARAM_set_purpose(SSL_CTX_get0_param(ctx),
			X509_PURPOSE_ANY);

	/*	The passive entity SHALL request a client certificate
	 *	(4.4.3); whether its absence is acceptable is decided
	 *	by NODE-ID policy after SESS_INIT.			*/

	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, verifyCb);
	SSL_CTX_set_verify_depth(ctx, 10);
	return ctx;

fail:
	SSL_CTX_free(ctx);
	return NULL;
}

SSL	*tcp4tls_new(SSL_CTX *ctx, int sock, int active, const char *sniHost)
{
	SSL	*ssl = SSL_new(ctx);

	if (ssl == NULL) return NULL;
	if (SSL_set_fd(ssl, sock) != 1
	|| (active && sniHost && SSL_set_tlsext_host_name(ssl, sniHost) != 1))
	{
		SSL_free(ssl);
		return NULL;
	}

	if (active) SSL_set_connect_state(ssl);
	else SSL_set_accept_state(ssl);
	tVerifyErr[0] = '\0';
	return ssl;
}

X509	*tcp4tls_peer_cert(SSL *ssl)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	return SSL_get1_peer_certificate(ssl);
#else
	return SSL_get_peer_certificate(ssl);
#endif
}

/*	Calls fn for each node ID claimed by a NODE-ID entry; stops
 *	when fn returns non-zero.  Returns the number of claims seen.	*/

static int	forEachNodeId(X509 *cert,
			int (*fn)(const char *id, void *arg), void *arg)
{
	GENERAL_NAMES	*sans;
	char		id[1024];
	int		claims = 0;
	int		i;

	if (cert == NULL) return 0;
	sans = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
	if (sans == NULL) return 0;
	for (i = 0; i < sk_GENERAL_NAME_num(sans); i++)
	{
		GENERAL_NAME	*gn = sk_GENERAL_NAME_value(sans, i);
		OTHERNAME	*on;
		ASN1_IA5STRING	*v;
		int		len;

		if (gn->type != GEN_OTHERNAME) continue;
		on = gn->d.otherName;
		if (OBJ_cmp(on->type_id, gBundleEid) != 0
		|| on->value == NULL
		|| on->value->type != V_ASN1_IA5STRING) continue;
		v = on->value->value.ia5string;
		len = ASN1_STRING_length(v);
		if (len <= 0 || len >= (int) sizeof id) continue;
		memcpy(id, ASN1_STRING_get0_data(v), len);
		id[len] = '\0';
		if (strlen(id) != (size_t) len) continue; /* Embedded NUL. */

		/*	A BundleEID that is not a node ID is ignored
		 *	(RFC 9174 4.4.1).				*/

		if (!tcp4cl_is_node_id(id)) continue;
		claims++;
		if (fn(id, arg)) break;
	}

	GENERAL_NAMES_free(sans);
	return claims;
}

typedef struct
{
	const char	*want;
	int		matched;
} MatchArg;

static int	matchNodeId(const char *id, void *arg)
{
	MatchArg	*m = arg;

	m->matched = tcp4cl_node_id_equal(id, m->want);
	return m->matched;
}

int	tcp4tls_auth_node_id(X509 *cert, const char *nodeId)
{
	MatchArg	m = { nodeId, 0 };
	int		claims = forEachNodeId(cert, matchNodeId, &m);

	if (m.matched) return TCP4TLS_AUTH_SUCCESS;
	return claims ? TCP4TLS_AUTH_FAILURE : TCP4TLS_AUTH_ABSENT;
}

typedef struct
{
	char	*buf;
	size_t	len;
} CopyArg;

static int	copyNodeId(const char *id, void *arg)
{
	CopyArg	*c = arg;

	snprintf(c->buf, c->len, "%s", id);
	return 1;
}

void	tcp4tls_cert_node_id(X509 *cert, char *buf, size_t len)
{
	CopyArg	c = { buf, len };

	if (len > 0) buf[0] = '\0';
	(void) forEachNodeId(cert, copyNodeId, &c);
}

int	tcp4tls_auth_network(X509 *cert, const char *dnsName,
		const char *ipAddr)
{
	GENERAL_NAMES	*sans;
	int		claims = 0;
	int		i;
	unsigned int	flags = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT
				| X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;

	if (cert == NULL) return TCP4TLS_AUTH_ABSENT;
	if (dnsName && X509_check_host(cert, dnsName, 0, flags, NULL) == 1)
	{
		return TCP4TLS_AUTH_SUCCESS;
	}

	if (ipAddr && X509_check_ip_asc(cert, ipAddr, 0) == 1)
	{
		return TCP4TLS_AUTH_SUCCESS;
	}

	/*	No match: Failure if there were claims of a type we
	 *	had a reference identifier for, else Absent.		*/

	sans = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
	if (sans == NULL) return TCP4TLS_AUTH_ABSENT;
	for (i = 0; i < sk_GENERAL_NAME_num(sans); i++)
	{
		int	type = sk_GENERAL_NAME_value(sans, i)->type;

		if ((type == GEN_DNS && dnsName)
		|| (type == GEN_IPADD && ipAddr)) claims++;
	}

	GENERAL_NAMES_free(sans);
	return claims ? TCP4TLS_AUTH_FAILURE : TCP4TLS_AUTH_ABSENT;
}

void	tcp4tls_last_error(SSL *ssl, char *buf, size_t len)
{
	unsigned long	e;
	char		tmp[200];

	if (tVerifyErr[0])
	{
		snprintf(buf, len, "%s", tVerifyErr);
		tVerifyErr[0] = '\0';
	}
	else if ((e = ERR_peek_last_error()) != 0)
	{
		ERR_error_string_n(e, tmp, sizeof tmp);
		snprintf(buf, len, "%s", tmp);
	}
	else if (ssl && SSL_get_verify_result(ssl) != X509_V_OK)
	{
		snprintf(buf, len, "%s", X509_verify_cert_error_string(
				SSL_get_verify_result(ssl)));
	}
	else
	{
		snprintf(buf, len, "connection closed by peer");
	}

	ERR_clear_error();
}

const char	*tcp4tls_auth_name(int result)
{
	switch (result)
	{
	case TCP4TLS_AUTH_SUCCESS:	return "Success";
	case TCP4TLS_AUTH_FAILURE:	return "Failure";
	default:			return "Absent";
	}
}
