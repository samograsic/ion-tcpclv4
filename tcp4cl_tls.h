/*
	tcp4cl_tls.h:	TLS support for the ION TCPCLv4 convergence-
			layer adapter (RFC 9174 section 4.4), built on
			OpenSSL.  No ION dependencies.

	This module owns the SSL_CTX and the certificate policy:

	*  TLS 1.2 or later (1.3 preferred), BCP 195 cipher suites
	   (ECDHE with AEAD only), no renegotiation, no compression,
	   no session tickets.

	*  Peer certificates are validated up to the configured trust
	   anchors (RFC 5280 path validation, section 4.4.4.1).  The
	   end-entity certificate must be X.509 v3; if it has a key
	   usage extension that must allow digitalSignature; if it has
	   an EKU extension that must contain id-kp-bundleSecurity
	   (or, unless strict, anyExtendedKeyUsage or the TLS role's
	   purpose: id-kp-serverAuth for a passive peer,
	   id-kp-clientAuth for an active one).  Failures abort the
	   handshake with a bad_certificate alert.

	*  Identity checks (section 4.4.4) are exposed separately so
	   that the adapter can apply its policy after the handshake
	   (network-level identifiers) and after SESS_INIT (NODE-ID).

	Author: Samo Grasic, LateLab AB, Sweden
									*/
#ifndef _TCP4CL_TLS_H_
#define _TCP4CL_TLS_H_

#include <stddef.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

/*	Identity authentication results (RFC 9174 section 4.4.4).	*/

#define TCP4TLS_AUTH_FAILURE	(-1)	/*	Claims, none match.	*/
#define TCP4TLS_AUTH_ABSENT	0	/*	No such claims.		*/
#define TCP4TLS_AUTH_SUCCESS	1	/*	A claim matches.	*/

typedef struct
{
	const char	*certFile;	/*	PEM chain, ours first.	*/
	const char	*keyFile;	/*	PEM private key.	*/
	const char	*caFile;	/*	PEM trust anchors, or	*/
	const char	*caPath;	/*	hashed directory; if
					 *	both NULL, the system
					 *	default store.		*/
	int		strictEku;	/*	EKU must contain
					 *	id-kp-bundleSecurity.	*/
} Tcp4TlsConfig;

/*	Creates the context.  Returns NULL (with a description in err)
 *	on failure.							*/

extern SSL_CTX	*tcp4tls_ctx_new(const Tcp4TlsConfig *cfg, char *err,
			size_t errLen);

/*	Creates a connection on a connected socket.  active selects
 *	the TLS client role (RFC 9174 section 4.4.3); sniHost, if not
 *	NULL, is sent as server_name.					*/

extern SSL	*tcp4tls_new(SSL_CTX *ctx, int sock, int active,
			const char *sniHost);

/*	Returns the peer's end-entity certificate (caller frees with
 *	X509_free), or NULL.						*/

extern X509	*tcp4tls_peer_cert(SSL *ssl);

/*	NODE-ID authentication against nodeId (section 4.4.4.3).
 *	Only otherName/BundleEID entries that are node IDs count as
 *	claims; other BundleEID values are ignored (section 4.4.1).	*/

extern int	tcp4tls_auth_node_id(X509 *cert, const char *nodeId);

/*	Network-level authentication (section 4.4.4.2): DNS-ID against
 *	dnsName (may be NULL) and IPADDR-ID against ipAddr (textual
 *	IPv4/IPv6 address, may be NULL), validated together.		*/

extern int	tcp4tls_auth_network(X509 *cert, const char *dnsName,
			const char *ipAddr);

/*	Copies the first node ID claimed by the certificate into buf
 *	(empty string if none).  For log messages.			*/

extern void	tcp4tls_cert_node_id(X509 *cert, char *buf, size_t len);

/*	Describes the most recent TLS failure on the calling thread:
 *	the certificate verification problem if there was one,
 *	otherwise the OpenSSL error queue.  Clears both.		*/

extern void	tcp4tls_last_error(SSL *ssl, char *buf, size_t len);

extern const char	*tcp4tls_auth_name(int result);

#endif	/* _TCP4CL_TLS_H_ */
