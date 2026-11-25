#!/bin/bash
# Generates a throw-away PKI for the TLS tests (RFC 9174 section 4.4.2).
#
#   make_certs.sh <dir>
#
# <dir>/ca.pem           trust anchor (test CA)
# <dir>/node<N>.pem/.key for N in 1 2 4 7 9: NODE-ID ipn:N.0
#                        (otherName id-on-bundleEID), DNS-ID localhost,
#                        IPADDR-ID 127.0.0.1, EKU bundleSecurity +
#                        serverAuth + clientAuth, KU digitalSignature
# <dir>/bsonly.pem/.key  ipn:9.0, EKU id-kp-bundleSecurity only
# <dir>/nonodeid.pem/.key  no NODE-ID (DNS/IP only)
# <dir>/badeku.pem/.key  ipn:9.0, EKU emailProtection only
# <dir>/badku.pem/.key   ipn:9.0, KU keyEncipherment only
# <dir>/rogue.pem/.key   ipn:9.0, issued by an untrusted CA
# <dir>/wrongip.pem/.key ipn:9.0, DNS-ID elsewhere.example, IPADDR-ID 192.0.2.1
#
# Test material only: unencrypted keys, 30-day validity.
#
# Author: Samo Grasic, LateLab AB, Sweden
set -e
dir=$1
[ -n "$dir" ] || { echo "usage: $0 <dir>" >&2; exit 2; }
mkdir -p "$dir"
cd "$dir"

BUNDLE_EID=1.3.6.1.5.5.7.8.11
BUNDLE_SEC=1.3.6.1.5.5.7.3.35
EC="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"

mkca() {	# name
    openssl req -x509 $EC -keyout "$1.key" -out "$1.pem" -days 30 \
        -subj "/CN=TCPCLv4 test $1" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" 2>/dev/null
}

# leaf <name> <ca> <subjectAltName> <eku> [<ku>]
leaf() {
    local name=$1 ca=$2 san=$3 eku=$4 ku=${5:-critical,digitalSignature}
    {
        echo "basicConstraints=CA:FALSE"
        echo "keyUsage=$ku"
        [ -n "$eku" ] && echo "extendedKeyUsage=$eku"
        echo "subjectAltName=$san"
        echo "subjectKeyIdentifier=hash"
        echo "authorityKeyIdentifier=keyid"
    } > "$name.ext"
    # Empty subject is allowed (RFC 9174 4.4.2); a CN keeps tools happy.
    openssl req -new $EC -keyout "$name.key" -out "$name.csr" \
        -subj "/CN=$name" 2>/dev/null
    openssl x509 -req -in "$name.csr" -CA "$ca.pem" -CAkey "$ca.key" \
        -CAcreateserial -days 30 -extfile "$name.ext" -out "$name.pem" \
        2>/dev/null
    rm -f "$name.csr" "$name.ext"
}

nodeid() { echo "otherName:$BUNDLE_EID;IA5STRING:$1"; }
NET="DNS:localhost,IP:127.0.0.1"
EKU="$BUNDLE_SEC,serverAuth,clientAuth"

mkca ca
mkca rogueca
for n in 1 2 4 7 9; do
    leaf node$n ca "$(nodeid ipn:$n.0),$NET" "$EKU"
done
leaf bsonly ca "$(nodeid ipn:9.0),$NET" "$BUNDLE_SEC"
leaf nonodeid ca "$NET" "$EKU"
leaf badeku ca "$(nodeid ipn:9.0),$NET" "emailProtection"
leaf badku ca "$(nodeid ipn:9.0),$NET" "$EKU" "critical,keyEncipherment"
leaf rogue rogueca "$(nodeid ipn:9.0),$NET" "$EKU"
leaf wrongip ca "$(nodeid ipn:9.0),DNS:elsewhere.example,IP:192.0.2.1" "$EKU"
rm -f rogueca.key ./*.srl
echo "test certificates written to $(pwd)"
