# Setting up TLS for the TCPCLv4 CLA

This guide takes two or more ION nodes from plaintext TCPCLv4 to mutually
authenticated TLS (RFC 9174 §4.4). Each node proves its Node ID with an
X.509 certificate, so a host that can reach the port can no longer pose
as a neighbor and receive its bundles.

The examples use two nodes, `ipn:1.0` (host `node1.example.org`) and
`ipn:2.0` (host `node2.example.org`), and a private certificate authority
(CA) that you run yourself. Substitute your own node numbers and host
names. Every node must already work over plaintext `tcp4` (see
[Configure ION](../README.md#configure-ion)).

## 1. Build with TLS

Install the OpenSSL headers (1.1.1 or later) and rebuild:

```sh
sudo apt install libssl-dev
make clean
make TLS=1 ION_SRC=/path/to/ION-DTN ION_LIB=/usr/local/lib
sudo make install PREFIX=/usr/local
```

`TLS=1` makes the build fail if OpenSSL is missing, instead of quietly
building without TLS. A build without TLS refuses to start when
`TCP4CL_TLS_CERT` is set, so a misconfiguration can't silently leave a
node on plaintext.

Do this on every node.

## 2. Create a CA

One CA signs the certificates of every node that should trust each
other. Keep its private key off the DTN nodes (an offline machine is
best). On that machine:

```sh
mkdir -p ~/dtn-ca && cd ~/dtn-ca
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout ca.key -out ca.pem -days 3650 \
    -subj "/CN=My DTN CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash"
chmod 600 ca.key
```

OpenSSL asks for a passphrase to protect `ca.key`. Use one.

`ca.pem` is the trust anchor that every node gets. `ca.key` never leaves
this machine.

If your organization already has a CA, you can use it instead, as long
as it can issue certificates with the extensions in step 3.

## 3. Issue a certificate for each node

The certificate must carry the node's ID in a form RFC 9174 §4.4.2
defines: a `subjectAltName` `otherName` of type id-on-bundleEID
(`1.3.6.1.5.5.7.8.11`), holding the node ID as `ipn:<node>.0`. It also
needs key usage `digitalSignature`.

For node 1, on the CA machine:

```sh
cd ~/dtn-ca
NODE=1
HOST=node1.example.org

cat > node$NODE.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=1.3.6.1.5.5.7.3.35,serverAuth,clientAuth
subjectAltName=otherName:1.3.6.1.5.5.7.8.11;IA5STRING:ipn:$NODE.0,DNS:$HOST
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout node$NODE.key -out node$NODE.csr -subj "/CN=$HOST"
openssl x509 -req -in node$NODE.csr -CA ca.pem -CAkey ca.key \
    -CAcreateserial -days 365 -extfile node$NODE.ext -out node$NODE.pem
rm node$NODE.csr
```

Repeat with `NODE=2`, `HOST=node2.example.org`, and so on.

Notes:

* The node ID in the certificate must be exactly the node's own ID.
  `ipn:1.0` and the three-part form `ipn:0.1.0` are treated as equal.
  For `dtn:` naming, use `IA5STRING:dtn://node1/`.
* `DNS:` (and `IP:` if you dial by address) are only needed if you turn
  on network-level checks (`TCP4CL_TLS_NET_ID`, step 5). They do no
  harm otherwise.
* The extended key usage line lists the bundle-security purpose
  (`1.3.6.1.5.5.7.3.35`) plus `serverAuth` and `clientAuth`. That keeps
  the certificate usable with implementations that only know the TLS
  purposes.
* `-nodes` leaves the node key unencrypted, because `tcp4cli` starts
  unattended. Protect it with file permissions instead (step 4).

Check a certificate before shipping it:

```sh
openssl x509 -in node1.pem -noout -ext subjectAltName,keyUsage,extendedKeyUsage
openssl verify -CAfile ca.pem node1.pem
```

The `subjectAltName` should show `othername: 1.3.6.1.5.5.7.8.11::ipn:1.0`
(the exact wording depends on the OpenSSL version), and `verify` should
print `node1.pem: OK`.

## 4. Install the files on each node

Copy `ca.pem` and that node's own `.pem` and `.key` to the node, owned by
the account that runs ION:

```sh
sudo install -d -m 755 /etc/ion/tls
sudo install -m 644 -o pi ca.pem    /etc/ion/tls/ca.pem
sudo install -m 644 -o pi node1.pem /etc/ion/tls/node.pem
sudo install -m 600 -o pi node1.key /etc/ion/tls/node.key
```

Replace `pi` with the account that runs ION. Each node gets only its own
key.

## 5. Configure tcp4cli

`tcp4cli` reads its TLS settings from environment variables when it
starts. It inherits them from the `bpadmin` (or `ionstart`) that starts
the induct, so set them in the shell, script or service that starts ION:

```sh
export TCP4CL_TLS_CERT=/etc/ion/tls/node.pem
export TCP4CL_TLS_KEY=/etc/ion/tls/node.key
export TCP4CL_TLS_CA=/etc/ion/tls/ca.pem
ionstart -I node.rc        # or however you normally start ION
```

If ION runs under systemd, put them in the unit instead:

```ini
[Service]
Environment=TCP4CL_TLS_CERT=/etc/ion/tls/node.pem
Environment=TCP4CL_TLS_KEY=/etc/ion/tls/node.key
Environment=TCP4CL_TLS_CA=/etc/ion/tls/ca.pem
```

The ION configuration itself (inducts, outducts, plans) does not change.

That's all most deployments need. The defaults are the secure ones:

| Setting | Default | Effect |
|---|---|---|
| `TCP4CL_TLS_REQUIRE` | `1` | A peer that does not offer TLS is refused. |
| `TCP4CL_TLS_NODE_ID` | `require` | A peer's certificate must prove the Node ID it claims. |
| `TCP4CL_TLS_NET_ID` | `off` | The certificate's DNS name and IP address are not checked. |
| `TCP4CL_TLS_EKU` | `compat` | TLS-only key purposes are accepted alongside bundle security. |

Change them only for the cases below.

* **Migrating a network one node at a time:** set `TCP4CL_TLS_REQUIRE=0`
  on the nodes you have already switched. They use TLS with peers that
  offer it and fall back to plaintext with the rest. A plaintext peer
  can still deliver bundles to you, but it never receives any (it can't
  prove its Node ID). Set it back to `1` once every node has TLS.
* **Peers without client certificates** (for example Hardy's `bp ping`,
  which can't present one): set `TCP4CL_TLS_NODE_ID=optional`. A peer
  whose certificate has no Node ID, or that presents no certificate, is
  then accepted; a certificate naming a *different* Node ID is still
  refused.
* **Also check host names:** set `TCP4CL_TLS_NET_ID=require` to make the
  certificate match the host name you dial (`DNS:`) or the peer's IP
  address (`IP:`). RFC 9174 leaves this off by default, because DTN
  nodes often move between addresses.
* **CA in a directory:** `TCP4CL_TLS_CA` can name a directory of CA
  certificates instead of a file. Run `openssl rehash <dir>` after adding
  one.

## 6. Check that it works

Start ION on both nodes and look in `ion.log`. At start-up, `tcp4cli`
reports the policy it is enforcing:

```
[i] tcp4cli TLS required; NODE-ID authentication required, network-level off, EKU compat.
```

If it also logs `our TLS certificate's NODE-ID ... is not our node ID` or
`our TLS certificate has no NODE-ID`, the wrong certificate is
installed: peers will refuse this node.

Each session logs its protocol and the identity the peer proved:

```
[i] tcp4cli TLS with 192.0.2.10:4556: TLSv1.3, TLS_AES_256_GCM_SHA384, peer certificate for ipn:1.0
[i] tcp4cli session to 192.0.2.10:4556 (node ipn:1.0, TLS): keepalive 15s, peer segment MRU ...
```

`, TLS)` in the session line confirms the session is encrypted. Then send
traffic as usual, for example with `bping`.

Set `TCP4CL_DEBUG=1` to also log `authenticated as ipn:1.0` for each
peer.

## 7. Troubleshooting

All of these appear in `ion.log`.

| Message | Cause and fix |
|---|---|
| `tcp4cli was built without TLS support` | Rebuild with `make TLS=1` (step 1). |
| `tcp4cli: TLS setup failed.` followed by an OpenSSL error | A path is wrong, the key doesn't match the certificate, or the account running ION can't read the key. |
| `... does not offer TLS, which our policy requires.` | The peer has no certificate configured or doesn't support TLS. Configure it, or set `TCP4CL_TLS_REQUIRE=0` while migrating. |
| `TLS handshake with ... failed: peer certificate (depth N) rejected: unable to get local issuer certificate` | The peer's certificate isn't signed by a CA in `TCP4CL_TLS_CA`. Check with `openssl verify -CAfile ca.pem peer.pem`. |
| `... rejected: certificate has expired` or `certificate is not yet valid` | Renew the certificate (step 8), or fix the clock on one of the nodes. |
| `... peer certificate rejected: key usage does not allow digitalSignature`, or `extended key usage allows neither ...` | The peer's certificate doesn't follow the profile. Reissue it as in step 3. |
| `TLS handshake ... failed:` and the reason contains `peer did not return a certificate` | The peer (which dialed us) has no certificate. Configure one on the peer, or set `TCP4CL_TLS_NODE_ID=optional` (step 5) if that is acceptable. |
| `TLS handshake ... failed:` and the reason contains `alert bad certificate` or `alert unknown ca` | The *peer* rejected *our* certificate. Look at the peer's log; usually it doesn't have our CA. |
| `NODE-ID authentication of ipn:N.0: Failure` | The peer's certificate names a different Node ID from the one it claims. Wrong certificate on the peer, or an impostor. |
| `NODE-ID authentication of ipn:N.0: Absent` | The peer's certificate has no Node ID. Reissue it with the `otherName` in step 3. |
| `authenticated as ipn:X.0, which is not the node its egress plan is for` | The plan for node N points at an address where a different (validly certified) node answers. Fix the plan's address. |

## 8. Renewing certificates

`tcp4cli` reads the certificate, key and CA once, when it starts. To
renew, install the new files (step 4), then restart the induct:

```
bpadmin
: x induct tcp4 0.0.0.0:4556
: s induct tcp4 0.0.0.0:4556
: q
```

Use your own induct name. Sessions reconnect on their own; bundles in
flight are re-forwarded.

Renew well before expiry (`openssl x509 -in node.pem -noout -enddate`).
There is no revocation checking (CRL or OCSP): to cut a node off,
reissue every other node's certificate from a new CA, or remove the
node's plans and firewall it.

## Interop with other implementations

Any RFC 9174 implementation that does TLS 1.2 or 1.3 with client
certificates works with these certificates. With Hardy (tested), the
TCPCLv4 CLA section of its configuration looks like this:

```toml
[clas.tls]
required = true
ca-certs = "/etc/hardy/ca"          # a directory holding ca.pem
client-auth = "required"

[clas.tls.identity]
cert-file = "/etc/hardy/node1.pem"
key-file = "/etc/hardy/node1.key"
```

`tests/interop_hardy.sh` with `TLS=1` runs exactly this setup.
