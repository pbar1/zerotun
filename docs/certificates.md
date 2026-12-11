# Relay certificates

Both relays require a trusted CA and the exact certificate of their peer.
The CA and relay identities must use ML-DSA-87 keys and signatures.
The edge certificate needs `serverAuth` and a DNS SAN matching `--server-name`.
The origin certificate needs `clientAuth`. PEM certificate chains must be leaf
first. Application TLS, if used, has its own certificates; relays do not need them.

## Create a private CA and relay identities

Generate the credentials out of band with OpenSSL 3.5 or newer. Use the value of
`--server-name` in place of `edge.example.com`. The origin dials the numeric
address passed to `--edge`, so the certificate name can be private.

```sh
umask 077
mkdir -p credentials
cd credentials

openssl req -x509 -newkey ML-DSA-87 -noenc \
  -keyout ca.key -out ca.pem -days 365 -subj '/CN=zerotun CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'

openssl req -new -newkey ML-DSA-87 -noenc \
  -keyout edge.key -out edge.csr -subj '/CN=edge.example.com' \
  -addext 'subjectAltName=DNS:edge.example.com' \
  -addext 'keyUsage=critical,digitalSignature' \
  -addext 'extendedKeyUsage=serverAuth'
openssl x509 -req -in edge.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out edge.pem -days 90 -copy_extensions copy

openssl req -new -newkey ML-DSA-87 -noenc \
  -keyout origin.key -out origin.csr -subj '/CN=zerotun origin' \
  -addext 'keyUsage=critical,digitalSignature' \
  -addext 'extendedKeyUsage=clientAuth'
openssl x509 -req -in origin.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out origin.pem -days 90 -copy_extensions copy
```

## Install

Copy `ca.pem`, `edge.pem` and `origin.pem` to both machines. Copy `edge.key` only
to the edge and `origin.key` only to the origin. Keep `ca.key` on the issuing
machine and keep all private keys readable only by their owner.

The [README commands](../README.md#usage) assume these files are in the working
directory. `--peer-cert` points to the other relay's certificate, in addition
to the CA verification performed through `--ca`.

Certificates are loaded at startup. To replace an identity, update that relay's
certificate and key, update the other relay's peer pin, and restart both sides.

For an upgrade from older backhaul algorithms, stage the new CA and identities
on both relays. Switch both binaries and their credential sets in the same
maintenance window. Keep the prior binaries and credential sets together for rollback.
