#!/usr/bin/env bash
# Creates test keys and certificates. Do not use them in production.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
mkdir -p keys certs

# issuer.nk signs the users that the callout service returns. proxy.nk signs
# the gateway's connections.
nats auth nkey gen account --output keys/issuer.nk
nats auth nkey gen user --output keys/proxy.nk
cat > keys/keys.conf <<EOF
ISSUER: $(nats auth nkey show keys/issuer.nk)
GATEWAY_PROXY_KEY: $(nats auth nkey show keys/proxy.nk)
EOF

cd certs
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Example CA" \
  -config <(printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=ca' \
    '[dn]' '[ca]' 'basicConstraints=critical,CA:TRUE' 'keyUsage=critical,keyCertSign') \
  -keyout ca-key.pem -out ca.pem 2>/dev/null

issue() { # file, common name, extensions
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" \
    -keyout "$1-key.pem" -out "$1.csr" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
    -days 30 -extfile <(printf '%s\n' "$3") -out "$1.pem" 2>/dev/null
  rm "$1.csr"
}
issue gateway localhost $'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth'
issue device-42 device-42 'extendedKeyUsage=clientAuth'
