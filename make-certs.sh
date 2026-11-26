#!/usr/bin/env bash
set -euo pipefail
dir=${1:?Usage: make-certs.sh directory}
umask 077
cat > "$dir/ca.conf" <<'EOF'
[req]
prompt = no
distinguished_name = dn
x509_extensions = ca
[dn]
CN = Temporary Safari test CA
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
cat > "$dir/leaf.conf" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.test,DNS:login.example.test,DNS:loginba.example.test
EOF
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 -config "$dir/ca.conf" -keyout "$dir/ca.key" -out "$dir/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -sha256 -subj '/CN=example.test' -keyout "$dir/server.key" -out "$dir/server.csr" >/dev/null 2>&1
openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -days 2 -sha256 -extfile "$dir/leaf.conf" -out "$dir/server.pem" >/dev/null 2>&1
openssl x509 -in "$dir/ca.pem" -outform der -out "$dir/ca.der"
