#!/bin/bash
set -e

mkdir -p certs

# 1. Create CA
openssl genrsa -out certs/ca.key 4096
openssl req -x509 -new -nodes -key certs/ca.key -sha256 -days 3650 -out certs/ca.crt -subj "/CN=MyLocalCA"

# 2. Create Server Certificate
openssl genrsa -out certs/server.key 2048
openssl req -new -key certs/server.key -out certs/server.csr -subj "/CN=localhost"
echo "subjectAltName = DNS:localhost,IP:127.0.0.1" > certs/server.ext
openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
    -out certs/server.crt -days 365 -sha256 -extfile certs/server.ext

# 3. Create Client Certificate
openssl genrsa -out certs/client.key 2048
openssl req -new -key certs/client.key -out certs/client.csr -subj "/CN=client-user"
openssl x509 -req -in certs/client.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
    -out certs/client.crt -days 365 -sha256

# Cleanup CSRs
rm certs/*.csr certs/server.ext

echo "Certificates generated in ./certs/"
