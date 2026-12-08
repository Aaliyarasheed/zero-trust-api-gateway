#!/usr/bin/env bash
# Generates an internal Root CA and signed TLS/mTLS certificates for:
#   - API Gateway server & client identity
#   - Internal Orders & Users microservices
set -euo pipefail

CERT_DIR="$(cd "$(dirname "$0")/.." && pwd)/certs"
mkdir -p "$CERT_DIR"

echo "[+] Generating Internal Zero Trust Root CA..."
openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
  -keyout "$CERT_DIR/ca.key" \
  -out "$CERT_DIR/ca.crt" \
  -subj "/CN=ZeroTrust-Internal-CA/O=SecurityLab"

generate_cert() {
  local name="$1"
  local cn="$2"
  local san="$3"

  echo "[+] Issuing certificate for $name (CN=$cn)..."
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$CERT_DIR/${name}.key" \
    -out "$CERT_DIR/${name}.csr" \
    -subj "/CN=${cn}/O=ZeroTrustMicroservices"

  openssl x509 -req -in "$CERT_DIR/${name}.csr" \
    -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
    -out "$CERT_DIR/${name}.crt" -days 90 -sha256 \
    -extfile <(printf "subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n" "$san")

  rm -f "$CERT_DIR/${name}.csr"
}

generate_cert "gateway"        "api.zerotrust.local" "DNS:api.zerotrust.local,DNS:localhost,IP:127.0.0.1"
generate_cert "gateway-client" "zt-api-gateway"      "DNS:api-gateway,URI:spiffe://zerotrust.local/ns/edge/sa/gateway"
generate_cert "orders-api"     "orders-api"          "DNS:orders-api,DNS:localhost"
generate_cert "users-api"      "users-api"           "DNS:users-api,DNS:localhost"

chmod 600 "$CERT_DIR"/*.key
echo "[OK] mTLS certificates generated in $CERT_DIR"
