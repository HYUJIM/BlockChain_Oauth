#!/usr/bin/env bash
set -euo pipefail

# Generates TLS 1.3-ready X.509 certificate & private key for Nginx HTTPS/WSS Gateway.
# For internet-facing production deployments, mount CA-issued certificates (e.g. Let's Encrypt / ACM)
# into `gateway/certs/server.crt` and `gateway/certs/server.key`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CERT_DIR="$ROOT_DIR/gateway/certs"
DOMAIN="${TLS_DOMAIN:-localhost}"
FORCE="${1:-}"

if [[ "$FORCE" != "--force" && -f "$CERT_DIR/server.crt" && -f "$CERT_DIR/server.key" ]]; then
  echo "[gen-tls-certs] Existing TLS certificate detected at $CERT_DIR (pass --force to regenerate)."
  exit 0
fi

mkdir -p "$CERT_DIR"
echo "[gen-tls-certs] Generating ECDSA P-256 TLS certificate for SAN: DNS:${DOMAIN}, IP:127.0.0.1..."

openssl req -x509 -nodes -days 365 \
  -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$CERT_DIR/server.key" \
  -out "$CERT_DIR/server.crt" \
  -subj "/CN=${DOMAIN}/O=OnChainOAuth2/OU=BesuQBFT" \
  -addext "subjectAltName=DNS:${DOMAIN},DNS:rpc-gateway,IP:127.0.0.1" \
  2>/dev/null

chmod 600 "$CERT_DIR/server.key"
chmod 644 "$CERT_DIR/server.crt"

echo "[gen-tls-certs] TLS certificate created:"
echo "  - Cert: $CERT_DIR/server.crt"
echo "  - Key:  $CERT_DIR/server.key (mode 0600)"
