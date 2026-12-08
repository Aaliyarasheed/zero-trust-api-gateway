#!/usr/bin/env bash
# Runs an automated OWASP ZAP OpenAPI active security scan against the Zero Trust API Gateway
# and writes JSON + Markdown reports to security/reports/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_URL="${TARGET_URL:-https://host.docker.internal:8443}"
REPORT_PREFIX="${1:-zap-after-hardening}"

mkdir -p "$ROOT_DIR/security/reports"

echo "[+] Running OWASP ZAP API Scan against $TARGET_URL..."
docker run --rm \
  --add-host=host.docker.internal:host-gateway \
  -v "$ROOT_DIR/security:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-api-scan.py \
    -t /zap/wrk/openapi-orders.yaml \
    -f openapi \
    -O "$TARGET_URL" \
    -J "reports/${REPORT_PREFIX}.json" \
    -w "reports/${REPORT_PREFIX}.md" \
    -z "-config api.addrs.addr.name=.* -config api.addrs.addr.regex=true" || true

echo "[OK] OWASP ZAP scan complete. Reports saved to security/reports/${REPORT_PREFIX}.{json,md}"
