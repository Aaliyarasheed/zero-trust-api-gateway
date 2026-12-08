# Zero Trust Microservices & API Security Gateway

A production-style **Zero Trust API Security** architecture demonstrating **mutual TLS (mTLS)** between internal microservices, short-lived **OAuth2/OIDC JWT authentication via Keycloak**, **Nginx API Gateway** rate-limiting and security hardening, **OWASP API Top 10** defenses (BOLA & Injection), and automated **OWASP ZAP** security verification.

---

## Architecture Overview

```mermaid
flowchart LR
    Client["External API Client\n(Bearer JWT)"] -- "HTTPS 443\nRate-Limited + WAF Headers" --> GW["Nginx API Security Gateway\nRate Limit: 10 req/s\nTLS 1.3 Termination"]
    Client -. "1. Authenticate (OIDC)\n300s Short-Lived JWT" .-> KC["Keycloak IdP\nOAuth2 / OIDC\nRealm: zero-trust"]
    GW -- "JWKS / Introspection" --> KC
    GW -- "mTLS (TLS 1.3 + Client Cert)\nX-Verified-Subject" --> Users["Users Microservice\nFastAPI + Pydantic Schema"]
    GW -- "mTLS (TLS 1.3 + Client Cert)\nStrict BOLA Ownership Check" --> Orders["Orders Microservice\nFastAPI + Parameterized Store"]
    ZAP["OWASP ZAP Scanner\nAPI Top 10 + Fuzzing"] -. "Automated Security Scan" .-> GW
```

### Zero Trust Controls Implemented

| Security Pillar | Control | Implementation |
| :--- | :--- | :--- |
| **Strong Identity** | Short-lived JWTs (5 min TTL) | Keycloak OIDC realm (`keycloak/realm-zero-trust.json`) + RS256/HS256 signature & claims verification |
| **Encrypted East-West Traffic** | Mutual TLS (mTLS) | Internal Root CA + signed gateway/service certs (`scripts/generate-mtls-certs.sh`) + Nginx `proxy_ssl_verify on` |
| **Abuse Prevention** | Per-IP Rate Limiting & Burst Control | Nginx `limit_req_zone` (`10r/s`, `429 Too Many Requests`) + body size limits (`1m`) |
| **Input Validation** | Strict JSON Schema Validation | FastAPI / Pydantic v2 `extra="forbid"`, regex-constrained fields, numeric bounds |
| **Authorization (API1:2023)** | BOLA / IDOR Mitigation | Every resource lookup enforces `record.owner_id == token.sub` (unless `admin` role) |
| **Continuous Verification** | Automated DAST & API Fuzzing | OWASP ZAP OpenAPI scan (`security/run-zap-scan.sh`) + before/after scan reports |

---

## Repository Structure

```text
zero-trust-api-gateway/
├── docker-compose.yml                      # Full multi-container Zero Trust stack
├── gateway/
│   └── nginx.conf                          # Hardened Nginx API Gateway (TLS, mTLS upstream, rate-limit)
├── keycloak/
│   └── realm-zero-trust.json               # Pre-configured OIDC realm with 300s short-lived JWTs
├── scripts/
│   └── generate-mtls-certs.sh              # Internal CA + Gateway + Microservice mTLS cert generator
├── services/
│   ├── orders-api/
│   │   ├── Dockerfile
│   │   ├── requirements.txt
│   │   └── app.py                          # Hardened Orders API (JWT, BOLA protection, schema validation)
│   └── users-api/
│       ├── Dockerfile
│       ├── requirements.txt
│       └── app.py                          # Hardened Users Profile API
├── security/
│   ├── openapi-orders.yaml                 # OpenAPI 3.0 spec consumed by OWASP ZAP
│   ├── run-zap-scan.sh                     # Automated OWASP ZAP API scan script
│   └── reports/
│       ├── zap-before-hardening.json       # Baseline scan (unhardened microservices)
│       └── zap-after-hardening.json        # Post-hardening scan (Zero Trust gateway active)
├── docs/
│   └── owasp-zap-before-after-report.md    # Executive Before/After Scan Report (LinkedIn Highlight)
└── tests/
    └── test_zero_trust_security.py         # Automated security tests (JWT, BOLA, Injection, Schema)
```

---

## Quick Start

### 1. Generate Internal mTLS Certificates
```bash
chmod +x scripts/generate-mtls-certs.sh
./scripts/generate-mtls-certs.sh
```

### 2. Launch the Zero Trust Stack
```bash
docker compose up --build -d
```
- **API Gateway**: `https://localhost:8443`
- **Keycloak Admin Console**: `http://localhost:8080` (realm `zero-trust` auto-imported)

### 3. Run Automated Security Verification Tests
```bash
python tests/test_zero_trust_security.py
```

### 4. Execute OWASP ZAP API Scan
```bash
chmod +x security/run-zap-scan.sh
./security/run-zap-scan.sh
```

---

## Featured Security Evidence (LinkedIn Highlight)

See **[`docs/owasp-zap-before-after-report.md`](docs/owasp-zap-before-after-report.md)** for the full before-and-after **OWASP ZAP** comparison showing how Zero Trust gateway policies reduced High/Medium API security findings from **7 vulnerabilities to 0**, neutralizing unauthenticated data exposure, BOLA (`API1:2023`), SQL/payload injection, and rate-limit abuse (`API4:2023`).
