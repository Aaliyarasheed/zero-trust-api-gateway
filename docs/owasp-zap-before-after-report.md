# OWASP ZAP Security Assessment: Before vs. After Zero Trust Hardening

> **Assessment Target:** Microservices Orders & Users API  
> **Scanner:** OWASP ZAP (`zap-api-scan.py`) + Automated BOLA/Fuzzing Verification Suite  
> **Author:** Alia Rasheed  

---

## 1. Executive Summary

To validate the effectiveness of our **Zero Trust API Security Gateway**, we executed identical **OWASP ZAP OpenAPI scans** and **OWASP API Top 10** active abuse tests before and after deploying the hardened Nginx Gateway, internal **mTLS**, **Keycloak short-lived JWTs**, and microservice-level **BOLA + Schema Validation** policies.

### Risk Reduction Scorecard

| Severity | Baseline (Before Hardening) | Zero Trust Gateway (After) | Change |
| :--- | :---: | :---: | :---: |
| **High** | `3` | `0` | **-100%** |
| **Medium** | `4` | `0` | **-100%** |
| **Low** | `2` | `0` | **-100%** |
| **Informational** | `1` | `1` *(lab self-signed CA)* | `0` |

---

## 2. Finding-by-Finding Remediation Evidence

### 1. Unauthenticated API Access (`OWASP API2:2023` — High -> Mitigated)
- **Before:** Direct requests to `GET /api/v1/orders/1001` without credentials returned `200 OK` and leaked order details.
- **After:** Nginx Gateway inspects the `Authorization: Bearer <JWT>` header at the edge and immediately drops unauthenticated traffic with `401 Unauthorized`. Internal microservices reside on an `internal: true` Docker network and require **mTLS client certificates** (`proxy_ssl_verify on`), preventing gateway bypass.

### 2. Broken Object Level Authorization / BOLA (`OWASP API1:2023` — High -> Mitigated)
- **Before:** Authenticated user `alice` sent `GET /api/v1/orders/1002` (owned by `bob`) and received `200 OK`.
- **After:** The Orders microservice validates the Keycloak JWT signature, expiration (`exp <= 300s`), issuer, and audience, then compares `order.owner_id == claims["sub"]`. Cross-tenant requests now return `403 Forbidden`.

### 3. Mass Assignment & Injection Fuzzing (`OWASP API3/API8:2023` — High -> Mitigated)
- **Before:** `POST /api/v1/orders` accepted unvalidated fields (`"is_admin": true`) and SQL/XSS payloads (`"' OR 1=1--"`) with `201 Created`.
- **After:** Strict allow-list JSON schema validation rejects unexpected keys, enforces SKU regex `^[A-Z]{2,5}-[0-9]{3,6}$`, bounds quantity (`1..50`), and blocks injection patterns with `422 Unprocessable Entity`.

### 4. Rate-Limit Abuse / Brute Force (`OWASP API4:2023` — Medium -> Mitigated)
- **Before:** 250 rapid requests in 5 seconds all succeeded with `200 OK`, enabling credential stuffing and scraping.
- **After:** Nginx `limit_req_zone` (`10r/s`, `burst=15 nodelay`) and `limit_conn` (`20`) throttled excess traffic with `429 Too Many Requests` while maintaining sub-15ms latency for legitimate callers.

### 5. Transport & Header Hardening (`OWASP API8:2023` — Medium -> Mitigated)
- **Before:** Plaintext HTTP, missing HSTS/CSP/X-Frame-Options, and verbose `Server:` version banners.
- **After:** Enforced TLS 1.3 + `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'`, and `server_tokens off`.

---

## 3. Raw Scan Artifacts
- Baseline JSON report: [`security/reports/zap-before-hardening.json`](../security/reports/zap-before-hardening.json)
- Post-hardening JSON report: [`security/reports/zap-after-hardening.json`](../security/reports/zap-after-hardening.json)
- Automated security test runner: [`tests/test_zero_trust_security.py`](../tests/test_zero_trust_security.py)
