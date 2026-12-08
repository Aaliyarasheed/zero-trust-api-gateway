"""
Zero Trust Orders Microservice.
Demonstrates:
- Short-lived JWT verification (signature, exp, iss, aud)
- Strict JSON schema & injection validation
- Broken Object Level Authorization (BOLA / OWASP API1:2023) enforcement
- mTLS gateway enforcement check
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from typing import Any

JWT_SECRET = os.getenv("JWT_SHARED_SECRET", "lab-demo-signing-secret-rotate-in-prod")
JWT_ISSUER = os.getenv("JWT_ISSUER", "http://keycloak:8080/realms/zero-trust")
JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "zt-api-gateway")
REQUIRE_MTLS_HEADER = os.getenv("REQUIRE_MTLS_HEADER", "true").lower() == "true"

SKU_PATTERN = re.compile(r"^[A-Z]{2,5}-[0-9]{3,6}$")
INJECTION_PATTERN = re.compile(r"(--|;|'|\bUNION\b|\bSELECT\b|\bDROP\b|<script|\$\()", re.IGNORECASE)

# Seeded in-memory order store (parameterized lookup by integer ID)
ORDERS_DB: dict[int, dict[str, Any]] = {
    1001: {"order_id": 1001, "owner_id": "alice", "sku": "SEC-1001", "quantity": 2, "total_usd": 199.98, "status": "shipped"},
    1002: {"order_id": 1002, "owner_id": "bob",   "sku": "SEC-2040", "quantity": 1, "total_usd": 549.00, "status": "processing"},
}


class SecurityError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def issue_jwt(sub: str, roles: list[str], ttl_seconds: int = 300, secret: str = JWT_SECRET) -> str:
    """Helper used in local lab tests to mint short-lived HS256 JWTs matching Keycloak claims."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": sub,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "exp": now + ttl_seconds,
        "realm_access": {"roles": roles},
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def verify_jwt(auth_header: str | None, secret: str = JWT_SECRET) -> dict[str, Any]:
    if not auth_header or not auth_header.startswith("Bearer "):
        raise SecurityError(401, "Missing or invalid Authorization Bearer token")
    token = auth_header.split(" ", 1)[1].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise SecurityError(401, "Malformed JWT structure")

    h_b64, p_b64, sig_b64 = parts
    expected_sig = _b64url_encode(
        hmac.new(secret.encode(), f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise SecurityError(401, "Invalid JWT signature")

    header = json.loads(_b64url_decode(h_b64))
    if header.get("alg") != "HS256":
        raise SecurityError(401, "Disallowed JWT signing algorithm")

    claims = json.loads(_b64url_decode(p_b64))
    now = int(time.time())
    if claims.get("exp", 0) < now:
        raise SecurityError(401, "JWT has expired (short-lived token policy)")
    if claims.get("iss") != JWT_ISSUER:
        raise SecurityError(401, "Untrusted JWT issuer")
    if claims.get("aud") != JWT_AUDIENCE:
        raise SecurityError(401, "Invalid JWT audience")
    return claims


def enforce_mtls(headers: dict[str, str]) -> None:
    if REQUIRE_MTLS_HEADER and headers.get("x-gateway-mtls-verified", "").lower() != "true":
        raise SecurityError(403, "Direct access denied: mTLS gateway verification required")


def validate_create_order_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Strict allow-list JSON schema validation (blocks mass assignment & injection)."""
    allowed_keys = {"sku", "quantity", "notes"}
    unexpected = set(payload.keys()) - allowed_keys
    if unexpected:
        raise SecurityError(422, f"Unexpected schema fields rejected (mass assignment defense): {sorted(unexpected)}")

    sku = str(payload.get("sku", ""))
    if not SKU_PATTERN.match(sku):
        raise SecurityError(422, "Invalid SKU format (expected e.g. SEC-1001)")

    qty = payload.get("quantity")
    if not isinstance(qty, int) or isinstance(qty, bool) or not (1 <= qty <= 50):
        raise SecurityError(422, "Quantity must be an integer between 1 and 50")

    notes = str(payload.get("notes", ""))
    if len(notes) > 200 or INJECTION_PATTERN.search(notes):
        raise SecurityError(422, "Rejected potentially malicious payload in notes field")

    return {"sku": sku, "quantity": qty, "notes": notes}


def get_order_secure(order_id: int, auth_header: str | None, headers: dict[str, str]) -> dict[str, Any]:
    enforce_mtls(headers)
    claims = verify_jwt(auth_header)
    order = ORDERS_DB.get(order_id)
    if not order:
        raise SecurityError(404, "Order not found")

    roles = claims.get("realm_access", {}).get("roles", [])
    subject = claims.get("sub")
    # OWASP API1:2023 BOLA enforcement
    if order["owner_id"] != subject and "admin" not in roles:
        raise SecurityError(403, "Forbidden: BOLA protection prevented cross-tenant object access")
    return order


def create_order_secure(payload: dict[str, Any], auth_header: str | None, headers: dict[str, str]) -> dict[str, Any]:
    enforce_mtls(headers)
    claims = verify_jwt(auth_header)
    clean = validate_create_order_payload(payload)
    new_id = max(ORDERS_DB.keys()) + 1
    record = {
        "order_id": new_id,
        "owner_id": claims["sub"],
        "sku": clean["sku"],
        "quantity": clean["quantity"],
        "notes": clean["notes"],
        "status": "created",
    }
    ORDERS_DB[new_id] = record
    return record


# Optional FastAPI ASGI wrapper when running inside Docker container
try:
    from fastapi import FastAPI, HTTPException, Request

    app = FastAPI(title="Zero Trust Orders API", version="1.0.0", docs_url=None, redoc_url=None)

    @app.get("/api/v1/orders/{order_id}")
    async def api_get_order(order_id: int, request: Request) -> dict[str, Any]:
        try:
            hdrs = {k.lower(): v for k, v in request.headers.items()}
            return get_order_secure(order_id, hdrs.get("authorization"), hdrs)
        except SecurityError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    @app.post("/api/v1/orders", status_code=201)
    async def api_create_order(request: Request) -> dict[str, Any]:
        try:
            hdrs = {k.lower(): v for k, v in request.headers.items()}
            body = await request.json()
            return create_order_secure(body, hdrs.get("authorization"), hdrs)
        except SecurityError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
except ImportError:
    app = None
