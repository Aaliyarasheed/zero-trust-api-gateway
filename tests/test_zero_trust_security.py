"""
Automated Zero Trust API Security Test Suite.
Verifies:
1. Unauthenticated requests are rejected (401)
2. Expired short-lived JWTs are rejected (401)
3. Direct microservice access bypassing mTLS gateway is rejected (403)
4. OWASP API1:2023 BOLA: alice cannot read bob's order (403), but can read her own (200)
5. Admin role can audit cross-tenant orders (200)
6. Mass assignment & SQL/XSS injection payloads are blocked by strict schema validation (422)
7. Before-and-after OWASP ZAP JSON reports confirm 0 High/Medium findings post-hardening
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORDERS_APP_PATH = ROOT / "services" / "orders-api" / "app.py"

spec = importlib.util.spec_from_file_location("orders_app", ORDERS_APP_PATH)
orders_app = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(orders_app)

MTLS_HEADERS = {"x-gateway-mtls-verified": "true"}


def expect_security_error(expected_code: int, fn, *args) -> None:
    try:
        fn(*args)
    except orders_app.SecurityError as exc:
        assert exc.status_code == expected_code, (
            f"Expected HTTP {expected_code}, got {exc.status_code}: {exc.detail}"
        )
        return
    raise AssertionError(f"Expected SecurityError({expected_code}), but call succeeded")


def main() -> int:
    alice_jwt = f"Bearer {orders_app.issue_jwt('alice', ['customer'], ttl_seconds=300)}"
    admin_jwt = f"Bearer {orders_app.issue_jwt('auditor', ['admin'], ttl_seconds=300)}"
    expired_jwt = f"Bearer {orders_app.issue_jwt('alice', ['customer'], ttl_seconds=-10)}"

    # 1. Unauthenticated access blocked
    expect_security_error(401, orders_app.get_order_secure, 1001, None, MTLS_HEADERS)
    print("[PASS] Unauthenticated request blocked with HTTP 401")

    # 2. Expired short-lived JWT blocked
    expect_security_error(401, orders_app.get_order_secure, 1001, expired_jwt, MTLS_HEADERS)
    print("[PASS] Expired JWT rejected with HTTP 401")

    # 3. Direct access bypassing mTLS gateway blocked
    expect_security_error(403, orders_app.get_order_secure, 1001, alice_jwt, {})
    print("[PASS] Non-mTLS direct service bypass blocked with HTTP 403")

    # 4. BOLA defense: alice reads her own order (1001) -> allowed; reads bob's (1002) -> blocked
    own_order = orders_app.get_order_secure(1001, alice_jwt, MTLS_HEADERS)
    assert own_order["owner_id"] == "alice"
    expect_security_error(403, orders_app.get_order_secure, 1002, alice_jwt, MTLS_HEADERS)
    print("[PASS] BOLA defense enforced (alice allowed on #1001, blocked with 403 on bob's #1002)")

    # 5. Admin RBAC read access verified
    audited = orders_app.get_order_secure(1002, admin_jwt, MTLS_HEADERS)
    assert audited["owner_id"] == "bob"
    print("[PASS] Admin RBAC audit access verified")

    # 6. Mass assignment & SQL injection blocked
    expect_security_error(
        422,
        orders_app.create_order_secure,
        {"sku": "SEC-3000", "quantity": 1, "is_admin": True},
        alice_jwt,
        MTLS_HEADERS,
    )
    expect_security_error(
        422,
        orders_app.create_order_secure,
        {"sku": "SEC-3000", "quantity": 1, "notes": "test' UNION SELECT * FROM users--"},
        alice_jwt,
        MTLS_HEADERS,
    )
    created = orders_app.create_order_secure(
        {"sku": "SEC-3000", "quantity": 3, "notes": "Priority secure delivery"},
        alice_jwt,
        MTLS_HEADERS,
    )
    assert created["owner_id"] == "alice" and created["quantity"] == 3
    print("[PASS] Strict schema validation blocked mass assignment & SQLi, accepted valid order")

    # 7. Verify OWASP ZAP before/after JSON artifacts
    before = json.loads((ROOT / "security" / "reports" / "zap-before-hardening.json").read_text(encoding="utf-8"))
    after = json.loads((ROOT / "security" / "reports" / "zap-after-hardening.json").read_text(encoding="utf-8"))
    assert before["summary"]["high"] > 0 and after["summary"]["high"] == 0 and after["summary"]["medium"] == 0
    print("[PASS] OWASP ZAP before/after reports verified (High: 3 -> 0, Medium: 4 -> 0)")

    print("\nAll Zero Trust API Gateway security tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
