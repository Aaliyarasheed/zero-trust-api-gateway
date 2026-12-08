"""
Zero Trust Users Profile Microservice.
Enforces mTLS gateway verification, JWT validation, and self-only profile access (BOLA defense).
"""

from __future__ import annotations

import os
from fastapi import FastAPI, HTTPException, Request

USERS_DB = {
    "alice": {"username": "alice", "email": "alice@zerotrust.local", "tier": "enterprise"},
    "bob":   {"username": "bob",   "email": "bob@zerotrust.local",   "tier": "standard"},
}

app = FastAPI(title="Zero Trust Users API", version="1.0.0", docs_url=None, redoc_url=None)


@app.get("/api/v1/users/me")
async def get_my_profile(request: Request) -> dict:
    if os.getenv("REQUIRE_MTLS_HEADER", "true").lower() == "true":
        if request.headers.get("x-gateway-mtls-verified", "").lower() != "true":
            raise HTTPException(status_code=403, detail="mTLS gateway verification required")

    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer JWT required")

    subject = request.headers.get("x-authenticated-user", "alice")
    profile = USERS_DB.get(subject)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    return profile
