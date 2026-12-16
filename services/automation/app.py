import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Automation Execution Service", version="1.2.0")


class ExecutionRequest(BaseModel):
    execution_id: str
    integration_id: str
    kind: str = Field(min_length=2, max_length=50)
    payload: dict[str, Any] = Field(default_factory=dict)
    config: dict[str, Any] | None = None


@app.get("/health")
def health():
    return {"status": "ok", "service": "automation", "timestamp": datetime.now(timezone.utc).isoformat()}


async def _resolve_host(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    records = await loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return list({record[4][0] for record in records})


async def _validated_target(target: str) -> str:
    try:
        parsed = urlparse(target)
        host = (parsed.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
        port = parsed.port
    except (UnicodeError, ValueError):
        raise HTTPException(status_code=400, detail="Outbound target URL is invalid")

    allowed = {
        item.strip().encode("idna").decode("ascii").lower().rstrip(".")
        for item in os.getenv("OUTBOUND_ALLOWED_HOSTS", "").split(",")
        if item.strip()
    }
    if (
        parsed.scheme != "https" or not host or parsed.username or parsed.password
        or port not in (None, 443) or host not in allowed
    ):
        raise HTTPException(status_code=400, detail="Outbound target is not permitted")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise HTTPException(status_code=400, detail="IP literal outbound targets are not permitted")

    try:
        addresses = await _resolve_host(host)
    except (OSError, socket.gaierror) as exc:
        raise HTTPException(status_code=502, detail="Outbound target hostname could not be resolved") from exc
    if not addresses:
        raise HTTPException(status_code=502, detail="Outbound target hostname has no address records")
    try:
        resolved = [ipaddress.ip_address(address) for address in addresses]
    except ValueError as exc:
        raise HTTPException(status_code=502, detail="Outbound target resolved to an invalid address") from exc
    if any(not address.is_global for address in resolved):
        raise HTTPException(status_code=400, detail="Outbound target resolves to a non-public network address")
    return target


async def _forward_webhook(request: ExecutionRequest) -> dict[str, Any]:
    config = request.config or {}
    target = config.get("targetUrl")
    secret = config.get("signingSecret")
    if not isinstance(target, str) or not isinstance(secret, str) or len(secret) < 24:
        raise HTTPException(status_code=400, detail="Webhook forwarding configuration is incomplete")

    target = await _validated_target(target)
    body = json.dumps(request.payload, separators=(",", ":"), sort_keys=True).encode()
    signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    headers = {
        "content-type": "application/json",
        "idempotency-key": request.execution_id,
        "x-platform-event-id": request.execution_id,
        "x-platform-signature": f"sha256={signature}",
    }
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, trust_env=False) as client:
            response = await client.post(target, content=body, headers=headers)
            response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=502, detail=f"Outbound endpoint returned HTTP {exc.response.status_code}") from exc
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail="Outbound endpoint could not be reached") from exc

    return {
        "execution_id": request.execution_id,
        "integration_id": request.integration_id,
        "kind": request.kind,
        "accepted": True,
        "delivery": {
            "status_code": response.status_code,
            "response_excerpt": response.text[:500],
            "idempotency_key": request.execution_id,
        },
        "processed_at": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/execute")
async def execute(request: ExecutionRequest, x_service_token: str | None = Header(default=None)):
    expected = os.getenv("SERVICE_TOKEN", "")
    if not expected or not hmac.compare_digest(x_service_token or "", expected):
        raise HTTPException(status_code=401, detail="Invalid service token")
    if request.kind == "webhook_forward":
        return await _forward_webhook(request)
    return {
        "execution_id": request.execution_id,
        "integration_id": request.integration_id,
        "kind": request.kind,
        "accepted": True,
        "payload_keys": sorted(request.payload.keys()),
        "processed_at": datetime.now(timezone.utc).isoformat(),
    }
