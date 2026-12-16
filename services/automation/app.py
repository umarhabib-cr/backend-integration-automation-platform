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

import aiohttp
from fastapi import FastAPI, Header, HTTPException
from starlette.responses import JSONResponse
from pydantic import BaseModel, Field

MAX_REQUEST_BYTES = 1024 * 1024


app = FastAPI(title="Automation Execution Service", version="1.2.0")


class RequestSizeLimitMiddleware:
    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers", []))
        raw_length = headers.get(b"content-length")
        if raw_length:
            try:
                if int(raw_length) > self.max_bytes:
                    response = JSONResponse(status_code=413, content={"detail": "Request body exceeds 1 MiB"})
                    await response(scope, receive, send)
                    return
            except ValueError:
                response = JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})
                await response(scope, receive, send)
                return

        received = 0
        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _RequestBodyTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _RequestBodyTooLarge:
            response = JSONResponse(status_code=413, content={"detail": "Request body exceeds 1 MiB"})
            await response(scope, receive, send)


class _RequestBodyTooLarge(Exception):
    pass


app.add_middleware(RequestSizeLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)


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


async def _validated_target(target: str) -> tuple[str, str, list[str]]:
    try:
        parsed = urlparse(target)
        host = (parsed.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
        port = parsed.port
    except (UnicodeError, ValueError):
        raise HTTPException(status_code=400, detail="Outbound target URL is invalid")

    allowed = set()
    try:
        allowed = {
            item.strip().encode("idna").decode("ascii").lower().rstrip(".")
            for item in os.getenv("OUTBOUND_ALLOWED_HOSTS", "").split(",")
            if item.strip()
        }
    except UnicodeError as exc:
        raise HTTPException(status_code=500, detail="Outbound hostname allowlist is invalid") from exc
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
    # Return the exact vetted addresses. The HTTP connector below is pinned to this
    # set, so it cannot perform a second DNS lookup after this security check.
    return target, host, list(dict.fromkeys(str(address) for address in resolved))


class _PinnedResolver(aiohttp.abc.AbstractResolver):
    def __init__(self, hostname: str, addresses: list[str]):
        self.hostname = hostname
        self.addresses = addresses

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET):
        normalized = host.encode("idna").decode("ascii").lower().rstrip(".")
        if normalized != self.hostname or port != 443:
            raise OSError("Pinned resolver refused an unexpected destination")
        records = []
        for address in self.addresses:
            ip = ipaddress.ip_address(address)
            if family not in (socket.AF_UNSPEC, ip.version == 4 and socket.AF_INET or socket.AF_INET6):
                continue
            records.append({
                "hostname": host,
                "host": address,
                "port": port,
                "family": socket.AF_INET if ip.version == 4 else socket.AF_INET6,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            })
        if not records:
            raise OSError("No pinned address matches the requested address family")
        return records

    async def close(self):
        return None


async def _post_pinned(target: str, host: str, addresses: list[str], body: bytes, headers: dict[str, str]):
    resolver = _PinnedResolver(host, addresses)
    connector = aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False, ssl=True)
    timeout = aiohttp.ClientTimeout(total=10)
    async with aiohttp.ClientSession(
        connector=connector, timeout=timeout, trust_env=False,
        auto_decompress=False,
    ) as session:
        async with session.post(target, data=body, headers=headers, allow_redirects=False) as response:
            response.raise_for_status()
            excerpt = (await response.content.read(501))[:500].decode("utf-8", errors="replace")
            return response.status, excerpt


async def _forward_webhook(request: ExecutionRequest) -> dict[str, Any]:
    config = request.config or {}
    target = config.get("targetUrl")
    secret = config.get("signingSecret")
    if not isinstance(target, str) or not isinstance(secret, str) or len(secret) < 24:
        raise HTTPException(status_code=400, detail="Webhook forwarding configuration is incomplete")

    target, host, addresses = await _validated_target(target)
    body = json.dumps(request.payload, separators=(",", ":"), sort_keys=True).encode()
    signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    headers = {
        "content-type": "application/json",
        "idempotency-key": request.execution_id,
        "x-platform-event-id": request.execution_id,
        "x-platform-signature": f"sha256={signature}",
    }
    try:
        status_code, response_excerpt = await _post_pinned(target, host, addresses, body, headers)
    except aiohttp.ClientResponseError as exc:
        raise HTTPException(status_code=502, detail=f"Outbound endpoint returned HTTP {exc.status}") from exc
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
        raise HTTPException(status_code=502, detail="Outbound endpoint could not be reached") from exc

    return {
        "execution_id": request.execution_id,
        "integration_id": request.integration_id,
        "kind": request.kind,
        "accepted": True,
        "delivery": {
            "status_code": status_code,
            "response_excerpt": response_excerpt,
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
