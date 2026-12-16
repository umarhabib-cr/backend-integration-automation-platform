import asyncio
import hashlib
import hmac
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
import pytest

import app as automation


class ASGITestClient:
    def _request(self, method, path, **kwargs):
        async def send():
            transport = httpx.ASGITransport(app=automation.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as session:
                return await session.request(method, path, **kwargs)
        return asyncio.run(send())

    def get(self, path, **kwargs):
        return self._request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self._request("POST", path, **kwargs)


client = ASGITestClient()
TOKEN = "test-service-token"


@pytest.fixture(autouse=True)
def service_token(monkeypatch):
    monkeypatch.setenv("SERVICE_TOKEN", TOKEN)


@pytest.fixture
def public_dns(monkeypatch):
    async def resolve(_host):
        return ["93.184.216.34"]
    monkeypatch.setattr(automation, "_resolve_host", resolve)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["service"] == "automation"


def test_execute_rejects_request_body_over_one_mib():
    response = client.post("/execute", headers={"x-service-token": TOKEN},
        content=b"x" * (1024 * 1024 + 1))
    assert response.status_code == 413


def test_execute_rejects_invalid_service_token():
    response = client.post("/execute", headers={"x-service-token": "wrong"},
        json={"execution_id": "e1", "integration_id": "i1", "kind": "generic"})
    assert response.status_code == 401


def test_generic_execution_returns_normalized_summary():
    response = client.post("/execute", headers={"x-service-token": TOKEN},
        json={"execution_id": "e1", "integration_id": "i1", "kind": "generic", "payload": {"customer": "42"}})
    assert response.status_code == 200
    assert response.json()["payload_keys"] == ["customer"]


def test_webhook_forward_sends_signed_idempotent_request(monkeypatch, public_dns):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "hooks.example.com")
    calls = {}

    async def fake_post(target, host, addresses, body, headers):
        calls.update(target=target, host=host, addresses=addresses, body=body, headers=headers)
        return 202, "accepted"

    monkeypatch.setattr(automation, "_post_pinned", fake_post)
    payload = {"order": 123, "status": "paid"}
    response = client.post("/execute", headers={"x-service-token": TOKEN}, json={
        "execution_id": "execution-123", "integration_id": "integration-456",
        "kind": "webhook_forward", "payload": payload,
        "config": {"targetUrl": "https://hooks.example.com/events", "signingSecret": "a-very-long-test-signing-secret"},
    })
    assert response.status_code == 200
    assert calls["target"] == "https://hooks.example.com/events"
    assert calls["host"] == "hooks.example.com"
    assert calls["addresses"] == ["93.184.216.34"]
    assert calls["headers"]["idempotency-key"] == "execution-123"
    expected = hmac.new(b"a-very-long-test-signing-secret",
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(), hashlib.sha256).hexdigest()
    assert calls["headers"]["x-platform-signature"] == f"sha256={expected}"


def test_pinned_resolver_returns_only_prevalidated_addresses():
    resolver = automation._PinnedResolver("hooks.example.com", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
    records = asyncio.run(resolver.resolve("hooks.example.com", 443, family=__import__("socket").AF_UNSPEC))
    assert {record["host"] for record in records} == {
        "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"
    }
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve("attacker.example", 443))
    with pytest.raises(OSError):
        asyncio.run(resolver.resolve("hooks.example.com", 8443))


@pytest.mark.parametrize("target", [
    "http://hooks.example.com/events",
    "https://not-allowed.example/events",
    "https://127.0.0.1/private",
    "https://user:pass@hooks.example.com/events",
])
def test_webhook_forward_blocks_unsafe_targets(monkeypatch, target):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "hooks.example.com")
    response = client.post("/execute", headers={"x-service-token": TOKEN}, json={
        "execution_id": "execution-123", "integration_id": "integration-456",
        "kind": "webhook_forward", "payload": {},
        "config": {"targetUrl": target, "signingSecret": "a-very-long-test-signing-secret"},
    })
    assert response.status_code == 400


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"])
def test_webhook_forward_blocks_private_and_link_local_dns_results(monkeypatch, address):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "hooks.example.com")
    async def resolve(_host):
        return [address]
    monkeypatch.setattr(automation, "_resolve_host", resolve)
    response = client.post("/execute", headers={"x-service-token": TOKEN}, json={
        "execution_id": "execution-ssrf", "integration_id": "integration-456",
        "kind": "webhook_forward", "payload": {},
        "config": {"targetUrl": "https://hooks.example.com/events", "signingSecret": "a-very-long-test-signing-secret"},
    })
    assert response.status_code == 400


def test_webhook_forward_rejects_mixed_public_and_private_dns(monkeypatch):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "hooks.example.com")
    async def resolve(_host):
        return ["93.184.216.34", "10.0.0.5"]
    monkeypatch.setattr(automation, "_resolve_host", resolve)
    response = client.post("/execute", headers={"x-service-token": TOKEN}, json={
        "execution_id": "execution-mixed-dns", "integration_id": "integration-456",
        "kind": "webhook_forward", "payload": {},
        "config": {"targetUrl": "https://hooks.example.com/events", "signingSecret": "a-very-long-test-signing-secret"},
    })
    assert response.status_code == 400

def test_streaming_request_limit_without_content_length():
    async def run():
        messages = [
            {"type": "http.request", "body": b"123", "more_body": True},
            {"type": "http.request", "body": b"45", "more_body": True},
        ]
        sent = []

        async def receive():
            return messages.pop(0)

        async def send(message):
            sent.append(message)

        async def consume_body(scope, receive, send):
            while True:
                message = await receive()
                if not message.get("more_body", False):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        middleware = automation.RequestSizeLimitMiddleware(consume_body, max_bytes=4)
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/execute",
            "raw_path": b"/execute",
            "query_string": b"",
            "headers": [],
            "server": ("test", 80),
            "client": ("127.0.0.1", 12345),
        }
        await middleware(scope, receive, send)
        assert sent[0]["type"] == "http.response.start"
        assert sent[0]["status"] == 413
        body = sent[1]["body"]
        assert b"exceeds 1 MiB" in body

    asyncio.run(run())

