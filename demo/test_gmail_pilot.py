import asyncio
import json
from base64 import urlsafe_b64encode
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app.api.jwt_auth import create_access_token
from app.services.ml import nlp_adapter
from app.contracts.geolocation import GeoLocationResult
from app.core.config import settings
from app.integrations.gmail_client import SCOPE, GmailClient
from app.main import app
from app.models.gmail import GmailConnection
from app.models.user_model import UserModel
from app.repositories.db import SessionLocal, init_db
from app.services.gmail_analysis import LOCAL_TOOLS, analyze_gmail
from app.services.gmail_service import GmailService, now_ms
from app.services.ingestion.parser import EmailParser
from app.services.intelligence.geoip import LocalGeoIPProvider

BASE = "/api/v1/integrations/gmail"
MAILBOX = "pilot@gmail.com"



@pytest.fixture
def deterministic_intent_model(monkeypatch):
    """Exercise the Gmail pipeline without requiring private model weights."""
    class FakeIntentClassifier:
        _MODEL_AVAILABLE = True

        def process(self, data):
            phishing = "bank-review.example" in data["normalized_text"]
            return {
                "status": "success",
                "intent_label": "PHISHING" if phishing else "LEGITIMATE",
                "intent_confidence": 0.99,
                "social_engineering_flags": ["CREDENTIAL_REQUEST"] if phishing else [],
            }

    monkeypatch.setattr(nlp_adapter, "M2IntentClassifier", FakeIntentClassifier)

class FakeGoogle:
    def __init__(self):
        self.history = "100"
        self.arrivals: list[str] = []
        self.stale = False
        self.revoked = False
        self.expired = False
        self.raw_reads: list[str] = []
        self.groq_requests: list[dict] = []
        self.initial = [f"old{i}" for i in range(51)]
        self.old_date = now_ms() - 60000

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.url.host == "api.groq.com":
            body = json.loads(request.content)
            assert body["model"] == "openai/gpt-oss-120b"
            assert body["response_format"]["json_schema"]["strict"]
            assert request.headers["authorization"] == "Bearer fake-groq-key"
            assert all(marker not in request.content for marker in (b"bank-review.example", b"sender@example.com", b"fake-access", b"fake-refresh"))
            evidence = json.loads(body["messages"][1]["content"])
            assert set(evidence) == {"local_verdict", "local_risk_score", "findings"}
            assert all(set(finding) == {"code", "type", "source", "label"} for finding in evidence["findings"])
            self.groq_requests.append(evidence)
            codes = [finding["code"] for finding in evidence["findings"]]
            verdict = "SUSPICIOUS" if "reply_to_domain_mismatch" in codes else "BENIGN"
            return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps({
                "verdict": verdict, "finding_codes": codes if verdict == "SUSPICIOUS" else [],
            })}}]})
        if path == "/token":
            form = parse_qs(request.content.decode())
            if form["grant_type"] == ["authorization_code"]:
                assert form["code"] == ["fixture-code"]
                assert len(form["code_verifier"][0]) >= 43
            elif self.expired:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={
                "access_token": "fake-access", "refresh_token": "fake-refresh", "scope": SCOPE, "expires_in": 3600,
            })
        if path == "/revoke":
            self.revoked = True
            assert parse_qs(request.content.decode())["token"] == ["fake-refresh"]
            return httpx.Response(200)
        assert request.url.host == "gmail.googleapis.com"
        assert request.headers["authorization"] == "Bearer fake-access"
        if path.endswith("/profile"):
            return httpx.Response(200, json={"emailAddress": MAILBOX, "historyId": self.history})
        if path.endswith("/history"):
            if self.stale:
                return httpx.Response(404)
            return httpx.Response(200, json={
                "historyId": self.history,
                "history": [{"messagesAdded": [{"message": {"id": mid}} for mid in self.arrivals]}],
            })
        if path.endswith("/messages"):
            if "q" in request.url.params:
                return httpx.Response(200, json={"messages": [{"id": mid} for mid in self.arrivals]})
            assert request.url.params["maxResults"] == "50"
            assert request.url.params["labelIds"] == "INBOX"
            return httpx.Response(200, json={"messages": [{"id": mid} for mid in self.arrivals + self.initial]})
        message_id = path.rsplit("/", 1)[-1]
        if request.url.params["format"] == "raw":
            self.raw_reads.append(message_id)
            name = "demo_suspicious.eml" if message_id == "scam" else "demo_routine.eml"
            raw = Path(__file__).with_name(name).read_bytes()
            if message_id == "old0":
                raw = (
                    b"Received: by local.google.example ([9.9.9.9]) with SMTP; Fri, 27 Nov 2026 05:33:00 +0000\r\n"
                    b"Received: from outbound.example ([8.8.8.8]) by mx.google.com with ESMTPS; Fri, 27 Nov 2026 05:32:00 +0000\r\n"
                    b"Received: from earlier.example ([1.1.1.1]) by outbound.example with SMTP; Fri, 27 Nov 2026 05:31:00 +0000\r\n"
                    + raw
                )
            return httpx.Response(200, json={"raw": urlsafe_b64encode(raw).decode(), "sizeEstimate": len(raw)})
        return httpx.Response(200, json={
            "id": message_id, "labelIds": {"archived": [], "outgoing": ["SENT"]}.get(message_id, ["INBOX"]),
            "internalDate": str(self.old_date - int(message_id[3:]) if message_id.startswith("old") else now_ms()),
            "payload": {"headers": [{"name": "Subject", "value": message_id}, {"name": "From", "value": "Sender <sender@example.com>"}]},
        })


@pytest.mark.asyncio
async def test_private_gmail_pilot(monkeypatch, deterministic_intent_model):
    for name, value in {
        "DEMO_MODE": False, "GMAIL_ENABLED": True, "GMAIL_CLIENT_ID": "fake-client",
        "GMAIL_CLIENT_SECRET": "fake-secret",
        "GMAIL_REDIRECT_URI": "http://127.0.0.1:8000" + BASE + "/oauth/callback",
        "GMAIL_TOKEN_KEY": Fernet.generate_key().decode(), "JWT_SECRET_KEY": "fixture-signing-key-at-least-32-bytes-long",
        "REASONING_ENABLED": True, "GROQ_API_KEY": "fake-groq-key", "GEOLOCATION_EXTERNAL_ENABLED": True,
    }.items():
        monkeypatch.setattr(settings, name, value)

    original_send = httpx.AsyncClient.send
    async def assert_no_external_provider(client, request, **kwargs):
        assert request.url.host in {"testserver", "gmail.googleapis.com", "oauth2.googleapis.com", "api.groq.com"}
        if request.url.host != "testserver":
            assert isinstance(client._transport, httpx.MockTransport)
        return await original_send(client, request, **kwargs)
    monkeypatch.setattr(httpx.AsyncClient, "send", assert_no_external_provider)

    original_parse = EmailParser.parse

    def assert_memory_parse(parser, raw_bytes, **kwargs):
        assert parser.storage_dir is None and kwargs.get("trust_auth_headers") is False
        return original_parse(parser, raw_bytes, **kwargs)

    monkeypatch.setattr(EmailParser, "parse", assert_memory_parse)

    async def fake_local_geo(_provider, ip):
        if ip == "8.8.8.8":
            return GeoLocationResult(ip=ip, success=True, source="local_geoip", country="United States", latitude=38, longitude=-97)
        return None

    monkeypatch.setattr(LocalGeoIPProvider, "lookup", fake_local_geo)

    init_db()
    with SessionLocal() as db:
        db.add_all([
            UserModel(id="test-owner", email=MAILBOX, hashed_password="unused", role="admin", tenant_id="pilot", created_at=datetime.now(timezone.utc)),
            UserModel(id="test-other", email="other@gmail.com", hashed_password="unused", role="admin", tenant_id="other-tenant", created_at=datetime.now(timezone.utc)),
        ])
        db.commit()

    owner = {"Authorization": "Bearer " + create_access_token("test-owner", MAILBOX, "admin", "pilot")}
    other = {"Authorization": "Bearer " + create_access_token("test-other", "other@gmail.com", "admin", "other-tenant")}
    google = FakeGoogle()
    async with httpx.AsyncClient(transport=httpx.MockTransport(google)) as transport:
        service = GmailService(GmailClient(transport))
        monkeypatch.setattr(app.state, "gmail", service, raising=False)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            assert (await client.get(BASE + "/messages")).status_code == 401
            assert (await client.get(BASE + "/connection", headers=other)).json()["status"] == "disconnected"
            assert (await client.get(BASE + "/messages", headers=other)).json() == []
            assert (await client.get(BASE + "/alerts", headers=other)).json() == []

            connect = await client.post(BASE + "/connect", headers=owner)
            assert connect.status_code == 200
            query = parse_qs(httpx.URL(connect.json()["authorization_url"]).query.decode())
            assert query["code_challenge_method"] == ["S256"]
            assert query["scope"] == [SCOPE]
            callback = BASE + "/oauth/callback"
            assert (await client.get(callback, params={"state": "bad", "code": "fixture-code"})).headers["location"].endswith("/connect-error")
            params = {"state": query["state"][0], "code": "fixture-code"}
            assert (await client.get(callback, params=params)).headers["location"].endswith("/investigation/gmail")
            assert (await client.get(callback, params=params)).headers["location"].endswith("/connect-error")
            with SessionLocal() as db:
                connection = db.scalar(select(GmailConnection).where(GmailConnection.user_id == "test-owner"))
                connection_id = connection.id
                assert connection.refresh_token != "fake-refresh"

            await service.sync(connection_id)
            inbox = (await client.get(BASE + "/messages", headers=owner)).json()
            assert len(inbox) == 50 and inbox[0]["id"] == "old0"
            assert all(row["scan_status"] == "unscanned" for row in inbox)
            assert google.raw_reads == []
            path = BASE + "/messages/old0/investigate"
            assert (await client.post(path, headers=other)).status_code == 404
            first, second = await asyncio.gather(client.post(path, headers=owner), client.post(path, headers=owner))
            assert first.status_code == second.status_code == 200
            case_id = first.json()["case_id"]
            assert second.json()["case_id"] == case_id and google.raw_reads == ["old0"]
            assert (await client.get(BASE + "/messages/old0", headers=owner)).json()["case_id"] == case_id
            investigations = "/api/v1/investigations"
            visible = (await client.get(investigations, headers=owner)).json()["cases"]
            assert [(case["case_id"], case["subject"]) for case in visible] == [(case_id, "Project rehearsal at 3 pm")]
            assert (await client.get(investigations, headers=other)).json()["cases"] == []
            report_path = f"{investigations}/{case_id}/report"
            report = (await client.get(report_path, headers=owner)).json()
            assert report["email_artifact"]["source"] == "gmail"
            assert report["origin_ip"] == "8.8.8.8" and report["origin_basis"] == "gmail_ingress"
            assert [hop["ip"] for hop in report["geolocation"]] == ["8.8.8.8", "1.1.1.1"]
            assert report["geolocation"][0]["country"] == "United States"
            assert report["evidence_summary"]["total_evidence_items"] > 0
            assert len(report["case_summary"]["eml_sha256"]) == len(report["audit_chain_last_hash"]) == 64
            assert (await client.get(report_path, headers=other)).status_code == 404

            geolocation_path = f"{investigations}/{case_id}/geolocation"
            received_ips = []

            class StubLocationManager:
                async def lookup(self, ip, *, max_external_calls):
                    assert max_external_calls == 3
                    received_ips.append(ip)
                    return GeoLocationResult(ip=ip, source="provider", success=True, provider="test-provider",
                                             country="Ghana", country_code="GH", latitude=5.6, longitude=0.0)

            monkeypatch.setattr("app.services.intelligence.geoip.get_geolocation_manager", StubLocationManager)
            assert report["relay_lookup_available"] and report["geolocation"][1]["lat"] is None
            assert (await client.post(geolocation_path, headers=owner, json={"share_public_relay_ips": False})).status_code == 422
            assert (await client.post(geolocation_path, headers=other, json={"share_public_relay_ips": True})).status_code == 404
            assert received_ips == []
            located = await client.post(geolocation_path, headers=owner, json={"share_public_relay_ips": True})
            assert located.json() == {"attempted": 1, "located_hops": 1}
            assert received_ips == ["1.1.1.1"]
            updated = (await client.get(report_path, headers=owner)).json()
            relay = updated["geolocation"][1]
            assert (relay["lat"], relay["lng"], relay["map_precision"]) == (5.6, 0.0, "provider_estimate")
            assert relay["provider_observations"][0]["provider"] == "test-provider"
            assert updated["audit_chain_last_hash"] == report["audit_chain_last_hash"]
            assert not updated["relay_lookup_available"]
            assert (await client.get(geolocation_path, headers=owner)).json()["hops"][1] == relay
            assert (await client.get(BASE + "/alerts", headers=owner)).json() == []
            assert google.groq_requests == []
            consent = BASE + "/connection/ai-verdicts"
            assert (await client.post(consent, headers=other, json={"enabled": True})).status_code == 409
            assert (await client.post(consent, headers=owner, json={"enabled": True})).json() == {"enabled": True}

            google.history = "101"
            google.arrivals = ["scam", "ordinary", "archived", "outgoing"]
            worker = asyncio.create_task(service.run())
            try:
                async with asyncio.timeout(20):
                    while len(google.groq_requests) < 3:
                        await asyncio.sleep(0.05)
                    while (await client.get(BASE + "/messages/scam", headers=owner)).json().get("scan_status") != "scanned":
                        await asyncio.sleep(0.05)
            finally:
                worker.cancel()
                with suppress(asyncio.CancelledError):
                    await worker
            alerts = (await client.get(BASE + "/alerts", headers=owner)).json()
            scan = (await client.get(BASE + "/messages/scam", headers=owner)).json()["result"]
            assert scan, "Gmail scan did not finish"
            assert [alert["message_id"] for alert in alerts] == ["scam"], scan
            assert scan["verdict_source"] == "groq" and scan["verdict"] == "SUSPICIOUS"
            assert all(finding["cited"] for finding in scan["findings"])
            assert "archived" in google.raw_reads and "outgoing" not in google.raw_reads
            assert len({item["type"] for item in scan["findings"]}) >= 2, scan["checked"]
            assert set(scan["checked"]) <= LOCAL_TOOLS
            assert "bank-review.example" not in str(scan) and "SPF" not in str(scan)
            assert alerts[0]["unread"]
            assert (await client.get(BASE + "/messages/scam", headers=owner)).json()["case_id"] is None
            assert (await client.post(BASE + "/alerts/scam/read", headers=owner)).status_code == 200

            restarted = GmailService(GmailClient(transport))
            monkeypatch.setattr(app.state, "gmail", restarted)
            assert (await client.get(BASE + "/connection", headers=owner)).json()["groq_enabled"]
            google.stale = True
            await restarted.sync(connection_id)
            assert await restarted.scan_next(connection_id) is False
            assert google.raw_reads.count("scam") == 1
            alerts = (await client.get(BASE + "/alerts", headers=owner)).json()
            assert len(alerts) == 1 and not alerts[0]["unread"]

            google.expired = True
            restarted.mailboxes[connection_id].access = None
            with pytest.raises(httpx.HTTPStatusError) as failure:
                await restarted.sync(connection_id)
            restarted.record_failure(connection_id, failure.value)
            assert (await client.get(BASE + "/connection", headers=owner)).json()["status"] == "reconnect"
            assert (await client.delete(BASE + "/connection", headers=owner)).json() == {"revoked": True}
            assert google.revoked
            assert (await client.get(BASE + "/messages", headers=owner)).json() == []
            assert (await client.get(BASE + "/alerts", headers=owner)).json() == []
            assert (await client.get(report_path, headers=owner)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(("verdict", "codes", "expected"), [
    ("MALICIOUS", ["invented_evidence"], "local_fallback"),
    ("BENIGN", [], "local_safety"),
])
async def test_groq_cannot_suppress_a_corroborated_gmail_warning(monkeypatch, deterministic_intent_model, verdict, codes, expected):
    monkeypatch.setattr(settings, "REASONING_ENABLED", True)
    monkeypatch.setattr(settings, "GROQ_API_KEY", "fake-groq-key")
    raw = Path(__file__).with_name("demo_suspicious.eml").read_bytes()
    answer = json.dumps({"verdict": verdict, "finding_codes": codes})
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json={"choices": [{"message": {"content": answer}}]}))
    async with httpx.AsyncClient(transport=transport) as client:
        result = await analyze_gmail(urlsafe_b64encode(raw).decode(), len(raw), review_client=client)
    assert result["alert"] and result["verdict"] == result["local_verdict"], result["checked"]
    assert result["verdict_source"] == expected



@pytest.mark.asyncio
async def test_each_account_connects_and_syncs_only_its_mailbox(monkeypatch):
    from app.services.gmail_service import configured

    for name, value in {
        "DEMO_MODE": False,
        "GMAIL_ENABLED": True,
        "GMAIL_CLIENT_ID": "fake-client",
        "GMAIL_CLIENT_SECRET": "fake-secret",
        "GMAIL_REDIRECT_URI": "http://127.0.0.1:8000" + BASE + "/oauth/callback",
        "GMAIL_TOKEN_KEY": Fernet.generate_key().decode(),
        "JWT_SECRET_KEY": "multi-account-test-key-at-least-32-bytes-long",
        "GROQ_API_KEY": "fake-groq-key",
        "REASONING_ENABLED": True,
    }.items():
        monkeypatch.setattr(settings, name, value)
    assert configured()

    init_db()
    headers = {}
    with SessionLocal.begin() as db:
        for username, tenant in (("alpha", "team-a"), ("beta", "team-b")):
            user_id = "gmail-test-" + username
            email = username + "@workstation.example"
            db.add(UserModel(
                id=user_id, email=email, hashed_password="unused", role="analyst",
                tenant_id=tenant, created_at=datetime.now(timezone.utc),
            ))
            headers[username] = {"Authorization": "Bearer " + create_access_token(user_id, email, "analyst", tenant)}

    revoked: list[str] = []

    def google(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/token":
            form = parse_qs(request.content.decode())
            mailbox = form["code"][0]
            return httpx.Response(200, json={
                "access_token": mailbox, "refresh_token": "refresh-" + mailbox, "scope": SCOPE, "expires_in": 3600,
            })
        if path == "/revoke":
            revoked.append(parse_qs(request.content.decode())["token"][0])
            return httpx.Response(200)
        mailbox = request.headers["authorization"].removeprefix("Bearer ")
        assert mailbox in {"alpha", "beta"}
        if path.endswith("/profile"):
            return httpx.Response(200, json={"emailAddress": mailbox + "@gmail.com", "historyId": mailbox + "-cursor"})
        if path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": "shared-id"}, {"id": mailbox + "-only"}]})
        return httpx.Response(200, json={
            "id": path.rsplit("/", 1)[-1], "labelIds": ["INBOX"], "internalDate": "1700000000000",
            "payload": {"headers": [{"name": "Subject", "value": mailbox + " subject"}]},
        })

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(google)) as provider,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as alpha,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as beta,
    ):
        service = GmailService(GmailClient(provider))
        monkeypatch.setattr(app.state, "gmail", service, raising=False)

        async def start(client: httpx.AsyncClient, username: str) -> str:
            response = await client.post(BASE + "/connect", headers=headers[username])
            assert response.status_code == 200
            query = httpx.URL(response.json()["authorization_url"]).params
            assert "select_account" in query["prompt"]
            assert "login_hint" not in query
            return query["state"]

        async def callback(client: httpx.AsyncClient, state: str, code: str) -> str:
            response = await client.get(BASE + "/oauth/callback", params={"state": state, "code": code})
            assert response.status_code == 303
            return response.headers["location"]

        state = await start(alpha, "alpha")
        assert (await callback(beta, state, "alpha")).endswith("/connect-error")
        assert (await callback(alpha, state, "alpha")).endswith("/investigation/gmail")
        assert (await callback(alpha, state, "alpha")).endswith("/connect-error")
        assert (await callback(beta, await start(beta, "beta"), "alpha")).endswith("/connect-error")
        assert (await callback(beta, await start(beta, "beta"), "beta")).endswith("/investigation/gmail")

        worker = asyncio.create_task(service.run())
        try:
            async with asyncio.timeout(10):
                for client, name in ((alpha, "alpha"), (beta, "beta")):
                    while not (await client.get(BASE + "/messages", headers=headers[name])).json():
                        await asyncio.sleep(0.05)
        finally:
            worker.cancel()
            with suppress(asyncio.CancelledError):
                await worker

        for client, name, other in ((alpha, "alpha", "beta"), (beta, "beta", "alpha")):
            auth = headers[name]
            conn = (await client.get(BASE + "/connection", headers=auth)).json()
            assert conn["status"] == "connected" and conn["email"] == name + "@gmail.com"
            assert (await client.get(BASE + "/messages/shared-id", headers=auth)).json()["subject"] == name + " subject"
            assert (await client.get(BASE + "/messages/" + other + "-only", headers=auth)).status_code == 404

        consent = BASE + "/connection/ai-verdicts"
        assert (await alpha.post(consent, headers=headers["alpha"], json={"enabled": True})).status_code == 200
        assert (await beta.get(BASE + "/connection", headers=headers["beta"])).json()["groq_enabled"] is False
        assert (await callback(alpha, await start(alpha, "alpha"), "beta")).endswith("/connect-error")

        assert (await alpha.delete(BASE + "/connection", headers=headers["alpha"])).json() == {"revoked": True}
        assert revoked == ["refresh-alpha"]
        assert (await alpha.get(BASE + "/messages", headers=headers["alpha"])).json() == []
        assert (await beta.get(BASE + "/messages/shared-id", headers=headers["beta"])).json()["subject"] == "beta subject"
        assert (await beta.delete(BASE + "/connection", headers=headers["beta"])).json() == {"revoked": True}
        assert revoked == ["refresh-alpha", "refresh-beta"]
