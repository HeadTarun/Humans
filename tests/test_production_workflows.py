"""API regressions for authenticated uploads and private forensic records."""

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

import httpx
import pytest
from sqlalchemy import select

from app.api.jwt_auth import create_access_token
from app.api.uploads import MAX_EMAIL_BYTES
from app.core.config import settings
from app.main import app
from app.models import UserModel
from app.models.schema import CaseModel, EvidenceModel, IndicatorModel
from app.repositories.db import SessionLocal
from app.repositories.historical_repository import HistoricalRepository

EMAIL = Path(__file__).resolve().parent / "fixtures" / "scenario_a_benign.eml"


@pytest.fixture
def accounts(monkeypatch):
    monkeypatch.setattr(settings, "JWT_SECRET_KEY", "test-only-signing-key-for-forensic-regressions")
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    now = datetime.now(timezone.utc)
    users = {
        name: UserModel(
            id=f"production-regression-{name}", email=f"{name}@example.com", hashed_password="unused-by-test",
            tenant_id=tenant, role=role, created_at=now, is_active=True,
        )
        for name, tenant, role in [
            ("owner", "regression-a", "analyst"),
            ("viewer", "regression-a", "viewer"),
            ("outside", "regression-b", "admin"),
        ]
    }
    headers = {
        name: {"Authorization": "Bearer " + create_access_token(user.id, user.email, user.role, user.tenant_id)}
        for name, user in users.items()
    }
    with SessionLocal.begin() as session:
        for user in users.values():
            session.merge(user)
    return headers


def upload():
    return {"file": ("routine.eml", EMAIL.read_bytes(), "message/rfc822")}


@pytest.mark.asyncio
async def test_email_case_reinvestigation_and_evidence_are_private(accounts):
    base = "/api/v1/investigations"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.post(f"{base}/analyze", files=upload())).status_code == 401
        assert (await client.post(f"{base}/analyze", files=upload(), headers=accounts["viewer"])).status_code == 403
        started = perf_counter()
        result = await client.post(f"{base}/analyze", files=upload(), headers=accounts["owner"])
        print(f"Synthetic email investigation: {(perf_counter() - started) * 1000:.0f} ms")
        assert result.status_code == 200, result.text
        case_id = result.json()["investigation_id"]
        case = f"{base}/{case_id}"
        report = (await client.get(f"{case}/report", headers=accounts["owner"])).json()
        assert report["case_summary"]["investigation_id"] == case_id
        assert report["case_summary"]["eml_sha256"] == hashlib.sha256(EMAIL.read_bytes()).hexdigest()
        assert report["email_artifact"]["source"] == "upload"
        assert {item["protocol"].lower() for item in report["email_artifact"]["reported_authentication"]} >= {"spf", "dkim", "dmarc"}
        timeline = (await client.get(f"{case}/timeline", headers=accounts["owner"])).json()
        assert timeline["events"] and any(event["source"] == "AUDIT_CHAIN" for event in timeline["events"])
        graph = (await client.get(f"{case}/graph", headers=accounts["owner"])).json()
        assert graph["edges"] and any(node["value"] == case_id for node in graph["nodes"])
        assert (await client.get(f"{case}/report", headers=accounts["outside"])).status_code == 404
        assert (await client.post(f"{case}/reinvestigate", files=upload(), headers=accounts["outside"])).status_code == 404

        with SessionLocal() as session:
            evidence_id = session.scalar(select(EvidenceModel.evidence_id).where(EvidenceModel.case_id == case_id).limit(1))
        note = await client.post(
            f"/api/v1/evidence/{evidence_id}/annotate",
            json={"note": "Reviewed message headers"}, headers=accounts["owner"],
        )
        assert note.status_code == 200, note.text
        assert note.json()["annotations"][0]["author"] == "owner@example.com"

        rerun = await client.post(f"{case}/reinvestigate", files=upload(), headers=accounts["owner"])
        assert rerun.status_code == 200, rerun.text
        new_id = rerun.json()["new_investigation_id"]
        assert new_id != case_id
        assert (await client.get(f"{base}/{new_id}", headers=accounts["owner"])).status_code == 200
        with SessionLocal() as session:
            original = session.get(CaseModel, case_id)
            new = session.get(CaseModel, new_id)
            assert original.original_case_id is None
            assert (new.tenant_id, new.user_id, new.original_case_id) == (original.tenant_id, original.user_id, case_id)


@pytest.mark.asyncio
async def test_parser_bounds_streamed_uploads_and_keeps_html_as_data(accounts):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        result = await client.post("/api/v1/emails/analyze", files=upload(), headers=accounts["owner"])
        assert result.status_code == 200, result.text
        assert result.json()["raw_artifact_reference"] == ""

        async def body():
            for _ in range(12):
                yield b"x" * (MAX_EMAIL_BYTES // 10)

        result = await client.post(
            "/api/v1/messages/scan", content=body(),
            headers={**accounts["owner"], "Content-Type": "application/json"},
        )
        assert result.status_code == 413


def test_historical_indicator_matches_follow_case_visibility(accounts):
    now = datetime.now(timezone.utc)
    rows = [
        ("historical-mine", "regression-a", "production-regression-owner"),
        ("historical-team", "regression-a", "production-regression-viewer"),
        ("historical-other", "regression-b", "production-regression-outside"),
    ]
    with SessionLocal.begin() as session:
        for case_id, tenant_id, user_id in rows:
            session.add(CaseModel(case_id=case_id, tenant_id=tenant_id, user_id=user_id, status="COMPLETED", created_at=now))
            session.add(IndicatorModel(
                case_id=case_id, tenant_id=tenant_id, indicator_type="URL",
                indicator_value="https://example.com/historical", first_seen=now,
            ))

    with SessionLocal() as session:
        mine = HistoricalRepository(session, history_tenant_id="regression-a", history_user_id="production-regression-owner")
        matched = mine.find_historical_indicators("EXACT_URL", "https://example.com/historical", "current")
        assert [row.case_id for row in matched] == ["historical-mine"]


@pytest.mark.asyncio
async def test_tool_execution_stops_at_deadline(monkeypatch):
    import asyncio

    from app.contracts.investigation import InvestigationBudget, InvestigationState
    from app.contracts.tool import ToolExecutionRequest, ToolExecutionStatus
    from app.services.tools.executor import ToolExecutor

    async def wait_for_provider(*args, **kwargs):
        await asyncio.sleep(1)
        pytest.fail("A tool completed after the available time expired")

    budget = InvestigationBudget(max_latency_ms=10, max_tool_calls=1, max_external_calls=1, max_llm_tokens=0)
    state = InvestigationState(case_id="deadline", budget=budget, budget_remaining=budget)
    executor = ToolExecutor()
    monkeypatch.setattr(executor, "_resolve_handler", lambda name: wait_for_provider)
    response = await executor.execute(
        ToolExecutionRequest(
            case_id="deadline", tool_name="url_reputation", input={}, reason="deadline check", policy_version="1",
        ),
        state,
    )
    assert response.status is ToolExecutionStatus.TIMEOUT
    assert response.external_calls_made == 1
