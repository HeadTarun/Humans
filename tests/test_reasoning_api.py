"""
tests/test_reasoning_api.py

Tests for the POST /api/v1/investigations/{investigation_id}/reason endpoint.

Note: HistoricalRepository and SessionLocal are imported INSIDE the endpoint
function body using lazy imports, so we must mock them at their source modules.
"""

import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, MagicMock, AsyncMock

from app.main import app
from app.contracts.reasoning import (
    ReasoningResult,
    ReasoningUnavailable,
    ReasoningFailureCategory,
)

client = TestClient(app)


@pytest.fixture
def api_key():
    """Return the API key used in test auth headers."""
    from app.core.config import settings
    return settings.SECRET_KEY


def test_request_reasoning_unauthenticated():
    """Request without auth should return 401."""
    response = client.post("/api/v1/investigations/test_id_123/reason")
    assert response.status_code == 401


@patch("app.repositories.historical_repository.HistoricalRepository")
@patch("app.repositories.db.SessionLocal")
def test_request_reasoning_nonexistent_case(mock_session, mock_repo_class, api_key):
    """Nonexistent investigation should return 404."""
    mock_session_ctx = MagicMock()
    mock_session.return_value.__enter__ = MagicMock(return_value=mock_session_ctx)
    mock_session.return_value.__exit__ = MagicMock(return_value=False)

    mock_repo_instance = MagicMock()
    mock_repo_class.return_value = mock_repo_instance
    mock_repo_instance.get_case.return_value = None

    response = client.post(
        "/api/v1/investigations/nonexistent_id/reason",
        headers={"X-API-Key": api_key},
    )
    assert response.status_code == 404


@patch("app.core.config.settings")
def test_request_reasoning_disabled(mock_settings, api_key):
    """When REASONING_ENABLED=false, return unavailable status."""
    # The endpoint checks settings inside the function body
    mock_settings.REASONING_ENABLED = False
    # Need to keep other settings working for auth
    mock_settings.SECRET_KEY = api_key
    mock_settings.JWT_SECRET_KEY = "test"
    mock_settings.JWT_ALGORITHM = "HS256"

    response = client.post(
        "/api/v1/investigations/case_123/reason",
        headers={"X-API-Key": api_key},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["reasoning_status"] == "unavailable"


@pytest.fixture
def reasoning_case(monkeypatch):
    from datetime import datetime, timezone
    from uuid import uuid4
    from app.core.config import settings
    from app.models.schema import CaseModel
    from app.repositories.db import SessionLocal

    monkeypatch.setattr(settings, "REASONING_ENABLED", True)
    case_id = f"reasoning-test-{uuid4().hex}"
    with SessionLocal.begin() as session:
        session.add(CaseModel(
            case_id=case_id, tenant_id="default_tenant", status="COMPLETED",
            created_at=datetime.now(timezone.utc), risk_score=50, confidence=0.8,
        ))
    return case_id


@patch("app.services.reasoning.service.ReasoningService.reason")
def test_request_reasoning_success(mock_reason, api_key, reasoning_case):
    mock_reason.return_value = ReasoningResult(
        schema_version="1.0", case_id=reasoning_case, investigation_id=reasoning_case,
        summary="Test summary", hypotheses=["hyp1"], supporting_evidence_ids=[], contradicting_evidence_ids=[],
        uncertainty="low", recommended_next_actions=["action1"], explanation="Test explanation",
        escalation_required=False,
    )
    auth = {"X-API-Key": api_key}
    response = client.post(
        f"/api/v1/investigations/{reasoning_case}/reason", headers=auth,
        json={"user_query": "What evidence supports the assessment?"},
    )
    assert response.status_code == 200
    assert mock_reason.call_args.args[0].user_query == "What evidence supports the assessment?"
    data = response.json()
    assert data["reasoning_status"] == "available"
    assert data["reasoning_result"]["summary"] == "Test summary"
    records = client.get(f"/api/v1/cases/{reasoning_case}/audit", headers=auth).json()["audit_trail"]
    assert [record["event"]["reason_code"] for record in records] == ["REASONING_ATTEMPTED", "REASONING_SUCCESS"]
    assert records[1]["hash_prev"] == records[0]["hash_self"]


@patch("app.services.reasoning.service.ReasoningService.reason")
def test_request_reasoning_provider_failure(mock_reason, api_key, reasoning_case):
    mock_reason.return_value = ReasoningUnavailable(
        category=ReasoningFailureCategory.PROVIDER_TIMEOUT, reason="Timeout",
        request_correlation_id="corr-123",
    )
    auth = {"X-API-Key": api_key}
    response = client.post(f"/api/v1/investigations/{reasoning_case}/reason", headers=auth)
    assert response.status_code == 200
    data = response.json()
    assert data["reasoning_status"] == "unavailable"
    assert data["category"] == "PROVIDER_TIMEOUT"
    records = client.get(f"/api/v1/cases/{reasoning_case}/audit", headers=auth).json()["audit_trail"]
    assert [record["event"]["reason_code"] for record in records] == ["REASONING_ATTEMPTED", "REASONING_FAILED"]
    assert records[1]["hash_prev"] == records[0]["hash_self"]
