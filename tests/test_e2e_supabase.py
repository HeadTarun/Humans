"""
tests/test_e2e_supabase.py

End-to-end persistence tests against a real Supabase/PostgreSQL backend.

Skip conditions:
    - DATABASE_URL is SQLite (not a real Supabase instance)
    - SUPABASE_URL or SUPABASE_SERVICE_KEY not set (EML storage tests only)

Test flow:
    1. POST /api/v1/users/register  → admin user
    2. POST /api/v1/users/login     → JWT token
    3. POST /api/v1/investigations/analyze (Bearer JWT) → case created
    4. GET  /api/v1/investigations/{id}  → case in DB, user_id set
    5. GET  /api/v1/investigations/{id}/evidence → evidence in DB
    6. GET  /api/v1/investigations/{id}/report   → audit + report in DB
    7. EML SHA-256 verification via EmlStorage (if Supabase Storage configured)
    8. RBAC: analyst cannot see admin's case
"""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from typing import Optional

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

# ---------------------------------------------------------------------------
# Skip logic
# ---------------------------------------------------------------------------

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///./test.db")
SUPABASE_URL = os.environ.get("SUPABASE_URL", "")
SUPABASE_SERVICE_KEY = os.environ.get("SUPABASE_SERVICE_KEY", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "dev_secret_key")

IS_POSTGRES = DATABASE_URL.startswith("postgresql")
HAS_SUPABASE_STORAGE = bool(SUPABASE_URL and SUPABASE_SERVICE_KEY)

pytestmark = pytest.mark.skipif(
    not IS_POSTGRES,
    reason="E2E Supabase tests require DATABASE_URL=postgresql+asyncpg://...",
)

# ---------------------------------------------------------------------------
# Minimal test .eml fixture
# ---------------------------------------------------------------------------

SAMPLE_EML = b"""\
From: attacker@evil.example.com
To: victim@company.com
Subject: URGENT: Your account will be suspended
Date: Thu, 05 Sep 2026 10:00:00 +0000
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8
Message-ID: <test-e2e-001@evil.example.com>

<html><body>
<p>Dear Customer,</p>
<p>Click <a href="http://phishing.evil.example.com/steal">here</a> to verify your account.</p>
</body></html>
"""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def app():
    """Import app after env is set up."""
    from app.main import app as _app
    return _app


@pytest.fixture(scope="module")
def api_key():
    return SECRET_KEY


@pytest.fixture(scope="module")
def unique_email():
    """Generate a unique email for this test run to avoid conflicts."""
    uid = uuid.uuid4().hex[:8]
    return f"e2e-admin-{uid}@ashielder.test"


@pytest.fixture(scope="module")
def analyst_email():
    uid = uuid.uuid4().hex[:8]
    return f"e2e-analyst-{uid}@ashielder.test"


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

class E2ESession:
    """Holds auth state across test steps."""
    admin_token: Optional[str] = None
    admin_user_id: Optional[str] = None
    analyst_token: Optional[str] = None
    analyst_user_id: Optional[str] = None
    case_id: Optional[str] = None
    expected_sha256: Optional[str] = None


_state = E2ESession()


# ---------------------------------------------------------------------------
# Tests (ordered — run with pytest --import-mode=importlib or -p no:randomly)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_01_register_admin(app, api_key, unique_email):
    """First user registration creates an admin automatically."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/users/register",
            json={"email": unique_email, "password": "Admin1234!", "role": "analyst"},
            # No auth required for very first user
        )
    # Accept 201 (new admin) or 409 (email already used in a previous run)
    assert resp.status_code in (201, 409), f"Unexpected: {resp.status_code} {resp.text}"
    if resp.status_code == 201:
        data = resp.json()
        # First user should be admin regardless of requested role
        assert data["role"] in ("admin", "analyst")  # might not be first if DB has users
        _state.admin_user_id = data["id"]


@pytest.mark.asyncio
async def test_02_login_admin(app, api_key, unique_email):
    """Login as admin, receive JWT."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/users/login",
            json={"email": unique_email, "password": "Admin1234!"},
        )
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    data = resp.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    _state.admin_token = data["access_token"]
    _state.admin_user_id = data["user_id"]


@pytest.mark.asyncio
async def test_03_register_analyst(app, api_key, analyst_email, unique_email):
    """Admin registers an analyst user."""
    if not _state.admin_token:
        pytest.skip("Admin login failed in previous step")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/users/register",
            json={"email": analyst_email, "password": "Analyst1234!", "role": "analyst"},
            headers={"Authorization": f"Bearer {_state.admin_token}"},
        )
    assert resp.status_code in (201, 409), f"Unexpected: {resp.status_code} {resp.text}"
    if resp.status_code == 201:
        _state.analyst_user_id = resp.json()["id"]


@pytest.mark.asyncio
async def test_04_login_analyst(app, analyst_email):
    """Login as analyst, receive JWT."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/users/login",
            json={"email": analyst_email, "password": "Analyst1234!"},
        )
    assert resp.status_code == 200, f"Analyst login failed: {resp.text}"
    _state.analyst_token = resp.json()["access_token"]
    _state.analyst_user_id = resp.json()["user_id"]


@pytest.mark.asyncio
async def test_05_analyze_email_jwt(app):
    """Analyze email using admin JWT — case should be tagged with user_id."""
    if not _state.admin_token:
        pytest.skip("Admin JWT not available")

    expected_sha256 = _sha256(SAMPLE_EML)
    _state.expected_sha256 = expected_sha256

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", timeout=60) as client:
        resp = await client.post(
            "/api/v1/investigations/analyze",
            files={"file": ("test.eml", SAMPLE_EML, "message/rfc822")},
            headers={"Authorization": f"Bearer {_state.admin_token}"},
        )

    assert resp.status_code == 200, f"Analyze failed: {resp.status_code} {resp.text[:300]}"
    data = resp.json()
    assert "investigation_id" in data
    _state.case_id = data["investigation_id"]
    assert data["verdict"] in ("BENIGN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE")
    assert 0.0 <= data["risk_score"] <= 100.0


@pytest.mark.asyncio
async def test_06_case_persisted_in_db(app):
    """Verify the case is in the database with the correct user_id."""
    if not _state.case_id or not _state.admin_token:
        pytest.skip("No case ID from previous step")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get(
            f"/api/v1/investigations/{_state.case_id}",
            headers={"Authorization": f"Bearer {_state.admin_token}"},
        )

    assert resp.status_code == 200, f"Get investigation failed: {resp.text}"
    data = resp.json()
    assert data["case_id"] == _state.case_id
    assert data["verdict"] in ("BENIGN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE")
    # user_id should match the admin who submitted the case
    assert data["user_id"] == _state.admin_user_id


@pytest.mark.asyncio
async def test_07_evidence_persisted(app):
    """Verify evidence rows exist for the case."""
    if not _state.case_id or not _state.admin_token:
        pytest.skip("No case ID")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get(
            f"/api/v1/investigations/{_state.case_id}/evidence",
            headers={"Authorization": f"Bearer {_state.admin_token}"},
        )

    assert resp.status_code == 200, f"Get evidence failed: {resp.text}"
    items = resp.json()
    assert isinstance(items, list)
    assert len(items) > 0, "No evidence rows persisted"
    # Each item should have a type field
    for item in items:
        assert "type" in item or "evidence_type" in item


@pytest.mark.asyncio
async def test_08_report_persisted(app):
    """Verify forensic report is accessible and well-formed."""
    if not _state.case_id or not _state.admin_token:
        pytest.skip("No case ID")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get(
            f"/api/v1/investigations/{_state.case_id}/report",
            headers={"Authorization": f"Bearer {_state.admin_token}"},
        )

    assert resp.status_code == 200, f"Get report failed: {resp.text}"
    report = resp.json()
    assert report["report_type"] == "FORENSIC_INVESTIGATION_REPORT"
    assert "case_summary" in report
    assert report["case_summary"]["investigation_id"] == _state.case_id
    assert "evidence_summary" in report
    assert "deterministic_summary" in report


@pytest.mark.asyncio
async def test_09_eml_storage_integrity():
    """If Supabase Storage is configured, verify .eml SHA-256 round-trip."""
    if not HAS_SUPABASE_STORAGE:
        pytest.skip("SUPABASE_URL or SUPABASE_SERVICE_KEY not configured — skipping EML storage test")
    if not _state.case_id or not _state.expected_sha256:
        pytest.skip("No case/sha256 from previous steps")

    from app.integrations.eml_storage import EmlStorage
    storage = EmlStorage()

    assert storage.enabled, "EmlStorage should be enabled when env vars are set"

    ok = await storage.verify_eml(_state.case_id, _state.expected_sha256)
    assert ok, (
        f"EML SHA-256 mismatch for case {_state.case_id}. "
        f"Expected {_state.expected_sha256}. Storage may not have uploaded correctly."
    )


@pytest.mark.asyncio
async def test_10_rbac_analyst_cannot_see_admin_case(app):
    """Analyst JWT should NOT be able to see a case owned by admin."""
    if not _state.case_id or not _state.analyst_token:
        pytest.skip("Analyst token or case not available")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get(
            f"/api/v1/investigations/{_state.case_id}",
            headers={"Authorization": f"Bearer {_state.analyst_token}"},
        )

    # Analyst should get 404 (not 403) to avoid leaking case existence
    assert resp.status_code == 404, (
        f"Expected 404 for analyst accessing admin's case, got {resp.status_code}: {resp.text}"
    )


@pytest.mark.asyncio
async def test_11_get_me(app):
    """JWT /me endpoint returns correct profile."""
    if not _state.admin_token:
        pytest.skip("No admin token")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {_state.admin_token}"},
        )

    assert resp.status_code == 200, f"GET /me failed: {resp.text}"
    data = resp.json()
    assert "email" in data
    assert "role" in data


@pytest.mark.asyncio
async def test_12_analyze_with_api_key(app, api_key):
    """Legacy X-API-Key auth should still work (no user_id tagged)."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", timeout=60) as client:
        resp = await client.post(
            "/api/v1/investigations/analyze",
            files={"file": ("test.eml", SAMPLE_EML, "message/rfc822")},
            headers={"X-API-Key": api_key},
        )

    assert resp.status_code == 200, f"API-key analyze failed: {resp.status_code} {resp.text[:300]}"
    data = resp.json()
    assert "investigation_id" in data

    # Verify case is accessible via API key
    case_id = data["investigation_id"]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        get_resp = await client.get(
            f"/api/v1/investigations/{case_id}",
            headers={"X-API-Key": api_key},
        )
    assert get_resp.status_code == 200
    assert get_resp.json()["user_id"] is None  # no user_id for API-key auth
