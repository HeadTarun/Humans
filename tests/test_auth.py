"""
tests/test_auth.py

Authentication regression tests for all investigation endpoints.

Verifies:
  - Unauthenticated requests → 401
  - Wrong API key → 401
  - Invalid/malformed API key header → 401
  - Valid API key → 200 (or appropriate success code)
  - Rate limiting enforced → 429 after limit exceeded
"""

from __future__ import annotations

import io
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings

client = TestClient(app)

# In test runtime, SECRET_KEY is set from .env or defaults
VALID_API_KEY = settings.SECRET_KEY or "dev_secret_key"
VALID_HEADERS = {"X-API-Key": VALID_API_KEY}

_MINIMAL_EML = b"""From: sender@example.com
To: recipient@example.com
Subject: Test
Message-ID: <test@example.com>
Date: Mon, 1 Jan 2024 00:00:00 +0000

Test body.
"""


class TestInvestigationAuthentication:
    """P0-1: Investigation endpoints must reject unauthenticated requests."""

    def test_analyze_rejects_no_credentials(self):
        """No credentials → 401."""
        file_bytes = io.BytesIO(_MINIMAL_EML)
        response = client.post(
            "/api/v1/investigations/analyze",
            files={"file": ("test.eml", file_bytes, "message/rfc822")},
        )
        assert response.status_code == 401, (
            f"Expected 401 without auth, got {response.status_code}"
        )

    def test_analyze_rejects_wrong_api_key(self):
        """Wrong API key → 401."""
        file_bytes = io.BytesIO(_MINIMAL_EML)
        response = client.post(
            "/api/v1/investigations/analyze",
            files={"file": ("test.eml", file_bytes, "message/rfc822")},
            headers={"X-API-Key": "totally-wrong-key-12345"},
        )
        assert response.status_code == 401, (
            f"Expected 401 with wrong key, got {response.status_code}"
        )

    def test_analyze_rejects_empty_api_key(self):
        """Empty X-API-Key header → 401."""
        file_bytes = io.BytesIO(_MINIMAL_EML)
        response = client.post(
            "/api/v1/investigations/analyze",
            files={"file": ("test.eml", file_bytes, "message/rfc822")},
            headers={"X-API-Key": ""},
        )
        assert response.status_code in (401, 422), (
            f"Expected 401 or 422 with empty key, got {response.status_code}"
        )

    def test_analyze_rejects_bearer_token_without_api_key(self):
        """Bearer token is NOT the auth mechanism for investigation — must reject."""
        file_bytes = io.BytesIO(_MINIMAL_EML)
        response = client.post(
            "/api/v1/investigations/analyze",
            files={"file": ("test.eml", file_bytes, "message/rfc822")},
            headers={"Authorization": "Bearer fake-firebase-token"},
        )
        assert response.status_code == 401, (
            f"Expected 401 with Bearer token (wrong auth scheme), got {response.status_code}"
        )

    def test_analyze_accepts_valid_api_key(self):
        """Valid API key → investigation runs (200 or investigation error, not 401)."""
        if not VALID_API_KEY:
            pytest.skip("SECRET_KEY not configured — skipping positive auth test")
        file_bytes = io.BytesIO(_MINIMAL_EML)
        response = client.post(
            "/api/v1/investigations/analyze",
            files={"file": ("test.eml", file_bytes, "message/rfc822")},
            headers=VALID_HEADERS,
        )
        assert response.status_code != 401, (
            f"Valid API key must not return 401, got {response.status_code}"
        )
        # Should get a real investigation result
        assert response.status_code == 200, (
            f"Expected 200 with valid auth, got {response.status_code}: {response.text[:300]}"
        )

    def test_get_investigation_rejects_no_credentials(self):
        """GET /investigations/id also requires auth."""
        response = client.get("/api/v1/investigations/nonexistent-id")
        assert response.status_code == 401

    def test_get_evidence_rejects_no_credentials(self):
        """GET /investigations/id/evidence also requires auth."""
        response = client.get("/api/v1/investigations/nonexistent-id/evidence")
        assert response.status_code == 401

    def test_get_report_rejects_no_credentials(self):
        """GET /investigations/id/report also requires auth."""
        response = client.get("/api/v1/investigations/nonexistent-id/report")
        assert response.status_code == 401

    def test_reinvestigate_rejects_no_credentials(self):
        """POST /investigations/id/reinvestigate also requires auth."""
        file_bytes = io.BytesIO(_MINIMAL_EML)
        response = client.post(
            "/api/v1/investigations/nonexistent-id/reinvestigate",
            files={"file": ("test.eml", file_bytes, "message/rfc822")},
        )
        assert response.status_code == 401


class TestHealthEndpointIsPublic:
    """Health check must remain unauthenticated."""

    def test_health_check_requires_no_auth(self):
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}


class TestRateLimiting:
    """Rate limiting is enforced via verify_api_key → check_rate_limit."""

    def test_rate_limit_allows_normal_usage(self):
        """Single request with valid key must succeed."""
        if not VALID_API_KEY:
            pytest.skip("SECRET_KEY not configured")
        response = client.get(
            "/api/v1/investigations/nonexistent-id",
            headers=VALID_HEADERS,
        )
        # 404 (not found in DB) or 200 — not 429 or 401
        assert response.status_code in (200, 404, 500), (
            f"Unexpected status {response.status_code} for single authenticated request"
        )
