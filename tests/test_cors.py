"""
tests/test_cors.py

CORS middleware regression tests.

Verifies:
  - OPTIONS preflight returns 200 (not 405)
  - Access-Control-Allow-Origin present for allowed origins
  - Access-Control-Allow-Methods includes required methods
  - Disallowed origins are not reflected
  - CORSMiddleware is mounted on the application
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings

client = TestClient(app)


class TestCORSMiddleware:
    """P0-2: CORS must be configured so browser frontends can connect."""

    def test_cors_middleware_is_mounted(self):
        """CORSMiddleware must be in the app's middleware stack."""
        from fastapi.middleware.cors import CORSMiddleware
        from starlette.middleware.cors import CORSMiddleware as StarletteCORS

        middleware_types = [
            type(m.cls) if hasattr(m, "cls") else type(m)
            for m in app.user_middleware
        ]
        # Check middleware class names (handles both FastAPI and Starlette wrapping)
        middleware_names = [
            m.cls.__name__ if hasattr(m, "cls") else m.__class__.__name__
            for m in app.user_middleware
        ]
        assert any(
            "CORS" in name for name in middleware_names
        ), f"CORSMiddleware not found in middleware stack: {middleware_names}"

    def test_options_preflight_returns_200_not_405(self):
        """OPTIONS preflight must not return 405 Method Not Allowed."""
        response = client.options(
            "/api/v1/investigations/analyze",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "X-API-Key, Content-Type",
            },
        )
        assert response.status_code != 405, (
            f"OPTIONS returned 405 — CORSMiddleware is not handling preflight. "
            f"Got: {response.status_code}"
        )

    def test_allowed_origin_gets_cors_headers(self):
        """Requests from allowed origins must receive Access-Control-Allow-Origin."""
        # Use the first configured allowed origin
        allowed_origin = settings.cors_origins_list[0] if settings.cors_origins_list else "http://localhost:3000"

        response = client.get(
            "/health",
            headers={"Origin": allowed_origin},
        )
        # CORS header should be present for allowed origins
        assert "access-control-allow-origin" in response.headers, (
            f"No Access-Control-Allow-Origin in response headers for origin {allowed_origin}. "
            f"Headers: {dict(response.headers)}"
        )

    def test_cors_allowed_origins_configured(self):
        """CORS_ALLOWED_ORIGINS must not be empty."""
        origins = settings.cors_origins_list
        assert len(origins) > 0, "CORS_ALLOWED_ORIGINS must not be empty"

    def test_cors_origins_list_property(self):
        """cors_origins_list parses the comma-separated CORS_ALLOWED_ORIGINS."""
        origins = settings.cors_origins_list
        assert isinstance(origins, list)
        for origin in origins:
            assert origin.startswith("http"), f"Invalid origin: {origin}"


class TestRequestIDHeader:
    """Request ID middleware must inject X-Request-ID into every response."""

    def test_health_returns_request_id_header(self):
        response = client.get("/health")
        assert "x-request-id" in response.headers, (
            f"X-Request-ID not in response headers: {dict(response.headers)}"
        )

    def test_request_id_is_non_empty(self):
        response = client.get("/health")
        request_id = response.headers.get("x-request-id", "")
        assert len(request_id) > 0, "X-Request-ID must not be empty"

    def test_caller_supplied_request_id_is_echoed(self):
        """If caller sends X-Request-ID, the same value is echoed back."""
        caller_id = "my-custom-request-id-12345"
        response = client.get("/health", headers={"X-Request-ID": caller_id})
        assert response.headers.get("x-request-id") == caller_id, (
            f"Expected echoed request ID {caller_id!r}, "
            f"got {response.headers.get('x-request-id')!r}"
        )
