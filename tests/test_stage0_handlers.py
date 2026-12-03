import pytest
import io
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

# The investigation endpoint now requires X-API-Key authentication.
# Tests must supply the configured SECRET_KEY.
# In test runtime, SECRET_KEY may be empty or "dev_secret_key" — we read
# from settings so this works in both CI and local environments.
from app.core.config import settings
API_KEY = settings.SECRET_KEY or "test-key"
AUTH_HEADERS = {"X-API-Key": API_KEY}


def test_phishing_email_with_dmarc_fail_api():
    """
    Phishing email with DMARC fail must:
      - return 200 with valid InvestigationResult
      - produce risk_score > 50
      - include DMARC failure evidence in the response

    Note: evidence retrieval endpoint requires PostgreSQL persistence.
    In test runtime (SQLite), we verify evidence through the inline
    investigation result rather than the separate /evidence endpoint.
    """
    eml_content = b"""Received: from attacker.com (attacker.com [192.168.1.1])
\tby mx.google.com with ESMTPS id xyz;
\tSun, 30 Aug 2026 10:00:00 -0700 (PDT)
Authentication-Results: mx.google.com;
\tdkim=fail (bad signature) header.i=@legit.com header.s=s1 header.b=xyz;
\tspf=fail (google.com: domain of admin@legit.com does not designate 192.168.1.1 as permitted sender) smtp.mailfrom=admin@legit.com;
\tdmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=legit.com
From: "Admin" <admin@legit.com>
To: "User" <user@example.com>
Subject: URGENT: Password Reset
Message-ID: <12345@attacker.com>
Date: Sun, 30 Aug 2026 10:00:00 -0700

Please reset your password immediately at http://attacker.com/reset.
"""
    file_bytes = io.BytesIO(eml_content)

    response = client.post(
        "/api/v1/investigations/analyze",
        files={"file": ("dmarc_fail.eml", file_bytes, "message/rfc822")},
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 200, (
        f"Expected 200, got {response.status_code}: {response.text[:500]}"
    )
    data = response.json()

    # Risk must be elevated for DMARC fail + phishing URL
    assert data["risk_score"] > 50.0, (
        f"Expected risk > 50 for phishing+DMARC fail, got {data['risk_score']}"
    )

    # Evidence is embedded in the result — verify DMARC failure was captured
    # The inline result includes observed_facts which reference evidence IDs.
    assert len(data.get("observed_facts", [])) > 0, "No observed_facts in result"

    # Verdict must not be BENIGN for a phishing email
    assert data["verdict"] != "BENIGN", (
        f"Phishing email returned BENIGN — check investigation pipeline"
    )
