import uuid

import pytest

from app.contracts.tool import ToolExecutionRequest
from app.services.evidence.models import EmailEvidencePackage, HeaderEvidence, BodyEvidence, SenderEvidence, RecipientEvidence, AuthenticationEvidence
from app.services.tools.handlers import nlp_intent_ml


@pytest.mark.asyncio
async def test_nlp_uses_visible_text_without_raw_artifact_reparse(monkeypatch):
    pkg = EmailEvidencePackage(
        email_sha256="abc123",
        raw_artifact_reference="/tmp/missing.eml",
        headers=HeaderEvidence(subject="URGENT UNIQUE SUBJECT TEST"),
        sender=SenderEvidence(email_address="sender@example.com", domain="example.com"),
        recipients=RecipientEvidence(),
        authentication=AuthenticationEvidence(),
        body=BodyEvidence(
            has_plain_text=True,
            visible_text="This is the visible body text from evidence.",
            language="en",
            language_confidence=0.95,
        ),
    )

    class DummyAdapter:
        def __init__(self):
            self.model_name = "dummy"

        def analyze_with_fallback(self, package, parsed_text):
            assert parsed_text == "This is the visible body text from evidence."
            return [], "ML", None

    called = {"artifact": False}

    def fake_read(_path):
        called["artifact"] = True
        raise AssertionError("artifact fallback should not run when visible_text is present")

    monkeypatch.setattr(nlp_intent_ml, "NLPModelAdapter", DummyAdapter)
    monkeypatch.setattr(nlp_intent_ml, "_read_parsed_text_from_artifact", fake_read)

    req = ToolExecutionRequest(
        tool_name="nlp_intent_ml",
        case_id=str(uuid.uuid4()),
        input={},
        reason="test",
        policy_version="1.0",
    )

    result = await nlp_intent_ml.handle(req, state=None, package=pkg)
    assert result == []
    assert called["artifact"] is False
