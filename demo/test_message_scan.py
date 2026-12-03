import pytest
from pydantic import ValidationError

from app.api.v1.messages import MessageScanRequest, scan_message
from app.services.ml.m2_intent_classifier import M2IntentClassifier


@pytest.mark.parametrize("text", ["", "   ", " " * 4000 + "x"])
def test_message_scan_rejects_blank_or_oversized_text(text):
    with pytest.raises(ValidationError):
        MessageScanRequest(channel="sms", text=text)


def test_message_scan_distinguishes_scam_routine_and_unavailable(monkeypatch):
    results = iter([
        {
            "status": "success",
            "intent_label": "PHISHING",
            "intent_confidence": 0.9,
            "social_engineering_flags": ["URGENCY", "CREDENTIAL_REQUEST"],
            "entities": {"urls": ["https://bank-review.example/verify"]},
        },
        {
            "status": "success",
            "intent_label": "BENIGN",
            "intent_confidence": 0.99,
            "social_engineering_flags": [],
            "entities": {"urls": []},
        },
        {"status": "error"},
    ])
    monkeypatch.setattr(M2IntentClassifier, "_ensure_model_runtime", classmethod(lambda _cls: None))
    monkeypatch.setattr(M2IntentClassifier, "process", lambda _self, _payload: next(results))
    request = MessageScanRequest(channel="sms", text="Synthetic test message")

    flagged = scan_message(request)
    assert flagged.verdict == "suspicious"
    assert any("link" in indicator for indicator in flagged.indicators)
    assert "https://" not in flagged.model_dump_json()
    assert scan_message(request).verdict == "low_signal"
    assert scan_message(request).verdict == "inconclusive"
