import pytest
import os
from app.services.investigation.decision_engine import InvestigationDecisionEngine
from app.contracts.investigation import InvestigationStatus
from app.contracts.risk import Verdict
from app.services.investigation.result_factory import to_investigation_result
from app.contracts.evidence import TrustLevel
from app.services.evidence.models import (
    EmailEvidencePackage, HeaderEvidence, BodyEvidence,
    SenderEvidence, RecipientEvidence, AuthenticationEvidence,
    URLIndicator, EvidenceMetadata, ExtractionMethod
)


def test_url_model_rejects_export_and_tokenizer_length_mismatch(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from app.services.ml import onnx_runtime_manager
    from app.services.ml.m4_lighturlnet_inference import M4LightUrlNetInference

    (tmp_path / "config.json").write_text('{"max_len": 200}', encoding="utf-8")
    (tmp_path / "char2idx.json").write_text('{"a": 1}', encoding="utf-8")
    session = SimpleNamespace(get_inputs=lambda: [SimpleNamespace(name="url_chars", shape=["batch", 256], type="tensor(int64)")])
    monkeypatch.setattr(onnx_runtime_manager, "get_manager", lambda: SimpleNamespace(get_session=lambda _: session))

    class IncompatibleURLModel(M4LightUrlNetInference):
        _MODEL_INITIALIZED = False
        _MODEL_AVAILABLE = False

        @classmethod
        def _resolve_model_path(cls):
            return tmp_path

    assert not IncompatibleURLModel.is_available()
    assert IncompatibleURLModel().predict_risk("https://www.example.org/") is None

def make_test_package(urls=None, auth_pass=True):
    meta_mock = EvidenceMetadata(
        source_module="test", raw_value="http://evil.com/login", extraction_method=ExtractionMethod.REGEX,
        confidence=1.0, trust_level=TrustLevel.REPORTED
    )
    url_inds = [
        URLIndicator(raw_url=u, extracted_from="body", extraction_confidence=1.0, meta=meta_mock, indicator_id=f"ind-{i}")
        for i, u in enumerate(urls or [])
    ]
    return EmailEvidencePackage(
        email_sha256="dummy",
        raw_artifact_reference="test",
        headers=HeaderEvidence(message_id="<123@google.com>"),
        body=BodyEvidence(has_plain_text=True),
        sender=SenderEvidence(),
        recipients=RecipientEvidence(),
        authentication=AuthenticationEvidence(),
        urls=url_inds
    )

@pytest.mark.asyncio
async def test_email_with_multiple_urls_propagates_ml_signal(monkeypatch):
    # Mock the url_adapter to return a MALICIOUS ML_SIGNAL
    import app.services.tools.handlers.url_ml as url_mod

    class MockAdapter:
        def analyze(self, url, case_id):
            from app.contracts.evidence import EvidenceItem, EvidenceType, EvidenceCategory, TrustLevel, EvidenceStatus
            from app.contracts.common import Provenance, SourceType
            return EvidenceItem(
                evidence_id="mock_evidence_1", case_id=case_id, type=EvidenceType.ML_SIGNAL,
                category=EvidenceCategory.URL, key="url_ml_risk", value="MALICIOUS",
                source="M4", source_type=SourceType.ML_MODEL, confidence=0.9,
                trust_level=TrustLevel.VERIFIED, status=EvidenceStatus.ACTIVE,
                provenance=Provenance(producer_module="url_adapter", extraction_method="model")
            )

    monkeypatch.setattr(url_mod, "URLModelAdapter", MockAdapter)

    engine = InvestigationDecisionEngine()
    pkg = make_test_package(urls=["https://malicious.com"])

    stage1 = await engine.run_stage1(pkg)
    res = to_investigation_result(stage1)

    assert "url_ml" in res.tools_used
    assert len(res.ml_signals) > 0, "ML signals disappeared from InvestigationResult"
    assert res.risk_score >= 50.0, "Risk score did not reflect the ML_SIGNAL"
    assert res.verdict != Verdict.BENIGN

@pytest.mark.asyncio
async def test_no_url_does_not_execute_url_ml():
    engine = InvestigationDecisionEngine()
    pkg = make_test_package(urls=[])

    stage1 = await engine.run_stage1(pkg)
    res = to_investigation_result(stage1)

    assert "url_ml" not in res.tools_used
    assert len(res.ml_signals) == 0

@pytest.mark.asyncio
async def test_url_ml_unavailable_records_one_case_gap(monkeypatch, caplog):
    from app.services.ml import url_adapter

    class UnavailableInference:
        def is_available(self):
            return False

    monkeypatch.setattr(url_adapter, "M4LightUrlNetInference", UnavailableInference)
    package = make_test_package(urls=[
        "https://one.example/login",
        "https://two.example/verify",
        "https://three.example/account",
    ])
    stage = await InvestigationDecisionEngine().run_stage1(
        package, allowed_tools=frozenset({"header_parse", "deterministic_heuristics", "url_ml"}),
    )
    result = to_investigation_result(stage)

    assert "url_ml" in result.tools_failed
    assert not result.ml_signals
    assert result.verdict != Verdict.BENIGN
    assert sum("URL classifier unavailable" in item for item in result.missing_evidence) == 1
    assert "URL ML failed" not in caplog.text
