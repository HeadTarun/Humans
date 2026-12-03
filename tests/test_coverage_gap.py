import pytest
import uuid
import httpx
from email.message import EmailMessage
from app.services.ingestion.parser import EmailParser
from app.services.evidence.normalizer import EvidenceNormalizer
from app.services.investigation.decision_engine import InvestigationDecisionEngine
from app.services.investigation import to_investigation_result
from app.contracts.risk import Verdict
from app.services.tools.handlers.nlp_intent_ml import handle as nlp_handle
from app.contracts.tool import ToolExecutionRequest

@pytest.mark.asyncio
async def test_bec_with_clean_auth_and_urgency_language():
    msg = EmailMessage()
    msg["Subject"] = "URGENT: Please wire funds immediately"
    msg["From"] = "ceo@partner.com"
    msg["To"] = "finance@target.com"
    msg["Message-ID"] = f"<{uuid.uuid4().hex}@test.com>"
    msg["Authentication-Results"] = "spf=pass; dkim=pass; dmarc=pass"
    msg.set_content("Please wire the funds.", subtype="plain")

    parser = EmailParser()
    normalizer = EvidenceNormalizer()
    pkg = normalizer.normalize(parser.parse(msg.as_bytes()))

    engine = InvestigationDecisionEngine()
    stage1 = await engine.run_stage1(pkg)

    res = to_investigation_result(stage1)
    assert res.verdict != Verdict.BENIGN, "Urgency language with clean auth should trigger BEC hypothesis, not BENIGN"

@pytest.mark.asyncio
async def test_nlp_intent_ml_path_traversal():
    from app.services.evidence.models import EmailEvidencePackage
    msg = EmailMessage(); msg["From"] = "test@test.com"; pkg = EvidenceNormalizer().normalize(EmailParser().parse(msg.as_bytes()))

    request = ToolExecutionRequest(
        tool_name="nlp_intent_ml",
        case_id=str(uuid.uuid4()),
        input={"artifact_reference": "../../../../etc/passwd"}, reason="test", policy_version="1.0"
    )
    res = await nlp_handle(request, state=None, package=pkg)
    assert res == {"error": "No parsed text available for NLP ML", "status": "failed"}
@pytest.mark.asyncio
async def test_calibration_status_in_metadata():
    import uuid
    from app.services.ml.base import BaseModelAdapter
    from app.contracts.ml import Prediction, ModelTask
    from app.contracts.evidence import EvidenceCategory
    class TestAdapter(BaseModelAdapter):
        def __init__(self):
            super().__init__(
                model_name="TestModel",
                model_version="1.0",
                task=ModelTask.PHISHING_BEC,
                category=EvidenceCategory.CONTENT
            )
    adapter = TestAdapter()
    pred = Prediction(
        model_name="TestModel",
        model_version="1.0",
        task=ModelTask.PHISHING_BEC,
        label="PHISHING",
        raw_score=0.8,
        calibrated_score=0.8,
        confidence=0.9,
        inference_time_ms=10.0
    )
    evidence = adapter._create_ml_signal(
        pred,
        case_id=str(uuid.uuid4()),
        key="intent",
        calibration_status="calibrated_by_test"
    )
    assert evidence.metadata is not None
    assert evidence.metadata.get("calibration_status") == "calibrated_by_test"
