import pytest
import uuid
from app.contracts.evidence import EvidenceItem, EvidenceType, EvidenceCategory, SourceType, TrustLevel, Provenance, EvidenceStatus
from app.services.risk.scoring import score_evidence_items

def test_m2_phishing_intent_moves_risk_score():
    evidence_items = [
        EvidenceItem(
            evidence_id="ev_123",
            case_id=str(uuid.uuid4()),
            type=EvidenceType.ML_SIGNAL,
            category=EvidenceCategory.CONTENT,
            key="intent",
            value="PHISHING",
            source="nlp_intent_ml",
            source_type=SourceType.ML_MODEL,
            confidence=0.8,
            trust_level=TrustLevel.VERIFIED,
            provenance=Provenance(producer_module="nlp", extraction_method="model"),
                metadata={"calibration_status": "uncalibrated"},
            status=EvidenceStatus.ACTIVE
        )
    ]
    risk_score, contributions = score_evidence_items(evidence_items, evidence_items[0].case_id)

    assert risk_score == 30.0, f"Expected risk score to be 30.0 for PHISHING intent, got {risk_score}"
    assert len(contributions) == 1
    assert contributions[0].reason_code == "intent:PHISHING"
    assert contributions[0].weight == 30.0
