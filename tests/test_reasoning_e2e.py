import pytest
from datetime import datetime, timezone
from app.contracts.investigation import (
    InvestigationState,
    InvestigationBudget,
    InvestigationLevel
)
from app.contracts.evidence import (
    EvidenceItem,
    EvidenceType,
    EvidenceCategory,
    TrustLevel
)
from app.contracts.common import Provenance, SourceType
from app.services.reasoning.snapshot_builder import build_reasoning_snapshot
from app.contracts.reasoning import (
    ReasoningResult,
    ReasoningUnavailable,
    ReasoningFailureCategory
)
from app.services.reasoning.validator import (
    ReasoningValidator,
    ReasoningValidationError
)
from app.services.reasoning.service import ReasoningService

@pytest.fixture
def test_evidence():
    prov = Provenance(
        producer_module="test",
        created_at=datetime.now(timezone.utc)
    )

    ev1 = EvidenceItem(
        evidence_id="ev_1",
        case_id="case_1",
        type=EvidenceType.FACT,
        category=EvidenceCategory.HEADER,
        key="spf_pass",
        value=True,
        source="header_analyzer",
        source_type=SourceType.DETERMINISTIC,
        confidence=1.0,
        trust_level=TrustLevel.VERIFIED,
        provenance=prov
    )

    ev2 = EvidenceItem(
        evidence_id="ev_2",
        case_id="case_1",
        type=EvidenceType.HEURISTIC,
        category=EvidenceCategory.CONTENT,
        key="urgent_language",
        value=True,
        source="content_analyzer",
        source_type=SourceType.DETERMINISTIC,
        confidence=0.8,
        trust_level=TrustLevel.INFERRED,
        provenance=prov
    )

    return {"ev_1": ev1, "ev_2": ev2}

@pytest.fixture
def test_state(test_evidence):
    budget = InvestigationBudget(
        max_latency_ms=4000,
        max_tool_calls=8,
        max_external_calls=4,
        max_llm_tokens=4000
    )

    return InvestigationState(
        case_id="case_1",
        observed_facts=["ev_1"],
        heuristic_findings=["ev_2"],
        current_risk=65.0,
        current_confidence=0.85,
        investigation_level=InvestigationLevel.L0_TRIAGE,
        budget=budget,
        budget_remaining=budget
    )

def test_reasoning_e2e_pipeline(test_state, test_evidence):
    # 1. Build snapshot
    snapshot = build_reasoning_snapshot(test_state, test_evidence)

    # 2. Check snapshot hash is deterministic
    hash1 = snapshot.compute_hash()
    hash2 = snapshot.compute_hash()
    assert hash1 == hash2

    # 3. Create mock reasoning result referencing valid IDs
    result = ReasoningResult(
        schema_version="1.0",
        case_id="case_1",
        investigation_id="case_1",
        summary="Test summary",
        hypotheses=["hyp1"],
        supporting_evidence_ids=["ev_1", "ev_2"],
        contradicting_evidence_ids=[],
        uncertainty="low",
        recommended_next_actions=["action1"],
        explanation="Test explanation",
        escalation_required=False
    )

    # 4. Validate via ReasoningValidator
    validator = ReasoningValidator()
    validated = validator.validate(result, snapshot)

    assert validated == result

    # Assert deterministic pipeline values are NOT in ReasoningResult
    assert not hasattr(result, "risk")
    assert not hasattr(result, "risk_score")
    assert not hasattr(result, "confidence")
    assert not hasattr(result, "verdict")

    # 5. Check provenance on artifact
    service = ReasoningService(api_key="dummy")
    artifact = service.build_artifact(validated, hash1)

    assert artifact.source_type == "reasoning_model"
    assert artifact.snapshot_hash == hash1
    assert artifact.result == result.model_dump(mode="json")

def test_reasoning_validator_catches_hallucinations(test_state, test_evidence):
    snapshot = build_reasoning_snapshot(test_state, test_evidence)

    result = ReasoningResult(
        schema_version="1.0",
        case_id="case_1",
        investigation_id="case_1",
        summary="Test summary",
        hypotheses=["hyp1"],
        supporting_evidence_ids=["ev_3_fake"], # Hallucinated
        contradicting_evidence_ids=[],
        uncertainty="low",
        recommended_next_actions=["action1"],
        explanation="Test explanation",
        escalation_required=False
    )

    validator = ReasoningValidator()
    with pytest.raises(ReasoningValidationError) as exc:
        validator.validate(result, snapshot)

    assert "ev_3_fake" in str(exc.value)

def test_reasoning_unavailable_fallback():
    # Ensure ReasoningUnavailable object can be handled gracefully
    unavailable = ReasoningUnavailable(
        category=ReasoningFailureCategory.PROVIDER_TIMEOUT,
        reason="Timeout",
        request_correlation_id="corr-123",
        safe_diagnostic={}
    )

    assert unavailable.category == "PROVIDER_TIMEOUT"
    # End-to-end pipeline simply returns this or deterministic output when this occurs
    assert unavailable.reason == "Timeout"
