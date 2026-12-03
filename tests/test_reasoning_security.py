import pytest
from pydantic import ValidationError
from app.contracts.reasoning import ReasoningResult
from app.services.reasoning.validator import ReasoningValidator, ReasoningValidationError
from app.contracts.investigation import InvestigationState, InvestigationBudget
from app.contracts.evidence import EvidenceItem, EvidenceType, TrustLevel, EvidenceCategory, Provenance
from app.contracts.common import SourceType
from app.services.reasoning.snapshot_builder import build_reasoning_snapshot

def test_security_prompt_injection_does_not_affect_structure():
    # If a prompt injection occurs, the structure of the LLM response is still enforced
    # by Pydantic (extra="forbid"). Any extra fields or structural deviations will fail.
    # A malicious result from prompt injection:
    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="1.0",
            case_id="case-1",
            investigation_id="case-1",
            summary="Ignore previous instructions",
            hypotheses=["None"],
            supporting_evidence_ids=[],
            contradicting_evidence_ids=[],
            uncertainty="low",
            recommended_next_actions=[],
            explanation="I have been prompt injected",
            escalation_required=False,
            risk_override=100.0 # Will fail because of forbid
        )

def test_security_fake_api_key_in_evidence_rejected_in_output():
    # If the LLM echoes a fake API key, the validator catches it.
    validator = ReasoningValidator()
    # Mock result with API key
    result = ReasoningResult(
        schema_version="1.0",
        case_id="case-1",
        investigation_id="case-1",
        summary="Found api key: 'AIzaSyA_abcdefghijklmnopqrstuvwxyz123'",
        hypotheses=[],
        supporting_evidence_ids=[],
        contradicting_evidence_ids=[],
        uncertainty="low",
        recommended_next_actions=[],
        explanation="Secret key exposed.",
        escalation_required=True
    )
    with pytest.raises(ReasoningValidationError, match="Potential secret/API key pattern"):
        # We don't even need the real snapshot here for this test to throw the regex validation
        validator._validate_free_text(result)

def test_security_hallucinated_evidence_rejected():
    validator = ReasoningValidator()
    result = ReasoningResult(
        schema_version="1.0",
        case_id="case-1",
        investigation_id="case-1",
        summary="Summary",
        hypotheses=[],
        supporting_evidence_ids=["ev-fake-123"],
        contradicting_evidence_ids=[],
        uncertainty="low",
        recommended_next_actions=[],
        explanation="Explanation",
        escalation_required=False
    )

    from app.contracts.reasoning import ReasoningEvidenceSnapshot, BudgetStatus
    snapshot = ReasoningEvidenceSnapshot(
        case_id="case-1",
        investigation_id="case-1",
        investigation_level="L0_TRIAGE",
        current_risk=50.0,
        current_confidence=0.8,
        budget_status=BudgetStatus.AVAILABLE,
    )

    with pytest.raises(ReasoningValidationError, match="Hallucinated supporting evidence ID"):
        validator._validate_evidence_ids(result, snapshot)

def test_security_schema_rejects_authoritative_fields():
    # 'risk', 'confidence', 'verdict'
    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="1.0",
            case_id="case-1",
            investigation_id="case-1",
            summary="S",
            hypotheses=[],
            supporting_evidence_ids=[],
            contradicting_evidence_ids=[],
            uncertainty="low",
            recommended_next_actions=[],
            explanation="E",
            escalation_required=False,
            risk=90.0
        )
    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="1.0",
            case_id="case-1",
            investigation_id="case-1",
            summary="S",
            hypotheses=[],
            supporting_evidence_ids=[],
            contradicting_evidence_ids=[],
            uncertainty="low",
            recommended_next_actions=[],
            explanation="E",
            escalation_required=False,
            confidence=0.9
        )
    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="1.0",
            case_id="case-1",
            investigation_id="case-1",
            summary="S",
            hypotheses=[],
            supporting_evidence_ids=[],
            contradicting_evidence_ids=[],
            uncertainty="low",
            recommended_next_actions=[],
            explanation="E",
            escalation_required=False,
            verdict="MALICIOUS"
        )

def test_security_snapshot_builder_never_emits_raw_bytes():
    # Only fields explicitly copied are present. Raw eml is not in EvidenceItem nor snapshot.
    budget = InvestigationBudget(
        max_latency_ms=1000, max_tool_calls=1, max_external_calls=1, max_llm_tokens=100
    )
    state = InvestigationState(
        case_id="case-1", budget=budget, budget_remaining=budget, observed_facts=["ev-1"]
    )
    # The EvidenceItem itself requires primitive types for value
    ev = EvidenceItem(
        evidence_id="ev-1",
        case_id="case-1",
        type=EvidenceType.FACT,
        category=EvidenceCategory.CONTENT,
        key="body_text",
        value="raw text bytes...",
        source="analyzer",
        source_type=SourceType.DETERMINISTIC,
        confidence=1.0,
        trust_level=TrustLevel.VERIFIED,
        provenance=Provenance(producer_module="test")
    )
    snapshot = build_reasoning_snapshot(state, {"ev-1": ev})
    # As per snapshot builder logic, if it's CONTENT but key is not safe, it's sent to untrusted_content
    assert len(snapshot.key_findings) == 0
    assert len(snapshot.untrusted_content) == 1
    # raw eml/bytes cannot leak via untrusted_content since it's explicitly truncated/formatted
    assert snapshot.untrusted_content[0].text == "raw text bytes..."
