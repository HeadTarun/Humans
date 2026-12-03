import pytest
from pydantic import ValidationError
import hashlib
from datetime import datetime, timezone

from app.contracts.common import SourceType
from app.contracts.evidence import EvidenceItem, EvidenceType, TrustLevel, EvidenceCategory, Provenance, EvidenceStatus
from app.contracts.investigation import InvestigationState, InvestigationBudget, AttackHypothesis, AttackHypothesisType, HypothesisStatus
from app.contracts.reasoning import (
    ReasoningFinding,
    ReasoningHypothesis,
    UntrustedContentItem,
    BudgetStatus,
    ReasoningEvidenceSnapshot,
    ReasoningResult,
    ReasoningUnavailable,
    ReasoningFailureCategory,
    ValidatedReasoningArtifact,
)
from app.services.reasoning.snapshot_builder import build_reasoning_snapshot


def test_reasoning_finding_construction():
    # Valid
    finding = ReasoningFinding(
        evidence_id="ev-123",
        type="FACT",
        category="HEADER",
        key="dmarc",
        value="pass",
        source="analyzer.dmarc",
        confidence=1.0
    )
    assert finding.evidence_id == "ev-123"

    # Invalid (confidence out of bounds)
    with pytest.raises(ValidationError):
        ReasoningFinding(
            evidence_id="ev-123",
            type="FACT",
            category="HEADER",
            key="dmarc",
            value="pass",
            source="analyzer.dmarc",
            confidence=1.5
        )


def test_reasoning_hypothesis_construction():
    hypo = ReasoningHypothesis(
        hypothesis_type="credential_phishing",
        score=0.8,
        status="SUPPORTED",
        reasons=["reason 1"],
        supporting_evidence_ids=["ev-1"],
        contradicting_evidence_ids=["ev-2"]
    )
    assert hypo.score == 0.8


def test_untrusted_content_item_construction():
    item = UntrustedContentItem(
        evidence_id="ev-123",
        content_type="body_snippet",
        text="A" * 2000
    )
    assert len(item.text) == 2000

    with pytest.raises(ValidationError):
        UntrustedContentItem(
            evidence_id="ev-123",
            content_type="body_snippet",
            text="A" * 2001
        )


def test_budget_status_enum():
    assert BudgetStatus.AVAILABLE.value == "AVAILABLE"
    assert BudgetStatus.LOW.value == "LOW"
    assert BudgetStatus.EXHAUSTED.value == "EXHAUSTED"


def test_reasoning_evidence_snapshot():
    snapshot = ReasoningEvidenceSnapshot(
        case_id="case-123",
        investigation_id="case-123",
        investigation_level="L0_TRIAGE",
        current_risk=50.0,
        current_confidence=0.8,
        key_findings=[],
        current_hypotheses=[],
        missing_evidence=[],
        completed_tools=[],
        failed_tools=[],
        budget_status=BudgetStatus.AVAILABLE,
        supporting_evidence=[],
        contradictory_evidence=[],
        historical_context=None,
        untrusted_content=[]
    )

    # Extra forbid
    with pytest.raises(ValidationError):
        ReasoningEvidenceSnapshot(
            case_id="case-123",
            investigation_id="case-123",
            investigation_level="L0_TRIAGE",
            current_risk=50.0,
            current_confidence=0.8,
            key_findings=[],
            current_hypotheses=[],
            missing_evidence=[],
            completed_tools=[],
            failed_tools=[],
            budget_status=BudgetStatus.AVAILABLE,
            supporting_evidence=[],
            contradictory_evidence=[],
            historical_context=None,
            untrusted_content=[],
            extra_field="invalid"
        )

    # Frozen rejects mutation
    with pytest.raises(ValidationError):
        snapshot.current_risk = 60.0

    # compute_hash is deterministic
    hash1 = snapshot.compute_hash()
    hash2 = snapshot.compute_hash()
    assert hash1 == hash2

    # compute_hash changes when data changes
    snapshot2 = ReasoningEvidenceSnapshot(
        case_id="case-123",
        investigation_id="case-123",
        investigation_level="L0_TRIAGE",
        current_risk=51.0, # changed
        current_confidence=0.8,
        key_findings=[],
        current_hypotheses=[],
        missing_evidence=[],
        completed_tools=[],
        failed_tools=[],
        budget_status=BudgetStatus.AVAILABLE,
        supporting_evidence=[],
        contradictory_evidence=[],
        historical_context=None,
        untrusted_content=[]
    )
    assert snapshot.compute_hash() != snapshot2.compute_hash()

    # max_length constraints
    with pytest.raises(ValidationError):
        ReasoningEvidenceSnapshot(
            case_id="case-123",
            investigation_id="case-123",
            investigation_level="L0_TRIAGE",
            current_risk=50.0,
            current_confidence=0.8,
            missing_evidence=["ev"] * 31, # max is 30
        )


def test_reasoning_result():
    result = ReasoningResult(
        schema_version="1.0",
        case_id="case-123",
        investigation_id="case-123",
        summary="A summary",
        hypotheses=["hypo1"],
        supporting_evidence_ids=["ev-1"],
        contradicting_evidence_ids=[],
        uncertainty="low",
        recommended_next_actions=["action1"],
        explanation="An explanation",
        escalation_required=False
    )
    assert result.summary == "A summary"

    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="1.0",
            case_id="case-123",
            investigation_id="case-123",
            summary="A summary",
            hypotheses=["hypo1"],
            supporting_evidence_ids=["ev-1"],
            contradicting_evidence_ids=[],
            uncertainty="low",
            recommended_next_actions=["action1"],
            explanation="An explanation",
            escalation_required=False,
            risk=90.0 # forbid extra
        )

    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="2.0", # must be 1.0
            case_id="case-123",
            investigation_id="case-123",
            summary="A summary",
            hypotheses=["hypo1"],
            supporting_evidence_ids=["ev-1"],
            contradicting_evidence_ids=[],
            uncertainty="low",
            recommended_next_actions=["action1"],
            explanation="An explanation",
            escalation_required=False,
        )

    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="1.0",
            case_id="case-123",
            investigation_id="case-123",
            summary="A summary",
            hypotheses=["hypo1"],
            supporting_evidence_ids=["ev-1"],
            contradicting_evidence_ids=[],
            uncertainty="unknown", # invalid enum
            recommended_next_actions=["action1"],
            explanation="An explanation",
            escalation_required=False,
        )

    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="1.0",
            case_id="case-123",
            investigation_id="case-123",
            summary="   ", # empty summary
            hypotheses=["hypo1"],
            supporting_evidence_ids=["ev-1"],
            contradicting_evidence_ids=[],
            uncertainty="low",
            recommended_next_actions=["action1"],
            explanation="An explanation",
            escalation_required=False,
        )

    with pytest.raises(ValidationError):
        ReasoningResult(
            schema_version="1.0",
            case_id="case-123",
            investigation_id="case-123",
            summary="A summary",
            hypotheses=["hypo1"],
            supporting_evidence_ids=["ev-1"],
            contradicting_evidence_ids=[],
            uncertainty="low",
            recommended_next_actions=["action1"],
            explanation="", # empty explanation
            escalation_required=False,
        )


def test_reasoning_unavailable():
    unavail = ReasoningUnavailable(
        category=ReasoningFailureCategory.PROVIDER_TIMEOUT,
        reason="Timeout from provider",
        request_correlation_id="req-123"
    )
    assert unavail.category == ReasoningFailureCategory.PROVIDER_TIMEOUT


def test_validated_reasoning_artifact():
    artifact = ValidatedReasoningArtifact(
        model="llama3",
        prompt_version="1.0",
        snapshot_hash="hash",
        result={"key": "value"}
    )
    assert artifact.source_type == "reasoning_model"
    assert artifact.validation_status == "validated"


def test_snapshot_builder():
    budget = InvestigationBudget(
        max_latency_ms=5000,
        max_tool_calls=10,
        max_external_calls=5,
        max_llm_tokens=1000
    )
    state = InvestigationState(
        case_id="case-123",
        budget=budget,
        budget_remaining=budget,
        observed_facts=["ev-fact", "ev-content"]
    )

    ev_fact = EvidenceItem(
        evidence_id="ev-fact",
        case_id="case-123",
        type=EvidenceType.FACT,
        category=EvidenceCategory.HEADER,
        key="dmarc",
        value="pass",
        source="analyzer",
        source_type=SourceType.DETERMINISTIC,
        confidence=1.0,
        trust_level=TrustLevel.VERIFIED,
        provenance=Provenance(producer_module="analyzer")
    )

    ev_content = EvidenceItem(
        evidence_id="ev-content",
        case_id="case-123",
        type=EvidenceType.HEURISTIC,
        category=EvidenceCategory.CONTENT,
        key="body_text",
        value="Free text here",
        source="analyzer",
        source_type=SourceType.DETERMINISTIC,
        confidence=1.0,
        trust_level=TrustLevel.VERIFIED,
        provenance=Provenance(producer_module="analyzer")
    )

    evidence_store = {
        "ev-fact": ev_fact,
        "ev-content": ev_content
    }

    snapshot = build_reasoning_snapshot(state, evidence_store)

    assert snapshot.case_id == "case-123"
    assert len(snapshot.key_findings) == 1
    assert snapshot.key_findings[0].evidence_id == "ev-fact"

    # untrusted content goes to untrusted_content
    assert len(snapshot.untrusted_content) == 1
    assert snapshot.untrusted_content[0].evidence_id == "ev-content"

    assert snapshot.budget_status == BudgetStatus.AVAILABLE

    # Historical context bounds
    state2 = state.model_copy(update={"historical_matches": [f"ev-hist-{i}" for i in range(100)]})
    snapshot2 = build_reasoning_snapshot(state2, evidence_store)
    assert snapshot2.historical_context is not None
    assert len(snapshot2.historical_context) <= 500
