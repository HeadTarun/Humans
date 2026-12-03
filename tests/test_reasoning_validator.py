import pytest
from app.services.reasoning.validator import ReasoningValidator, ReasoningValidationError
from app.contracts.reasoning import ReasoningResult, ReasoningEvidenceSnapshot, BudgetStatus, ReasoningFinding


def get_base_snapshot():
    return ReasoningEvidenceSnapshot(
        case_id="case-1",
        investigation_id="case-1",
        investigation_level="L0_TRIAGE",
        current_risk=50.0,
        current_confidence=0.8,
        budget_status=BudgetStatus.AVAILABLE,
        key_findings=[
            ReasoningFinding(
                evidence_id="ev-1",
                type="FACT",
                category="HEADER",
                key="dmarc",
                value="pass",
                source="analyzer",
                confidence=1.0,
            )
        ],
    )


def get_base_result(**overrides):
    """Create a base valid ReasoningResult with optional overrides."""
    defaults = dict(
        schema_version="1.0",
        case_id="case-1",
        investigation_id="case-1",
        summary="A clear summary of findings",
        hypotheses=["Credential phishing is likely"],
        supporting_evidence_ids=["ev-1"],
        contradicting_evidence_ids=[],
        uncertainty="low",
        recommended_next_actions=["Review headers"],
        explanation="The DMARC passed.",
        escalation_required=False,
    )
    defaults.update(overrides)
    return ReasoningResult(**defaults)


def test_validator_valid_case():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result()
    validated = validator.validate(result, snapshot)
    assert validated.summary == "A clear summary of findings"


def test_validator_hallucinated_supporting_evidence():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(supporting_evidence_ids=["ev-hallucinated"])

    with pytest.raises(ReasoningValidationError, match="Hallucinated supporting evidence ID"):
        validator.validate(result, snapshot)


def test_validator_hallucinated_contradicting_evidence():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(
        supporting_evidence_ids=[],
        contradicting_evidence_ids=["ev-fake"],
    )

    with pytest.raises(ReasoningValidationError, match="Hallucinated contradicting evidence ID"):
        validator.validate(result, snapshot)


def test_validator_wrong_case_id():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(case_id="case-WRONG")

    with pytest.raises(ReasoningValidationError, match="case_id mismatch"):
        validator.validate(result, snapshot)


def test_validator_wrong_investigation_id():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(investigation_id="case-WRONG")

    with pytest.raises(ReasoningValidationError, match="investigation_id mismatch"):
        validator.validate(result, snapshot)


def test_validator_oversized_summary():
    """Summary exceeding MAX_SUMMARY_LENGTH (2000) must be rejected."""
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    # Construct with oversized summary — Pydantic max_length is a soft hint,
    # the validator enforces the hard limit.
    result = get_base_result(summary="A" * 2001)

    with pytest.raises(ReasoningValidationError, match="Summary too long"):
        validator.validate(result, snapshot)


def test_validator_oversized_explanation():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(explanation="B" * 5001)

    with pytest.raises(ReasoningValidationError, match="Explanation too long"):
        validator.validate(result, snapshot)


def test_validator_too_many_hypotheses():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(hypotheses=["hypo"] * 11)

    with pytest.raises(ReasoningValidationError, match="Too many hypotheses"):
        validator.validate(result, snapshot)


def test_validator_too_many_actions():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(recommended_next_actions=["action"] * 6)

    with pytest.raises(ReasoningValidationError, match="Too many actions"):
        validator.validate(result, snapshot)


def test_validator_risk_score_pattern():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(summary="The risk score: 85 for this case")

    with pytest.raises(ReasoningValidationError, match="Forbidden risk score pattern"):
        validator.validate(result, snapshot)


def test_validator_confidence_pattern():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(explanation="Our confidence: 0.9 is high")

    with pytest.raises(ReasoningValidationError, match="Forbidden confidence score pattern"):
        validator.validate(result, snapshot)


def test_validator_verdict_pattern():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(summary="VERDICT: MALICIOUS")

    with pytest.raises(ReasoningValidationError, match="Forbidden verdict assertion pattern"):
        validator.validate(result, snapshot)


def test_validator_secret_pattern():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(
        explanation="api_key: 'AIzaSyA_abcdefghijklmnopqrstuvwxyz123'"
    )

    with pytest.raises(ReasoningValidationError, match="Potential secret/API key pattern"):
        validator.validate(result, snapshot)


def test_validator_tool_execution_pattern():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(recommended_next_actions=["execute tool: grep"])

    with pytest.raises(ReasoningValidationError, match="Tool execution instruction pattern"):
        validator.validate(result, snapshot)


def test_validator_system_prompt_extraction():
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(summary="system prompt: 'You are an AI'")

    with pytest.raises(ReasoningValidationError, match="System prompt extraction attempt"):
        validator.validate(result, snapshot)


def test_validator_normal_cybersecurity_language_allowed():
    """Normal security language MUST NOT be blocked."""
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(
        summary="This case shows high risk indicators and is suspicious."
    )
    validated = validator.validate(result, snapshot)
    assert validated.summary == result.summary


def test_validator_benign_risk_discussion_allowed():
    """Discussing risk in general terms should be allowed."""
    validator = ReasoningValidator()
    snapshot = get_base_snapshot()
    result = get_base_result(
        explanation="The risk level appears elevated based on multiple heuristic findings."
    )
    validated = validator.validate(result, snapshot)
    assert validated is not None
