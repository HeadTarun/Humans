import pytest
import uuid
from app.contracts.investigation import InvestigationState, HypothesisStatus, AttackHypothesis, AttackHypothesisType, InvestigationLevel
from app.services.risk.sufficiency import EvidenceSufficiencyEvaluator, SufficiencyResult
from app.contracts.investigation import ToolCostSpent, InvestigationBudget

def test_sufficiency_evaluator_hypothesis_awareness():
    # Setup state with high confidence, low risk, NO failed tools
    state = InvestigationState(
        case_id=str(uuid.uuid4()),
        attack_hypotheses=[
            AttackHypothesis(
                hypothesis_id=str(uuid.uuid4()),
                case_id=str(uuid.uuid4()),
                hypothesis_type=AttackHypothesisType.BEC,
                score=0.8, # SUPPORTED
                confidence=0.0,
                supporting_evidence_ids=[],
                status=HypothesisStatus.SUPPORTED
            )
        ],
        current_risk=0.0,
        current_confidence=0.9,
        tools_failed=[],
        tools_used=["header_parse"],
        missing_evidence=[],
        active_conflicts=[],
        investigation_level=InvestigationLevel.L0_TRIAGE,
        tool_cost_spent=ToolCostSpent(),
        budget=InvestigationBudget(max_latency_ms=1000, max_tool_calls=10, max_external_calls=10, max_llm_tokens=1000), budget_remaining=InvestigationBudget(max_latency_ms=1000, max_tool_calls=10, max_external_calls=10, max_llm_tokens=1000)
    )

    evaluator = EvidenceSufficiencyEvaluator()
    result = evaluator.evaluate(state, has_useful_tools=True, budget_exhausted=False)

    assert result != SufficiencyResult.SUFFICIENT, "Evaluator incorrectly returned SUFFICIENT when a SUPPORTED hypothesis had no evidence"
