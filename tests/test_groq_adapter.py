import pytest
from app.services.ml.groq_adapter import GroqAdapter
from app.contracts.groq import ReasoningInput, EvidenceSnapshot

@pytest.mark.asyncio
async def test_groq_adapter_reports_unavailable_without_credentials():
    adapter = GroqAdapter(api_key="")

    req = ReasoningInput(
        case_id="case_123",
        task="explain_risk",
        evidence_snapshot=EvidenceSnapshot(facts=[{"evidence_id": "ev1"}]),
        hypotheses=[],
        unresolved_conflicts=[],
        investigation_path=[],
        policy_version="1.0",
        evidence_snapshot_hash="hash123"
    )

    with pytest.raises(RuntimeError, match="provider is unavailable"):
        await adapter.analyze(req)
