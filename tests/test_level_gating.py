import pytest
from app.contracts.investigation import InvestigationState, InvestigationLevel
from app.services.investigation.policy import get_candidate_tools
from app.contracts.policy import InvestigationProfile
from app.contracts.investigation import AttackHypothesisType

def test_level_gating_prevents_l2_tool_at_l0():
    profile = InvestigationProfile(
        profile_id="test",
        hypothesis_type=AttackHypothesisType.CREDENTIAL_PHISHING,
        mandatory_tools=["l0_tool", "l2_tool"],
        optional_tools=[],
        expensive_tools=[],
        min_level=InvestigationLevel.L0_TRIAGE
    )

    # Need to mock the registry to know tool levels
    from app.services.investigation.tool_registry import ToolDefinition
    import app.services.investigation.tool_registry as registry_mod

    mock_registry = {
        "l0_tool": ToolDefinition(
            name="l0_tool",
            description="",
            profiles=[],
            min_level=InvestigationLevel.L0_TRIAGE,
            tier="MANDATORY",
            input_contract="",
            output_contract="",
            handler_ref="",
            enabled=True, reliability=1.0, cost=1.0
        ),
        "l2_tool": ToolDefinition(
            name="l2_tool",
            description="",
            profiles=[],
            min_level=InvestigationLevel.L2_DEEP,
            tier="MANDATORY",
            input_contract="",
            output_contract="",
            handler_ref="",
            enabled=True, reliability=1.0, cost=1.0
        )
    }

    # Store original registry and monkeypatch
    original_registry = getattr(registry_mod, "TOOL_REGISTRY", None)
    registry_mod.TOOL_REGISTRY = mock_registry

    try:
        candidates = get_candidate_tools(
            profiles=[profile],
            tools_used=[],
            tools_blocked=[],
            current_level=InvestigationLevel.L0_TRIAGE
        )
        assert "l0_tool" in candidates
        assert "l2_tool" not in candidates, "L2 tool was selected while state.level == L0!"

        candidates_l2 = get_candidate_tools(
            profiles=[profile],
            tools_used=[],
            tools_blocked=[],
            current_level=InvestigationLevel.L2_DEEP
        )
        assert "l2_tool" in candidates_l2
    finally:
        registry_mod.TOOL_REGISTRY = original_registry
def test_investigation_level_ordinal_relationship():
    from app.contracts.investigation import InvestigationLevel
    assert InvestigationLevel.L0_TRIAGE < InvestigationLevel.L1_TARGETED
    assert InvestigationLevel.L1_TARGETED < InvestigationLevel.L2_DEEP
    assert InvestigationLevel.L2_DEEP < InvestigationLevel.L3_GROQ

    # Catching naming change breaks
    assert InvestigationLevel.L0_TRIAGE.level_order == 0
    assert InvestigationLevel.L1_TARGETED.level_order == 1
    assert InvestigationLevel.L2_DEEP.level_order == 2
    assert InvestigationLevel.L3_GROQ.level_order == 3
