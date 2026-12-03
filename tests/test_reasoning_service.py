import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from typing import Any

from app.contracts.reasoning import (
    ReasoningEvidenceSnapshot,
    ReasoningResult,
    ReasoningUnavailable,
    ReasoningFailureCategory,
    BudgetStatus,
)
from app.services.reasoning.service import ReasoningService

pytestmark = pytest.mark.asyncio


@pytest.fixture
def snapshot() -> ReasoningEvidenceSnapshot:
    return ReasoningEvidenceSnapshot(
        case_id="case_123",
        investigation_id="case_123",
        investigation_level="L0_TRIAGE",
        current_risk=45.0,
        current_confidence=0.8,
        budget_status=BudgetStatus.AVAILABLE,
    )


@pytest.fixture
def valid_result_dict() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "case_id": "case_123",
        "investigation_id": "case_123",
        "summary": "This is a summary",
        "hypotheses": ["hyp_1"],
        "supporting_evidence_ids": [],
        "contradicting_evidence_ids": [],
        "uncertainty": "low",
        "recommended_next_actions": ["action_1"],
        "explanation": "This is an explanation",
        "escalation_required": False,
    }


def setup_mock_chatgroq(mock_chatgroq, return_result, side_effect=None):
    """Wire up the ChatGroq mock chain: ChatGroq() -> .with_structured_output() -> .ainvoke()"""
    mock_instance = MagicMock()
    mock_chatgroq.return_value = mock_instance
    mock_structured = MagicMock()
    mock_instance.with_structured_output.return_value = mock_structured
    if side_effect:
        mock_structured.ainvoke = AsyncMock(side_effect=side_effect)
    else:
        mock_structured.ainvoke = AsyncMock(return_value=return_result)
    return mock_structured


def make_settings_mock(mock_settings, enabled=True, api_key="test-key"):
    """Configure the settings mock with all required fields."""
    mock_settings.REASONING_ENABLED = enabled
    mock_settings.GROQ_API_KEY = api_key
    mock_settings.GROQ_REASONING_MODEL = "test-model"
    mock_settings.GROQ_REASONING_TIMEOUT_SECONDS = 30
    mock_settings.GROQ_REASONING_MAX_TOKENS = 2048


@patch("app.services.reasoning.service.settings")
async def test_reasoning_enabled_false(mock_settings, snapshot):
    make_settings_mock(mock_settings, enabled=False)
    service = ReasoningService(api_key="test-key")
    result = await service.reason(snapshot)
    assert isinstance(result, ReasoningUnavailable)
    assert result.category == ReasoningFailureCategory.REASONING_DISABLED


@patch("app.services.reasoning.service.settings")
async def test_missing_api_key(mock_settings, snapshot):
    make_settings_mock(mock_settings, enabled=True, api_key="")
    service = ReasoningService(api_key="")
    result = await service.reason(snapshot)
    assert isinstance(result, ReasoningUnavailable)
    assert result.category == ReasoningFailureCategory.PROVIDER_UNAVAILABLE


@patch("app.services.reasoning.service.settings")
@patch("langchain_groq.ChatGroq")
async def test_successful_reasoning(mock_chatgroq, mock_settings, snapshot, valid_result_dict):
    make_settings_mock(mock_settings)
    mock_res_obj = ReasoningResult(**valid_result_dict)
    setup_mock_chatgroq(mock_chatgroq, mock_res_obj)

    service = ReasoningService(api_key="test-key")
    result = await service.reason(snapshot)

    assert isinstance(result, ReasoningResult)
    assert result.summary == "This is a summary"


@patch("app.services.reasoning.service.settings")
@patch("langchain_groq.ChatGroq")
async def test_llm_timeout(mock_chatgroq, mock_settings, snapshot):
    make_settings_mock(mock_settings)
    setup_mock_chatgroq(mock_chatgroq, None, side_effect=TimeoutError("Connection timed out"))

    service = ReasoningService(api_key="test-key")
    result = await service.reason(snapshot)

    assert isinstance(result, ReasoningUnavailable)
    assert result.category == ReasoningFailureCategory.PROVIDER_TIMEOUT


@patch("app.services.reasoning.service.settings")
@patch("langchain_groq.ChatGroq")
async def test_llm_429_rate_limited(mock_chatgroq, mock_settings, snapshot):
    make_settings_mock(mock_settings)
    setup_mock_chatgroq(mock_chatgroq, None, side_effect=Exception("429 Too Many Requests"))

    service = ReasoningService(api_key="test-key")
    result = await service.reason(snapshot)

    assert isinstance(result, ReasoningUnavailable)
    assert result.category == ReasoningFailureCategory.RATE_LIMITED


@patch("app.services.reasoning.service.settings")
@patch("langchain_groq.ChatGroq")
async def test_llm_503_unavailable(mock_chatgroq, mock_settings, snapshot):
    make_settings_mock(mock_settings)
    setup_mock_chatgroq(mock_chatgroq, None, side_effect=Exception("503 Service Unavailable"))

    service = ReasoningService(api_key="test-key")
    result = await service.reason(snapshot)

    assert isinstance(result, ReasoningUnavailable)
    assert result.category == ReasoningFailureCategory.PROVIDER_UNAVAILABLE


@patch("app.services.reasoning.service.settings")
@patch("langchain_groq.ChatGroq")
async def test_hallucinated_evidence_rejected(mock_chatgroq, mock_settings, snapshot, valid_result_dict):
    make_settings_mock(mock_settings)
    invalid_data = dict(valid_result_dict)
    invalid_data["supporting_evidence_ids"] = ["fake_nonexistent_id"]
    mock_res_obj = ReasoningResult(**invalid_data)
    setup_mock_chatgroq(mock_chatgroq, mock_res_obj)

    service = ReasoningService(api_key="test-key")
    result = await service.reason(snapshot)

    assert isinstance(result, ReasoningUnavailable)
    assert result.category == ReasoningFailureCategory.VALIDATION_FAILED


@patch("app.services.reasoning.service.settings")
@patch("langchain_groq.ChatGroq")
async def test_caching_avoids_duplicate_calls(mock_chatgroq, mock_settings, snapshot, valid_result_dict):
    make_settings_mock(mock_settings)
    mock_res_obj = ReasoningResult(**valid_result_dict)
    mock_structured = setup_mock_chatgroq(mock_chatgroq, mock_res_obj)

    service = ReasoningService(api_key="test-key")

    result1 = await service.reason(snapshot)
    assert isinstance(result1, ReasoningResult)

    result2 = await service.reason(snapshot)
    assert isinstance(result2, ReasoningResult)

    # ainvoke should only be called once — second call uses cache
    assert mock_structured.ainvoke.call_count == 1


@patch("app.services.reasoning.service.settings")
@patch("langchain_groq.ChatGroq")
async def test_no_tools_passed_to_chatgroq(mock_chatgroq, mock_settings, snapshot, valid_result_dict):
    make_settings_mock(mock_settings)
    mock_res_obj = ReasoningResult(**valid_result_dict)
    setup_mock_chatgroq(mock_chatgroq, mock_res_obj)

    service = ReasoningService(api_key="test-key")
    await service.reason(snapshot)

    # Verify ChatGroq constructor was NOT passed tools or bind_tools
    call_kwargs = mock_chatgroq.call_args.kwargs
    assert "tools" not in call_kwargs
    assert "bind_tools" not in call_kwargs


@patch("app.services.reasoning.service.settings")
@patch("langchain_groq.ChatGroq")
async def test_malformed_output_returns_unavailable(mock_chatgroq, mock_settings, snapshot):
    make_settings_mock(mock_settings)
    # LLM returns something that is NOT a valid ReasoningResult
    setup_mock_chatgroq(mock_chatgroq, None, side_effect=ValueError("Invalid output schema"))

    service = ReasoningService(api_key="test-key")
    result = await service.reason(snapshot)

    assert isinstance(result, ReasoningUnavailable)


async def test_error_classification():
    """Test that error classification produces correct categories."""
    assert ReasoningService._classify_error(TimeoutError("timed out")) == ReasoningFailureCategory.PROVIDER_TIMEOUT
    assert ReasoningService._classify_error(Exception("429 rate limit")) == ReasoningFailureCategory.RATE_LIMITED
    assert ReasoningService._classify_error(Exception("503 error")) == ReasoningFailureCategory.PROVIDER_UNAVAILABLE
    assert ReasoningService._classify_error(Exception("connection refused")) == ReasoningFailureCategory.PROVIDER_UNAVAILABLE
    assert ReasoningService._classify_error(Exception("unknown")) == ReasoningFailureCategory.INTERNAL_ERROR
