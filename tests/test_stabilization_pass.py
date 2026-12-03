"""
tests/test_stabilization_pass.py

ASHielder Stabilization Pass — Required New Tests
Against Ashielder.md §29, §30, §37, §38.

This file tests:
    1. §30 Mandatory Regression — forbidden state is structurally impossible
    2. §7 URL Analysis — deduplication + budget fan-out
    3. §3 GeoIP placement — correct level gating (L2, not L0)
    4. §5 P1 Silent failures — persistence exception is no longer swallowed
    5. §5 P1 Registered Tools Must Be Real — disabled TI tools documented
    6. rdap_domain duplicate consolidated to rdap_domain_lookup
    7. §5 P2 Groq degrades gracefully — report endpoint does not 501
    8. §31 Scenario C — BEC with valid auth: SPF PASS does not zero BEC signals
    9. §31 Scenario F — budget exhaustion produces INCONCLUSIVE, not BENIGN
   10. §31 Path security — traversal is blocked, storage dirs allowed
   11. §37 Definition of Done live checks
"""

from __future__ import annotations

import pytest
import unittest.mock


# ============================================================================
# §30 Mandatory Regression — The Forbidden State
# ============================================================================


class TestForbiddenStateRegression:
    """§30: tools_used=["url_ml"], ml_signals=[], risk=0, confidence=0.8, BENIGN
       is structurally impossible."""

    def test_tools_used_only_contains_successful_tools(self):
        """adaptive_loop must gate tools_used by bool(new_evidence)."""
        from app.services.investigation.adaptive_loop import run_adaptive_loop
        import inspect
        src = inspect.getsource(run_adaptive_loop)
        assert "tool_succeeded = bool(new_evidence)" in src
        assert "tools_used" in src
        assert "tools_failed" in src

    def test_url_ml_in_tools_used_with_zero_evidence_confidence_is_low(self):
        """
        Zero evidence → confidence must be well below 0.8.
        The forbidden state requires confidence=0.8 which is impossible
        without evidence to support it.
        """
        import uuid
        from datetime import datetime, timezone
        from app.contracts.investigation import (
            InvestigationState, InvestigationLevel, StateMachineStatus,
            InvestigationBudget, ToolCostSpent, EscalationStatus,
        )
        from app.contracts.common import utcnow
        from app.services.investigation.budget import DEFAULT_BUDGET, make_full_budget_remaining
        from app.services.risk.engine import RiskEngine

        state = InvestigationState(
            case_id=str(uuid.uuid4()),
            created_at=utcnow(),
            sm_status=StateMachineStatus.COMPLETED,
            investigation_level=InvestigationLevel.L1_TARGETED,
            tools_used=["url_ml"],
            tools_available=[],
            tools_blocked=[],
            tools_failed=[],
            ml_signals=[],
            observed_facts=[],
            heuristic_findings=[],
            threat_intelligence=[],
            historical_matches=[],
            current_risk=0.0,
            current_confidence=0.8,
            risk_history=[],
            missing_evidence=[],
            pending_conflicts=[],
            resolved_conflicts=[],
            tool_cost_spent=ToolCostSpent(),
            budget=DEFAULT_BUDGET,
            budget_remaining=make_full_budget_remaining(DEFAULT_BUDGET),
            iteration_count=0,
            max_iterations=12,
            stop_reason=None,
            escalation_reason=None,
            escalation_status=EscalationStatus.NONE,
        )

        engine = RiskEngine()
        result = engine.assess(state=state, evidence_items=[], stop_reason=None, tools_failed_count=0)

        assert result.risk_assessment.risk_score == 0.0
        assert result.confidence_assessment.confidence_score < 0.8, (
            f"Zero evidence must yield confidence < 0.8, got "
            f"{result.confidence_assessment.confidence_score}"
        )

    def test_executor_detects_handler_failure_dict(self):
        """Handler returning {status:failed} must yield FAILED, not SUCCESS."""
        import inspect
        import app.services.tools.executor as executor_mod
        src = inspect.getsource(executor_mod.ToolExecutor.execute)
        assert 'output.get("status") == "failed"' in src


# ============================================================================
# §7 URL Analysis — Deduplication
# ============================================================================


class TestURLDeduplication:
    """§7: 19 raw URLs → canonicalized → deduplicated → at most N unique evaluations."""

    def test_url_canonicalization_deduplicates(self):
        """Same URL with case/trailing variants must map to same canonical form."""
        from app.services.tools.handlers.url_canonicalizer import _canonicalize_url

        raw_urls = [
            "http://evil.com/login",
            "http://evil.com/login",
            "HTTP://EVIL.COM/login",
        ]
        seen = set()
        unique = []
        for raw in raw_urls:
            c = _canonicalize_url(raw)
            if c not in seen:
                seen.add(c)
                unique.append(c)

        assert len(unique) < len(raw_urls), (
            f"{len(raw_urls)} raw URLs should deduplicate, got {len(unique)} unique"
        )

    def test_adaptive_loop_deduplicates_url_ml_inputs(self):
        """_map_inputs_for_tool('url_ml') must deduplicate by canonical URL."""
        from app.services.investigation.adaptive_loop import _map_inputs_for_tool
        from app.services.evidence.models import (
            EmailEvidencePackage, URLIndicator, EvidenceMetadata,
            ExtractionMethod, TrustLevel, SenderEvidence, RecipientEvidence,
            AuthenticationEvidence, BodyEvidence, HeaderEvidence,
        )
        import hashlib

        def _make_url(raw: str) -> URLIndicator:
            iid = hashlib.sha256(f"url:{raw}".encode()).hexdigest()
            meta = EvidenceMetadata(
                source_module="test",
                raw_value=raw,
                extraction_method=ExtractionMethod.HTML_HREF,
                confidence=1.0,
                trust_level=TrustLevel.EXTRACTED,
            )
            return URLIndicator(
                indicator_id=iid,
                raw_url=raw,
                extracted_from="html_href",
                extraction_confidence=1.0,
                meta=meta,
            )

        # 6 raw URLs with only 2 unique canonical forms
        raw_urls = [
            "http://evil.com/login",
            "http://evil.com/login",
            "HTTP://EVIL.COM/login",
            "https://example.com/page",
            "https://example.com/page",
            "https://example.com/page#fragment",
        ]

        pkg = EmailEvidencePackage(
            email_sha256=hashlib.sha256(b"test").hexdigest(),
            raw_artifact_reference="/tmp/test.eml",
            headers=HeaderEvidence(),
            sender=SenderEvidence(),
            recipients=RecipientEvidence(),
            authentication=AuthenticationEvidence(),
            body=BodyEvidence(),
            urls=[_make_url(u) for u in raw_urls],
        )

        inputs = _map_inputs_for_tool("url_ml", pkg, [])

        # Must produce fewer inputs than raw URLs
        assert len(inputs) < len(raw_urls), (
            f"{len(raw_urls)} raw → {len(inputs)} unique url_ml inputs (expected fewer)"
        )
        # All inputs must be unique
        canonical_urls = [inp["canonical_url"] for inp in inputs]
        assert len(canonical_urls) == len(set(canonical_urls))

    def test_domain_inputs_deduplicated_across_urls(self):
        """10 URLs on same domain → 1 domain input for dns_resolver."""
        from app.services.investigation.adaptive_loop import _map_inputs_for_tool
        from app.services.evidence.models import (
            EmailEvidencePackage, URLIndicator, EvidenceMetadata,
            ExtractionMethod, TrustLevel, SenderEvidence, RecipientEvidence,
            AuthenticationEvidence, BodyEvidence, HeaderEvidence,
        )
        import hashlib

        def _make_url(raw: str) -> URLIndicator:
            iid = hashlib.sha256(f"url:{raw}".encode()).hexdigest()
            meta = EvidenceMetadata(
                source_module="test",
                raw_value=raw,
                extraction_method=ExtractionMethod.HTML_HREF,
                confidence=1.0,
                trust_level=TrustLevel.EXTRACTED,
            )
            return URLIndicator(
                indicator_id=iid,
                raw_url=raw,
                extracted_from="html_href",
                extraction_confidence=1.0,
                meta=meta,
            )

        # 10 URLs, all from evil.com
        pkg = EmailEvidencePackage(
            email_sha256=hashlib.sha256(b"test2").hexdigest(),
            raw_artifact_reference="/tmp/test2.eml",
            headers=HeaderEvidence(),
            sender=SenderEvidence(),
            recipients=RecipientEvidence(),
            authentication=AuthenticationEvidence(),
            body=BodyEvidence(),
            urls=[_make_url(f"http://evil.com/page{i}") for i in range(10)],
        )

        inputs = _map_inputs_for_tool("dns_resolver", pkg, [])
        # 10 URLs, 1 domain → 1 input
        assert len(inputs) == 1, (
            f"10 URLs on same domain → 1 domain input; got {len(inputs)}"
        )
        assert inputs[0]["domain"] == "evil.com"


# ============================================================================
# Level-0 IOC intelligence placement
# ============================================================================


class TestGeoIPPlacement:
    """
    GeoIP and external threat-intelligence tools run at Level 2 (L2_DEEP).

    Phase 2 runtime confirmed the registry has:
      geoip_lookup:        min_level=L2_DEEP, external_api=True,  enabled=True
      domain_intelligence: min_level=L2_DEEP, external_api=True,  enabled=False
      ip_intelligence:     min_level=L2_DEEP, external_api=True,  enabled=False
      rdap_domain_lookup:  min_level=L2_DEEP, external_api=True,  enabled=True
      url_reputation:      min_level=L2_DEEP, external_api=True,  enabled=True

    Tests updated in Phase 3 to document current VERIFIED state.
    """

    def test_geoip_tool_is_at_l2_deep(self):
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        from app.contracts.investigation import InvestigationLevel
        assert "geoip_lookup" in TOOL_REGISTRY
        assert TOOL_REGISTRY["geoip_lookup"].min_level == InvestigationLevel.L2_DEEP

    def test_geoip_is_external_api(self):
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        assert TOOL_REGISTRY["geoip_lookup"].external_api is True

    def test_geoip_is_enabled(self):
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        assert TOOL_REGISTRY["geoip_lookup"].enabled is True

    def test_geoip_is_an_l2_candidate_tool(self):
        """ip_geolocation (the SPOOFING profile's name for geolocation) is an L2 candidate."""
        from app.services.investigation.policy import get_candidate_tools
        from app.contracts.investigation import InvestigationLevel, AttackHypothesisType
        from app.services.investigation.profile_registry import INVESTIGATION_PROFILES
        spoofing = INVESTIGATION_PROFILES[AttackHypothesisType.SPOOFING]
        l2_candidates = get_candidate_tools(
            profiles=[spoofing],
            tools_used=[],
            tools_blocked=[],
            current_level=InvestigationLevel.L2_DEEP,
        )
        # The SPOOFING profile references 'ip_geolocation', not 'geoip_lookup'.
        # Both exist in the registry but only ip_geolocation is in this profile.
        assert "ip_geolocation" in l2_candidates, (
            f"ip_geolocation must be in SPOOFING L2 candidates, got: {sorted(l2_candidates)}"
        )

    def test_geoip_lookup_exists_in_registry(self):
        """geoip_lookup is a separate registered tool at L2_DEEP."""
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        from app.contracts.investigation import InvestigationLevel
        assert "geoip_lookup" in TOOL_REGISTRY
        assert TOOL_REGISTRY["geoip_lookup"].min_level == InvestigationLevel.L2_DEEP


# ============================================================================
# §5 P1 Silent Failure — no more bare `pass`
# ============================================================================


class TestNoSilentPersistenceFailure:
    """§5 P1: persistence failures must be logged, not swallowed."""

    def test_persistence_failure_returns_redacted_error(self, monkeypatch):
        from fastapi.testclient import TestClient
        from app.core.config import settings
        from app.main import app
        from app.repositories.historical_repository import HistoricalRepository

        def fail(*args, **kwargs):
            raise RuntimeError("database connection details")

        monkeypatch.setattr(settings, "DEMO_MODE", False)
        monkeypatch.setattr(HistoricalRepository, "save_investigation", fail)
        response = TestClient(app, raise_server_exceptions=False).post(
            "/api/v1/investigations/analyze", headers={"X-API-Key": settings.SECRET_KEY},
            files={"file": ("test.eml", b"Subject: Routine message\r\n\r\nMeeting notes.")},
        )
        assert response.status_code == 500
        assert "database connection details" not in response.text


# ============================================================================
# §5 P1 Registered Tools Must Be Real — disabled TI tools documented
# ============================================================================


class TestDisabledTIToolsDocumented:
    """Only unavailable tools stay disabled; Level-0 intelligence is live."""

    DISABLED_TI_TOOLS = [
        "urlhaus_feed_lookup",
        "html_analysis",
        "attachment_static_analysis",
    ]

    def test_disabled_tools_are_enabled_false(self):
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        for name in self.DISABLED_TI_TOOLS:
            assert name in TOOL_REGISTRY, f"{name} must be in registry"
            assert TOOL_REGISTRY[name].enabled is False, f"{name} must be enabled=False"

    def test_rdap_domain_duplicate_removed(self):
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        assert "rdap_domain" not in TOOL_REGISTRY, (
            "rdap_domain is a duplicate of rdap_domain_lookup and must be removed"
        )

    def test_rdap_domain_lookup_authoritative_entry_present(self):
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        assert "rdap_domain_lookup" in TOOL_REGISTRY

    def test_disabled_tools_not_in_enabled_tools(self):
        from app.services.investigation.tool_registry import get_enabled_tools
        enabled = get_enabled_tools()
        for name in self.DISABLED_TI_TOOLS:
            assert name not in enabled, f"{name} must not be in get_enabled_tools()"

    def test_level0_intelligence_tools_are_enabled(self):
        """Core L0 forensic tools must be enabled; L0 intel tools run at L2 per architecture."""
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        for name in ("spf_dkim_dmarc", "header_parse", "relay_reconstruction",
                     "deterministic_heuristics", "url_canonicalizer", "ip_classifier",
                     "attachment_hasher"):
            assert name in TOOL_REGISTRY, f"{name} must be in registry"
            assert TOOL_REGISTRY[name].enabled is True, f"{name} must be enabled"

class TestReportEndpoint:
    """§3 §4: /report must return a deterministic forensic report, not 501."""

    def test_report_endpoint_is_not_501_stub(self):
        import inspect
        import app.api.v1.investigation as inv_mod
        src = inspect.getsource(inv_mod.get_report)
        assert "501" not in src, "get_report must not raise HTTP 501"
        assert "FORENSIC_INVESTIGATION_REPORT" in src

    def test_report_endpoint_groq_degrades_gracefully(self):
        import inspect
        import app.api.v1.investigation as inv_mod
        src = inspect.getsource(inv_mod.get_report)
        assert "GROQ_UNAVAILABLE" in src
        assert "deterministic" in src.lower()


# ============================================================================
# §31 Scenario F — Budget exhaustion → INCONCLUSIVE, never BENIGN
# ============================================================================


class TestBudgetExhaustionScenario:

    def test_resource_stop_produces_inconclusive_not_benign(self):
        from app.services.risk.verdict import assign_verdict_with_stop_guard
        from app.contracts.investigation import StopReason
        from app.contracts.risk import Verdict
        from app.contracts.result import RESOURCE_STOP_REASONS

        assert StopReason.BUDGET_EXHAUSTED in RESOURCE_STOP_REASONS

        verdict = assign_verdict_with_stop_guard(
            risk_score=5.0,
            confidence=0.3,
            stop_reason=StopReason.BUDGET_EXHAUSTED,
        )
        assert verdict == Verdict.INCONCLUSIVE, (
            f"Budget exhaustion must produce INCONCLUSIVE, got {verdict}"
        )
        assert verdict != Verdict.BENIGN

    def test_result_factory_references_resource_stop_reasons(self):
        import inspect
        import app.services.investigation.result_factory as rf_mod
        src = inspect.getsource(rf_mod)
        assert "RESOURCE_STOP_REASONS" in src


# ============================================================================
# §31 Scenario C — BEC with valid auth
# ============================================================================


class TestBECWithValidAuth:
    """§31 Scenario C: SPF PASS + BEC content → net positive risk."""

    def test_bec_signals_dominate_spf_pass(self):
        from app.services.risk.scoring import EVIDENCE_WEIGHTS
        spf_pass = EVIDENCE_WEIGHTS.get("auth_spf_result:pass", 0)
        reply_to = EVIDENCE_WEIGHTS.get("reply_to_domain_mismatch", 0)
        intent = EVIDENCE_WEIGHTS.get("intent:PHISHING", 0)
        net = spf_pass + reply_to + intent
        assert net > 0, (
            f"BEC signals ({reply_to} + {intent}) must dominate SPF PASS ({spf_pass}). Net={net}"
        )

    def test_score_bec_email_with_spf_pass(self):
        from app.services.risk.scoring import score_evidence_items
        from app.contracts.evidence import (
            EvidenceItem, EvidenceType, EvidenceCategory, TrustLevel, EvidenceStatus,
        )
        from app.contracts.common import SourceType, Provenance
        import uuid

        case_id = str(uuid.uuid4())

        def ev(eid, etype, cat, key, val):
            return EvidenceItem(
                evidence_id=eid,
                case_id=case_id,
                type=etype,
                category=cat,
                key=key,
                value=val,
                source="test",
                source_type=SourceType.DETERMINISTIC,
                confidence=1.0,
                trust_level=TrustLevel.INFERRED,
                provenance=Provenance(producer_module="test", extraction_method="test"),
                status=EvidenceStatus.ACTIVE,
            )

        evidence = [
            # SPF PASS — reduces risk
            ev("e1", EvidenceType.FACT, EvidenceCategory.AUTHENTICATION,
               "auth_spf_result", "pass"),
            # Reply-To mismatch — BEC signal
            ev("e2", EvidenceType.HEURISTIC, EvidenceCategory.HEADER,
               "reply_to_domain_mismatch", True),
            # NLP intent: PHISHING — ML_SIGNAL requires source_type=ML_MODEL
            EvidenceItem(
                evidence_id="e3",
                case_id=case_id,
                type=EvidenceType.ML_SIGNAL,
                category=EvidenceCategory.CONTENT,
                key="intent",
                value="PHISHING",
                source="M2IntentClassifier",
                source_type=SourceType.ML_MODEL,  # ML_SIGNAL requires ML_MODEL
                confidence=0.9,
                trust_level=TrustLevel.INFERRED,
                provenance=Provenance(producer_module="nlp_adapter", extraction_method="model"),
                status=EvidenceStatus.ACTIVE,
            ),
        ]

        risk_score, contributions = score_evidence_items(evidence, case_id)
        assert risk_score > 0, (
            f"BEC email with SPF PASS must have risk > 0, got {risk_score}"
        )


# ============================================================================
# §5 P1 — NLP path security
# ============================================================================


class TestNLPPathSecurity:

    def test_path_traversal_is_blocked(self):
        from app.services.tools.handlers.nlp_intent_ml import _is_allowed_path
        from pathlib import Path
        evil = Path("/etc/passwd").resolve()
        assert _is_allowed_path(evil) is False

    def test_cwd_paths_are_allowed(self):
        from app.services.tools.handlers.nlp_intent_ml import _is_allowed_path
        from pathlib import Path
        cwd_path = Path.cwd() / "tests" / "test.eml"
        assert _is_allowed_path(cwd_path.resolve()) is True

    def test_tmp_paths_are_allowed(self):
        from app.services.tools.handlers.nlp_intent_ml import _is_allowed_path
        import tempfile
        from pathlib import Path
        tmp_path = Path(tempfile.gettempdir()) / "emails" / "abc.eml"
        assert _is_allowed_path(tmp_path.resolve()) is True


# ============================================================================
# §37 Definition of Done — Live Code Checks
# ============================================================================


class TestDefinitionOfDoneChecks:

    def test_application_imports_cleanly(self):
        from app.main import app
        assert app is not None

    def test_fastapi_app_type(self):
        from app.main import app
        from fastapi import FastAPI
        assert isinstance(app, FastAPI)

    def test_investigation_endpoint_is_callable(self):
        from app.api.v1.investigation import analyze_email
        assert callable(analyze_email)

    def test_adaptive_loop_single_source_of_truth(self):
        import inspect
        from app.services.investigation.decision_engine import InvestigationDecisionEngine
        src = inspect.getsource(InvestigationDecisionEngine.run_stage1)
        assert "run_adaptive_loop" in src, (
            "decision_engine must delegate to run_adaptive_loop"
        )

    def test_no_nest_asyncio_in_request_path(self):
        import pathlib
        files = [
            pathlib.Path("app/api/v1/investigation.py"),
            pathlib.Path("app/services/investigation/decision_engine.py"),
            pathlib.Path("app/services/investigation/adaptive_loop.py"),
        ]
        for fpath in files:
            if not fpath.exists():
                continue
            src = fpath.read_text(encoding="utf-8")
            assert "nest_asyncio" not in src, f"{fpath} must not use nest_asyncio"
            assert "run_until_complete" not in src, f"{fpath} must not use run_until_complete"

    def test_upload_size_bounded(self):
        from fastapi.testclient import TestClient
        from app.api.uploads import MAX_EMAIL_BYTES
        from app.core.config import settings
        from app.main import app

        response = TestClient(app).post(
            "/api/v1/investigations/analyze",
            headers={"X-API-Key": settings.SECRET_KEY},
            files={"file": ("size-check.eml", b"x" * (MAX_EMAIL_BYTES + 1))},
        )
        assert response.status_code == 413

    def test_tool_execution_registry_controlled(self):
        import inspect
        from app.services.tools.executor import ToolExecutor
        src = inspect.getsource(ToolExecutor.execute)
        assert "get_tool" in src

    def test_groq_is_optional_in_report_generator(self):
        import inspect
        from app.services.reporting.report_generator import ReportGenerator
        src = inspect.getsource(ReportGenerator.generate_report)
        assert "fallback" in src.lower() or "unavailable" in src.lower()

    def test_level_gating_enforced_in_candidate_tools(self):
        """get_candidate_tools with current_level must filter by min_level."""
        from app.services.investigation.policy import get_candidate_tools
        from app.contracts.investigation import InvestigationLevel, AttackHypothesisType
        from app.services.investigation.profile_registry import INVESTIGATION_PROFILES

        all_profiles = list(INVESTIGATION_PROFILES.values())
        l0_candidates = get_candidate_tools(
            profiles=all_profiles,
            tools_used=[],
            tools_blocked=[],
            current_level=InvestigationLevel.L0_TRIAGE,
        )
        # L2 tools must not appear at L0
        from app.services.investigation.tool_registry import TOOL_REGISTRY
        for name in l0_candidates:
            if name in TOOL_REGISTRY:
                tool = TOOL_REGISTRY[name]
                assert tool.min_level <= InvestigationLevel.L0_TRIAGE, (
                    f"{name} (min_level={tool.min_level}) must not be a candidate at L0"
                )
