from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select, text

from starlette.concurrency import run_in_threadpool

from app.api.auth import check_rate_limit, require_case_writer, verify_api_key_or_jwt
from app.api.uploads import read_email_upload
from app.contracts.common import utcnow
from app.core.config import settings
from app.models.user_model import UserModel
from app.repositories.historical_repository import HistoricalRepository
from app.contracts.result import InvestigationResult
from app.services.evidence import EvidenceNormalizer
from app.services.ingestion.parser import EmailParser
from app.services.investigation import (
    InvestigationDecisionEngine,
    to_investigation_result,
)

logger = logging.getLogger(__name__)

router = APIRouter()

# Stateless, safe to share across requests
_parser = EmailParser(storage_dir=None)
_normalizer = EvidenceNormalizer()
_engine = InvestigationDecisionEngine()


@router.get(
    "",
    summary="List investigations for the authenticated user's tenant",
    description=(
        "Returns all investigations visible to the caller. "
        "Admin: all cases in the tenant. Analyst/viewer: own cases only. "
        "Ordered by created_at descending."
    ),
    tags=["Investigations"],
)
def list_investigations(
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """
    List investigations for the authenticated tenant.

    TENANT ISOLATION: Only cases belonging to the caller's tenant_id are returned.
    Admin users see all cases in the tenant; analyst/viewer sees only their own.
    """
    import json as _json
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)

    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)

        if not tenant_id:
            # API-key: no tenant filter; return empty list (not relevant for service-to-service)
            return {"cases": [], "total": 0, "limit": limit, "offset": offset}

        if is_admin:
            cases = repo.list_cases_for_tenant(tenant_id)
        else:
            cases = repo.list_cases_for_user(tenant_id, user_id)

        # Pagination (slice after fetch — acceptable for moderate case volumes)
        total = len(cases)
        paged = cases[offset: offset + limit]

        def _extract_email_meta(case_id: str) -> dict:
            """Extract subject/sender/recipient from persisted report (best-effort)."""
            try:
                rpt = repo.get_report(case_id)
                if not rpt or not rpt.raw_json:
                    return {}
                raw = rpt.raw_json
                if isinstance(raw, str):
                    try:
                        raw = _json.loads(raw)
                    except Exception:
                        return {}
                inv = raw.get("investigation_result", {})
                email_artifact = inv.get("email_artifact") or {}
                risk_reasons = inv.get("risk_reasons", [])
                summary = risk_reasons[0] if risk_reasons else None
                return {
                    "subject": email_artifact.get("subject"),
                    "sender": email_artifact.get("sender") or email_artifact.get("from_address"),
                    "recipient": (
                        email_artifact.get("to_address")
                        or (email_artifact.get("recipients") or [None])[0]
                    ),
                    "summary": summary,
                    "tools_used": inv.get("tools_used", []),
                    "missing_evidence": inv.get("missing_evidence", []),
                    "attack_hypotheses": inv.get("attack_hypotheses", []),
                    "risk_reasons": inv.get("risk_reasons", []),
                    "stop_reason": inv.get("stop_reason"),
                    "iteration_count": inv.get("iteration_count", 0),
                }
            except Exception:
                return {}

        return {
            "cases": [
                {
                    "case_id": c.case_id,
                    "tenant_id": c.tenant_id,
                    "status": c.status,
                    "verdict": c.verdict,
                    "risk_score": c.risk_score,
                    "confidence": c.confidence,
                    "created_at": c.created_at.isoformat() if c.created_at else None,
                    "user_id": c.user_id,
                    "original_case_id": c.original_case_id,
                    "eml_sha256": c.eml_sha256,
                    **_extract_email_meta(c.case_id),
                }
                for c in paged
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }


@router.post(
    "/analyze",
    response_model=InvestigationResult,
    summary="Analyze a raw email for threats",
    description=(
        "Upload a raw .eml file. Returns a fully structured InvestigationResult "
        "including verdict, risk score, confidence, hypotheses, evidence IDs, "
        "budget usage, and audit chain hash. "
        "Budget exhaustion → status=INCONCLUSIVE (never BENIGN). "
        "All evidence collected before stopping is preserved in the response."
    ),
    tags=["Investigations"],
)
async def analyze_email(
    request: Request,
    file: UploadFile = File(..., description="Raw .eml file to investigate"),
    auth=Depends(require_case_writer),
) -> InvestigationResult:
    """
    Full investigation pipeline for a single email.

    Auth: accepts X-API-Key (legacy/service) OR Bearer JWT (user).
    When authenticated via JWT, the case is tagged with the user's ID and
    tenant_id — both derived from the token, never from client input.

    Steps:
        1. Parse raw .eml → ParsedEmail
        2. Normalize → EmailEvidencePackage
        3. Stage 1 investigation → Stage1Result
        4. Risk assessment → InvestigationResult
        5. Persist case (best-effort)
        6. Upload raw .eml to Supabase Storage (best-effort)
    """
    request_started = time.perf_counter()
    raw_bytes = await read_email_upload(file)
    stage, result = await _run_investigation(raw_bytes, auth, request_started)

    if not settings.DEMO_MODE:
        await _persist_run(stage, result, auth)
        from app.integrations.eml_storage import eml_storage
        if eml_storage.enabled:
            try:
                sha256 = await eml_storage.upload_eml(result.investigation_id, raw_bytes)
                if sha256:
                    await run_in_threadpool(
                        _patch_case_eml_fields, result.investigation_id, sha256,
                        eml_storage.storage_path(result.investigation_id),
                    )
            except Exception:
                logger.exception("EML_STORAGE_FAILED case=%s", result.investigation_id)
    return result


def _visible_case(repo: HistoricalRepository, case_id: str, auth: str | UserModel):
    tenant_id = None if isinstance(auth, str) else auth.tenant_id
    case = repo.get_case(case_id, tenant_id=tenant_id)
    if case is None or (
        not isinstance(auth, str) and not auth.can_read_all() and case.user_id != auth.id
    ):
        raise HTTPException(404, "Investigation not found")
    return case


def _report_payload(entry) -> dict:
    raw = entry.raw_json if entry else None
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return {}
    return raw if isinstance(raw, dict) else {}


def _parse_and_normalize(raw_bytes: bytes):
    parsed = _parser.parse(raw_bytes)
    if parsed.parsing_status == "error":
        raise HTTPException(422, "Unable to parse the email")
    return _normalizer.normalize(parsed)


async def _run_investigation(
    raw_bytes: bytes,
    auth: str | UserModel,
    started_at: float,
    *,
    original_case_id: str | None = None,
):
    package = await run_in_threadpool(_parse_and_normalize, raw_bytes)
    service = isinstance(auth, str)
    stage = await _engine.run_stage1(
        package, original_case_id=original_case_id, started_at=started_at,
        tenant_id="default_tenant" if service else auth.tenant_id,
        history_user_id=None if service or auth.can_read_all() else auth.id,
    )
    return stage, to_investigation_result(stage)


async def _persist_run(stage, result: InvestigationResult, auth: str | UserModel):
    from app.repositories.async_persistence import ASYNC_PERSISTENCE_ENABLED, persist_investigation

    ownership = {
        "user_id": None if isinstance(auth, str) else auth.id,
        "tenant_id": "default_tenant" if isinstance(auth, str) else auth.tenant_id,
        "original_case_id": stage.state.original_case_id,
        "eml_sha256": stage.package.email_sha256,
    }
    if ASYNC_PERSISTENCE_ENABLED:
        await persist_investigation(result, stage.all_evidence, stage.audit_logger.records, **ownership)
        return

    def persist_sync():
        from app.repositories.db import SessionLocal
        with SessionLocal() as session:
            HistoricalRepository(session).save_investigation(
                result, stage.all_evidence, stage.audit_logger.records, **ownership,
            )

    await run_in_threadpool(persist_sync)


def _patch_case_eml_fields(
    case_id: str, sha256: str, storage_path: str
) -> None:
    """Best-effort DB update to record EML storage metadata on the case row."""
    try:
        from app.repositories.db import SessionLocal
        from app.models.schema import CaseModel
        with SessionLocal() as session:
            case = session.get(CaseModel, case_id)
            if case:
                case.eml_sha256 = sha256
                case.eml_storage_path = storage_path
                session.commit()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not patch EML fields on case %s: %s", case_id, exc)


@router.get("/{investigation_id}", summary="Get investigation summary")
def get_investigation(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
):
    """
    Return a tenant-scoped investigation summary enriched with email metadata.

    RBAC:
        - admin: any case within their tenant
        - analyst/viewer: only cases they submitted

    TENANT ISOLATION: case_id + tenant_id are both required for DB lookup.
    Client-supplied case_id alone is never sufficient.
    """
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)  # API-key = treat as admin

    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)

        if tenant_id:
            case = repo.get_case(investigation_id, tenant_id=tenant_id)
        else:
            # API-key path — no tenant filter (service-to-service)
            case = repo.get_case(investigation_id)

        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")

        # Non-admin JWT users can only see their own cases within the tenant
        if tenant_id and not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

        # Enrich from persisted report
        report_model = repo.get_report(investigation_id)
        investigation_result = None
        if report_model and report_model.raw_json:
            import json as _json
            raw = report_model.raw_json
            if isinstance(raw, str):
                try:
                    raw = _json.loads(raw)
                except _json.JSONDecodeError:
                    raw = {}
            investigation_result = raw.get("investigation_result", {})

        # Extract email metadata from persisted InvestigationResult
        geolocation = []
        content_analysis = None
        attack_hypotheses = []
        risk_reasons = []
        tools_used = []
        missing_evidence = []
        stop_reason = None
        iteration_count = 0
        if investigation_result:
            geolocation = investigation_result.get("geolocation", [])
            content_analysis = investigation_result.get("content_analysis")
            attack_hypotheses = investigation_result.get("attack_hypotheses", [])
            risk_reasons = investigation_result.get("risk_reasons", [])
            tools_used = investigation_result.get("tools_used", [])
            missing_evidence = investigation_result.get("missing_evidence", [])
            stop_reason = investigation_result.get("stop_reason")
            iteration_count = investigation_result.get("iteration_count", 0)
        email_artifact = (investigation_result or {}).get("email_artifact") or {}

        return {
            "case_id": case.case_id,
            "tenant_id": case.tenant_id,
            "status": case.status,
            "verdict": case.verdict,
            "risk_score": case.risk_score,
            "confidence": case.confidence,
            "created_at": case.created_at.isoformat() if case.created_at else None,
            "user_id": case.user_id,
            "original_case_id": case.original_case_id,
            "eml_sha256": case.eml_sha256,
            "original_available": bool(case.eml_storage_path),
            "eml_storage_path": case.eml_storage_path if is_admin else None,
            # Enriched from InvestigationResult
            "geolocation": geolocation,
            "content_analysis": content_analysis,
            "attack_hypotheses": attack_hypotheses,
            "risk_reasons": risk_reasons,
            "tools_used": tools_used,
            "missing_evidence": missing_evidence,
            "stop_reason": stop_reason,
            "iteration_count": iteration_count,
            "subject": email_artifact.get("subject"),
            "sender": email_artifact.get("sender"),
            "recipient": (email_artifact.get("recipients") or [None])[0],
            "origin_ip": (investigation_result or {}).get("origin_ip"),
        }


@router.get("/{investigation_id}/evidence", summary="Get investigation evidence")
def get_evidence(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
):
    """
    Return all evidence items for a case, tenant-scoped.

    Each evidence item includes its raw forensic data PLUS analyst annotations
    and verification state (stored separately — raw evidence is never mutated).
    """
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)

    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)

        case = repo.get_case(investigation_id, tenant_id=tenant_id)
        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")

        if tenant_id and not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

        evidence = repo.get_evidence_by_case(investigation_id, tenant_id=tenant_id)
        if not evidence:
            return []

        # Merge annotations and verification_state into each evidence item
        result = []
        for ev in evidence:
            raw = ev.raw_json or {}
            if isinstance(raw, str):
                import json as _json
                try:
                    raw = _json.loads(raw)
                except _json.JSONDecodeError:
                    raw = {"error": "unparseable evidence record", "evidence_id": ev.evidence_id}
            result.append({
                **raw,
                "annotations": ev.annotations or [],
                "verification_state": ev.verification_state or "UNVERIFIED",
            })
        return result


@router.get("/{investigation_id}/report", summary="Get investigation forensic report")
def get_report(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
):
    """
    Deterministic forensic report built from persisted InvestigationResult + evidence.

    Per §3 of the spec:
    - "Builds a forensic report from the authoritative investigation result and
      validated evidence."
    - Groq is explicitly OPTIONAL (§16, §3): this report MUST NOT depend on
      Groq being available. The deterministic report is always returned.
    - If Groq IS configured it may add a natural-language narrative on top,
      but MUST degrade gracefully to the deterministic report per §5 P2.
    """
    import json
    from datetime import datetime, timezone

    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = _visible_case(repo, investigation_id, auth)

        evidence_records = repo.get_evidence_by_case(investigation_id, tenant_id=case.tenant_id)
        persisted_report = repo.get_report(investigation_id)

    # ------------------------------------------------------------------
    # Build the deterministic forensic report from persisted data.
    # This section has NO dependency on Groq.
    # ------------------------------------------------------------------
    evidence_items = []
    for ev in evidence_records:
        raw = ev.raw_json
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                raw = {"error": "unparseable evidence record", "evidence_id": ev.evidence_id}
        evidence_items.append(raw)

    # Group evidence by type for structured presentation
    facts = [e for e in evidence_items if e.get("type") == "FACT"]
    heuristics = [e for e in evidence_items if e.get("type") == "HEURISTIC"]
    ml_signals = [e for e in evidence_items if e.get("type") == "ML_SIGNAL"]
    threat_intel = [e for e in evidence_items if e.get("type") in ("THREAT_INTEL", "THREAT_INTELLIGENCE")]
    historical = [e for e in evidence_items if e.get("type") == "HISTORICAL"]

    # Deterministic verdict narrative
    verdict = case.verdict or "UNKNOWN"
    risk_score = case.risk_score or 0.0
    confidence = case.confidence or 0.0

    if verdict == "BENIGN":
        deterministic_summary = (
            f"Email assessed as BENIGN with risk score {risk_score:.1f} "
            f"and confidence {confidence:.2f}. "
            f"No significant threat indicators were found."
        )
    elif verdict in ("MALICIOUS", "SUSPICIOUS"):
        deterministic_summary = (
            f"Email assessed as {verdict} with risk score {risk_score:.1f} "
            f"and confidence {confidence:.2f}. "
            f"Threat indicators identified across {len(evidence_items)} evidence items: "
            f"{len(heuristics)} heuristic findings, {len(ml_signals)} ML signals, "
            f"{len(threat_intel)} threat intelligence signals."
        )
    else:  # INCONCLUSIVE
        deterministic_summary = (
            f"Investigation returned INCONCLUSIVE with risk score {risk_score:.1f} "
            f"and confidence {confidence:.2f}. "
            f"Insufficient evidence was collected to reach a definitive verdict. "
            f"Analyst review recommended."
        )

    saved_result = _report_payload(persisted_report).get("investigation_result") or {}
    report = {
        "report_type": "FORENSIC_INVESTIGATION_REPORT",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0",

        # §23 fields preserved
        "case_summary": {
            "investigation_id": investigation_id,
            "verdict": verdict,
            "risk_score": risk_score,
            "confidence": confidence,
            "status": case.status,
            "created_at": case.created_at.isoformat() if case.created_at else None,
            "eml_sha256": case.eml_sha256,
            "original_available": bool(case.eml_storage_path),
        },
        "email_artifact": saved_result.get("email_artifact"),
        "origin_ip": saved_result.get("origin_ip"),
        "origin_basis": saved_result.get("origin_basis"),
        "geolocation": _map_geolocation(saved_result.get("geolocation", [])),
        "relay_lookup_available": (
            settings.GEOLOCATION_EXTERNAL_ENABLED
            and not isinstance(auth, str) and auth.can_create() and case.user_id == auth.id
            and bool(_missing_relay_locations(saved_result.get("geolocation", []), saved_result.get("origin_ip")))
        ),
        "content_analysis": saved_result.get("content_analysis"),
        "audit_chain_last_hash": saved_result.get("audit_chain_last_hash"),
        "risk_reasons": saved_result.get("risk_reasons", []),
        "attack_hypotheses": saved_result.get("attack_hypotheses", []),
        "tools_used": saved_result.get("tools_used", []),
        "tools_failed": saved_result.get("tools_failed", []),
        "missing_evidence": saved_result.get("missing_evidence", []),

        # Full evidence list with types/sources (§38 requirement)
        "evidence_summary": {
            "total_evidence_items": len(evidence_items),
            "facts_count": len(facts),
            "heuristics_count": len(heuristics),
            "ml_signals_count": len(ml_signals),
            "threat_intelligence_count": len(threat_intel),
            "historical_matches_count": len(historical),
        },
        "evidence_by_type": {
            "facts": facts,
            "heuristics": heuristics,
            "ml_signals": ml_signals,
            "threat_intelligence": threat_intel,
            "historical_matches": historical,
        },

        # Deterministic narrative — always present regardless of Groq
        "deterministic_summary": deterministic_summary,

        # Groq augmentation (optional — degrade gracefully per §5 P2)
        "groq_narrative": None,
        "groq_status": "NOT_ATTEMPTED",
    }

    if settings.REASONING_ENABLED and settings.GROQ_API_KEY:
        report["groq_status"] = "GROQ_AVAILABLE_NOT_INVOKED"
    else:
        report["groq_status"] = "GROQ_UNAVAILABLE"
        report["groq_narrative"] = deterministic_summary

    return report

@router.post(
    "/{investigation_id}/reinvestigate",
    summary="Re-investigate a case",
    description=(
        "Runs a fresh investigation for the same email. "
        "The original investigation is NOT mutated — this creates a new case with "
        "a lineage reference to the original. "
        "Upload the same (or updated) .eml file along with the original case ID."
    ),
    tags=["Investigations"],
)
async def reinvestigate(
    investigation_id: str,
    file: UploadFile = File(..., description="Raw .eml file to re-investigate"),
    auth=Depends(require_case_writer),
):
    from app.repositories.db import SessionLocal

    if settings.DEMO_MODE:
        raise HTTPException(404, "Reinvestigation is unavailable in demo mode")

    def verify_original():
        with SessionLocal() as session:
            _visible_case(HistoricalRepository(session), investigation_id, auth)

    started_at = time.perf_counter()
    await run_in_threadpool(verify_original)
    content = await read_email_upload(file)
    stage, result = await _run_investigation(content, auth, started_at, original_case_id=investigation_id)
    await _persist_run(stage, result, auth)
    return {
        "new_investigation_id": result.investigation_id,
        "original_investigation_id": investigation_id,
        "verdict": result.verdict.value,
        "risk_score": result.risk_score,
        "confidence": result.confidence,
        "status": result.status.value,
        "stop_reason": result.stop_reason.value if result.stop_reason else None,
    }


@router.get("/{investigation_id}/timeline", summary="Get investigation timeline")
def get_timeline(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
    limit: int = Query(100, ge=1, le=500),
):
    """
    Return timeline events derived from audit records and evidence timestamps.

    Each audit record becomes a timeline event. Evidence items with notable
    types (ML_SIGNAL, THREAT_INTEL, HEURISTIC) create additional events.
    Events are ordered chronologically (oldest first).
    """
    import json as _json
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)
    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = repo.get_case(investigation_id, tenant_id=tenant_id)
        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")
        if tenant_id and not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

        audit_records = repo.get_audit_records_by_case(investigation_id)
        evidence_items = repo.get_evidence_by_case(investigation_id, tenant_id=tenant_id)

    events = []

    # 1. Derive events from audit records (investigation pipeline steps)
    for rec in audit_records:
        raw = rec.raw_json or {}
        if isinstance(raw, str):
            try:
                raw = _json.loads(raw)
            except _json.JSONDecodeError:
                raw = {}
        events.append({
            "event_id": rec.hash_self[:16],
            "event_type": "AUDIT",
            "timestamp": rec.timestamp.isoformat() if rec.timestamp else None,
            "summary": " · ".join(str(value) for value in (
                raw.get("action") or raw.get("event_type") or f"Investigation step {rec.step}",
                raw.get("tool"), raw.get("reason_code"), raw.get("stop_reason"),
            ) if value),
            "severity": "INFO",
            "source": "AUDIT_CHAIN",
            "evidence_hash": rec.hash_self,
            "associated_entity_id": None,
            "mitre_technique": None,
        })

    # 2. Add notable evidence events (ML signals, threat intel, heuristics)
    NOTABLE_TYPES = {"ML_SIGNAL", "THREAT_INTEL", "THREAT_INTELLIGENCE", "HEURISTIC"}
    for ev in evidence_items:
        raw = ev.raw_json or {}
        if isinstance(raw, str):
            try:
                raw = _json.loads(raw)
            except _json.JSONDecodeError:
                raw = {}
        ev_type = ev.evidence_type or raw.get("type", "")
        if ev_type.upper() not in NOTABLE_TYPES:
            continue

        severity = "HIGH" if ev_type.upper() in ("THREAT_INTEL", "THREAT_INTELLIGENCE") else "MEDIUM"
        label = raw.get("key", ev.key or ev_type)
        value_str = str(raw.get("value", {}))
        if len(value_str) > 120:
            value_str = value_str[:120] + "..."

        events.append({
            "event_id": ev.evidence_id[:16],
            "event_type": ev_type.upper(),
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
            "summary": f"{label}: {value_str}",
            "severity": severity,
            "source": "EVIDENCE",
            "evidence_hash": ev.evidence_id,
            "associated_entity_id": raw.get("related_entity"),
            "mitre_technique": raw.get("mitre_technique"),
        })

    # 3. Sort by timestamp
    events.sort(key=lambda e: e["timestamp"] or "")
    return {"events": events[:limit], "total": len(events)}


@router.get("/{investigation_id}/graph", summary="Get investigation entity-relationship graph")
def get_graph(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
    max_depth: int = Query(2, ge=1, le=5),
    center_node_id: Optional[str] = None,
):
    """
    Build and return the entity-relationship graph for an investigation.

    Nodes: unique forensic entities (IPs, Domains, URLs, Emails, Attachments).
    Edges: relationships between entities derived from evidence and indicators.
    Graph is constructed server-side from evidence data (GraphService).
    """
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository
    from app.services.graph import build_graph as _build_graph
    from sqlalchemy import select as _select
    from app.models.schema import IndicatorModel

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)
    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = repo.get_case(investigation_id, tenant_id=tenant_id)
        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")
        if tenant_id and not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

        evidence_items = repo.get_evidence_by_case(investigation_id, tenant_id=tenant_id)
        indicators = list(
            db.execute(
                _select(IndicatorModel).where(IndicatorModel.case_id == investigation_id)
            ).scalars().all()
        )

    nodes, edges = _build_graph(investigation_id, evidence_items, indicators, max_depth=max_depth, center_node_id=center_node_id)
    return {"nodes": nodes, "edges": edges}


@router.get("/{investigation_id}/graph/expand/{node_id}", summary="Expand a graph node")
def expand_graph_node(
    investigation_id: str,
    node_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
):
    """
    Return nodes and edges adjacent to the specified node that can be added to
    an existing graph view.
    """
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository
    from app.services.graph import expand_node as _expand_node
    from sqlalchemy import select as _select
    from app.models.schema import IndicatorModel

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)
    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = repo.get_case(investigation_id, tenant_id=tenant_id)
        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")
        if tenant_id and not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

        evidence_items = repo.get_evidence_by_case(investigation_id, tenant_id=tenant_id)
        indicators = list(
            db.execute(
                _select(IndicatorModel).where(IndicatorModel.case_id == investigation_id)
            ).scalars().all()
        )

    nodes, edges = _expand_node(node_id, investigation_id, evidence_items, indicators)
    return {"nodes": nodes, "edges": edges}


@router.get("/{investigation_id}/related", summary="Get related cases sharing indicators")
def get_related_cases(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
    limit: int = Query(10, ge=1, le=100),
):
    """
    Return cases in the same tenant that share at least one indicator with this case.
    Ordered by similarity score descending.
    """
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)
    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    if not tenant_id:
        return {"related_cases": []}

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = repo.get_case(investigation_id, tenant_id=tenant_id)
        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")
        if not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

        related = repo.find_related_cases(investigation_id, tenant_id, limit=limit, user_id=None if is_admin else user_id)

    return {"related_cases": related}


@router.get("/{investigation_id}/email-entity", summary="Get email entity metadata")
def get_email_entity(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
):
    """
    Return email metadata (sender, recipient, subject, headers, body preview)
    extracted from the stored InvestigationResult.
    """
    import json as _json
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)
    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = repo.get_case(investigation_id, tenant_id=tenant_id)
        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")
        if tenant_id and not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

        report_model = repo.get_report(investigation_id)

    if not report_model or not report_model.raw_json:
        raise HTTPException(status_code=404, detail="Email entity data not available")

    raw = report_model.raw_json
    if isinstance(raw, str):
        try:
            raw = _json.loads(raw)
        except _json.JSONDecodeError:
            raise HTTPException(status_code=404, detail="Email entity data not parseable")

    inv_result = raw.get("investigation_result", {})
    email_artifact = inv_result.get("email_artifact") or {}
    content_analysis = inv_result.get("content_analysis", {})

    return {
        "email_id": investigation_id,
        "message_id": email_artifact.get("message_id"),
        "sender": email_artifact.get("sender") or email_artifact.get("from_address"),
        "recipients": email_artifact.get("recipients", []) or [email_artifact.get("to_address")],
        "reply_to": email_artifact.get("reply_to"),
        "subject": email_artifact.get("subject"),
        "date": email_artifact.get("date") or email_artifact.get("sent_at"),
        "body_preview": (
            (email_artifact.get("body_text", "") or "")[:500]
            if email_artifact.get("body_text")
            else None
        ),
        "has_html": bool(email_artifact.get("body_html")),
        "attachments": email_artifact.get("attachments", []),
        "auth_results": email_artifact.get("auth_results", {}),
        "routing_hops": email_artifact.get("routing_hops", []),
        "spf_pass": content_analysis.get("spf_pass") if content_analysis else None,
        "dkim_pass": content_analysis.get("dkim_pass") if content_analysis else None,
        "dmarc_pass": content_analysis.get("dmarc_pass") if content_analysis else None,
        "is_reply": email_artifact.get("is_reply"),
        "eml_sha256": case.eml_sha256,
    }


@router.get("/{investigation_id}/geolocation", summary="Get geographic activity hops")
def get_geolocation(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
):
    """
    Return geolocation data for all IP hops identified during investigation.
    Derived from the stored InvestigationResult geolocation field.
    """
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)
    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = repo.get_case(investigation_id, tenant_id=tenant_id)
        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")
        if tenant_id and not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

        report_model = repo.get_report(investigation_id)

    result = _report_payload(report_model).get("investigation_result") or {}
    return {"hops": _map_geolocation(result.get("geolocation", []))}


def _map_geolocation(geolocation: list[dict]) -> list[dict]:
    """Expose a map point with explicit accuracy when only a country is known."""
    _CENTROIDS: dict = {
        "US": (-98.5, 39.5), "GB": (-1.0, 52.0), "DE": (10.0, 51.0), "FR": (2.5, 46.5),
        "RU": (60.0, 60.0), "CN": (104.0, 35.0), "IN": (78.9, 20.6), "JP": (138.0, 36.0),
        "AU": (133.0, -25.0), "BR": (-52.0, -10.0), "CA": (-96.0, 56.0), "SG": (103.8, 1.4),
        "HK": (114.2, 22.3), "NL": (5.3, 52.1), "UA": (31.0, 49.0), "RO": (24.9, 45.9),
        "PL": (19.0, 52.0), "TR": (35.0, 39.0), "KR": (127.0, 36.0), "ID": (120.0, -5.0),
        "VN": (108.0, 14.0), "MY": (109.5, 4.2), "TH": (100.5, 15.0), "PK": (69.3, 30.0),
        "BD": (90.4, 23.7), "NG": (8.0, 10.0), "ZA": (25.0, -29.0), "KE": (37.9, -0.02),
        "EG": (30.0, 26.8), "IL": (34.9, 31.5), "SA": (45.0, 23.9), "IR": (53.0, 32.4),
        "SE": (18.6, 62.0), "NO": (10.0, 62.0), "DK": (10.0, 56.0), "FI": (26.0, 64.0),
        "CH": (8.2, 46.8), "AT": (13.2, 47.5), "BE": (4.5, 50.5), "PT": (-8.2, 39.5),
        "ES": (-3.7, 40.4), "IT": (12.5, 42.5), "PH": (122.0, 12.0), "NZ": (174.0, -41.0),
        "MX": (-102.0, 23.6), "AR": (-64.0, -34.0), "CL": (-71.0, -30.0), "CO": (-74.3, 4.6),
        "BY": (28.0, 53.0), "CZ": (15.5, 49.8), "HU": (19.5, 47.2), "RS": (21.0, 44.0),
    }

    enriched = []
    for hop in geolocation:
        hop_dict = dict(hop)
        cc = (hop_dict.get("country_code") or "").upper()
        lat = hop_dict.get("latitude") if hop_dict.get("latitude") is not None else hop_dict.get("lat")
        lng = hop_dict.get("longitude") if hop_dict.get("longitude") is not None else hop_dict.get("lng")
        if (isinstance(lat, (int, float)) and isinstance(lng, (int, float))
                and -90 <= lat <= 90 and -180 <= lng <= 180):
            hop_dict.update(lat=lat, lng=lng, map_precision="provider_estimate")
        elif cc in _CENTROIDS:
            lng, lat = _CENTROIDS[cc]
            hop_dict.update(lat=lat, lng=lng, map_precision="country_center")
        else:
            hop_dict.update(lat=None, lng=None, map_precision=None)
        enriched.append(hop_dict)

    return enriched


def _missing_relay_locations(hops: list[dict], origin_ip: str | None) -> list[str]:
    candidates = set()
    for hop in _map_geolocation(hops):
        ip = hop.get("ip")
        if not ip or "%" in ip or hop["map_precision"] == "provider_estimate":
            continue
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address.is_global and not address.is_multicast:
            candidates.add(str(address))
    return sorted(candidates, key=lambda ip: (ip != origin_ip, ip))[:4]


class RelayLookupRequest(BaseModel):
    share_public_relay_ips: Literal[True]


@router.post("/{investigation_id}/geolocation", summary="Locate public sending relays with consent")
async def locate_relays(investigation_id: str, body: RelayLookupRequest, request: Request, auth=Depends(require_case_writer)):
    if isinstance(auth, str):
        raise HTTPException(403, "Sign in to locate public relay IPs")
    if not settings.GEOLOCATION_EXTERNAL_ENABLED:
        raise HTTPException(503, "External geolocation is disabled")
    check_rate_limit(request, scope="relay-geolocation", principal=auth.id)
    from app.models.schema import ReportModel
    from app.repositories.db import SessionLocal
    from app.services.intelligence.geoip import get_geolocation_manager

    def read_candidates():
        with SessionLocal() as db:
            repo = HistoricalRepository(db)
            case = _visible_case(repo, investigation_id, auth)
            if case.user_id != auth.id:
                raise HTTPException(403, "Only the case owner can authorize relay lookups")
            result = _report_payload(repo.get_report(investigation_id)).get("investigation_result") or {}
            return _missing_relay_locations(result.get("geolocation", []), result.get("origin_ip"))

    candidates = await run_in_threadpool(read_candidates)
    manager = get_geolocation_manager()
    locations = await asyncio.gather(*(manager.lookup(ip, max_external_calls=3) for ip in candidates))
    found = {location.ip: location for location in locations if location.success}

    def save_locations():
        with SessionLocal() as db:
            case = _visible_case(HistoricalRepository(db), investigation_id, auth)
            if case.user_id != auth.id:
                raise HTTPException(403, "Only the case owner can authorize relay lookups")
            report = db.scalar(select(ReportModel).where(ReportModel.case_id == case.case_id).with_for_update())
            if report is None or not found:
                return 0
            raw = _report_payload(report)
            result = dict(raw.get("investigation_result") or {})
            observed_at = utcnow().isoformat()
            updated = []
            matched = 0
            for hop in result.get("geolocation", []):
                location = found.get(hop.get("ip"))
                if location is None:
                    updated.append(hop)
                    continue
                matched += 1
                fields = location.model_dump(include={
                    "latitude", "longitude", "country", "country_code", "region", "city", "asn", "source", "provider", "success",
                }, exclude_none=True)
                observations = list(hop.get("provider_observations") or [])
                if not any(item.get("provider") == location.provider for item in observations):
                    observations.append({"provider": location.provider, "success": True, "timestamp": observed_at})
                updated.append({**hop, **fields, "unavailable_reason": None, "provider_observations": observations})
            result["geolocation"] = updated
            report.raw_json = {**raw, "investigation_result": result}
            db.commit()
            return matched

    return {"attempted": len(candidates), "located_hops": await run_in_threadpool(save_locations)}


@router.get("/{investigation_id}/artifact", summary="Download original .eml artifact")
async def get_artifact(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
):
    """
    Return a signed/temporary download URL for the original .eml file stored
    in Supabase Storage. Returns 404 if no EML was stored.

    Security: URL is derived from the server-side storage path. Clients cannot
    construct or guess storage paths.
    """
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    is_admin = isinstance(auth, str)
    if not isinstance(auth, str):
        tenant_id = auth.tenant_id
        user_id = auth.id
        is_admin = auth.can_read_all()

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = repo.get_case(investigation_id, tenant_id=tenant_id)
        if not case:
            raise HTTPException(status_code=404, detail="Investigation not found")
        if tenant_id and not is_admin and case.user_id != user_id:
            raise HTTPException(status_code=404, detail="Investigation not found")

    if not case.eml_storage_path:
        raise HTTPException(status_code=404, detail="No EML artifact stored for this investigation")

    # Try to get a signed URL from Supabase Storage
    try:
        from app.integrations.eml_storage import eml_storage
        if eml_storage.enabled:
            download_url = await eml_storage.get_download_url(investigation_id)
            if download_url:
                return {
                    "download_url": download_url,
                    "eml_sha256": case.eml_sha256,
                    "storage_path": case.eml_storage_path if is_admin else None,
                    "expires_in_seconds": 3600,
                }
    except Exception as exc:
        logger.warning("EML download URL generation failed for %s: %s", investigation_id, exc)

    raise HTTPException(status_code=503, detail="EML storage service unavailable")


# ---------------------------------------------------------------------------
# On-Demand Reasoning (Advisory Intelligence Layer)
# ---------------------------------------------------------------------------

# Module-level singleton — preserves in-memory cache across requests
from app.services.reasoning.service import ReasoningService as _ReasoningServiceClass

_reasoning_service = _ReasoningServiceClass()


async def _demo_reasoning(investigation_id: str, request: Request, app_settings) -> dict:
    """Demo mode reasoning — builds snapshot from request body, no DB required.

    The frontend sends a lightweight context object containing the fields
    already present in the InvestigationResult (risk_score, confidence,
    verdict, risk_reasons, analysis_layers, tools_used).
    """
    import json, time as _time, uuid
    from app.contracts.reasoning import (
        BudgetStatus, ReasoningEvidenceSnapshot, ReasoningFinding,
        ReasoningHypothesis, UntrustedContentItem, ReasoningUnavailable,
    )
    from app.contracts.investigation import InvestigationLevel

    # --- Parse optional body ---
    ctx: dict = {}
    try:
        body_bytes = await request.body()
        if body_bytes:
            ctx = json.loads(body_bytes)
    except Exception:
        pass

    risk_score: float = float(ctx.get("risk_score", 50.0))
    confidence: float = float(ctx.get("confidence", 0.5))
    verdict: str = str(ctx.get("verdict", "INCONCLUSIVE"))
    risk_reasons: list = ctx.get("risk_reasons", [])
    tools_used: list = ctx.get("tools_used", [])
    analysis_layers: list = ctx.get("analysis_layers", [])
    hypothesis: str = ctx.get("investigation_hypothesis", "")
    user_query: str | None = ctx.get("user_query")

    # --- Build typed key_findings from risk_reasons + layer findings ---

    key_findings: list[ReasoningFinding] = []
    for i, reason in enumerate(risk_reasons[:20]):
        key_findings.append(ReasoningFinding(
            evidence_id=f"DEMO-RSN-{i:03d}",
            type="HEURISTIC",
            category="AUTHENTICATION",
            key=f"risk_reason_{i}",
            value=reason,
            source="deterministic_pipeline",
            confidence=0.85,
        ))

    for layer in analysis_layers[:5]:
        for j, finding in enumerate(layer.get("findings", [])[:3]):
            key_findings.append(ReasoningFinding(
                evidence_id=f"DEMO-LYR-{layer.get('layer_id', 'x')}-{j}",
                type="HEURISTIC",
                category=layer.get("layer_id", "HEADER").upper(),
                key=f"{layer.get('layer_id', 'layer')}_finding",
                value=finding,
                source=layer.get("layer_name", "Analysis Layer"),
                confidence=float(layer.get("confidence", 0.8)),
            ))

    # --- Hypothesis as an untrusted content item (treated as data) ---
    untrusted: list[UntrustedContentItem] = []
    if hypothesis:
        untrusted.append(UntrustedContentItem(
            evidence_id="DEMO-HYP-001",
            content_type="investigation_hypothesis",
            text=hypothesis[:500],
        ))

    # --- Minimal hypotheses from attack patterns in risk reasons ---
    hypotheses: list[ReasoningHypothesis] = []
    if verdict in ("MALICIOUS", "SUSPICIOUS"):
        hypotheses.append(ReasoningHypothesis(
            hypothesis_type="credential_phishing",
            score=min(1.0, risk_score / 100.0),
            status="SUPPORTED" if verdict == "MALICIOUS" else "UNCERTAIN",
            reasons=risk_reasons[:5],
            supporting_evidence_ids=[f"DEMO-RSN-{i:03d}" for i in range(min(3, len(risk_reasons)))],
            contradicting_evidence_ids=[],
        ))

    snapshot = ReasoningEvidenceSnapshot(
        case_id=investigation_id,
        investigation_id=investigation_id,
        investigation_level=InvestigationLevel.L2_DEEP.value,
        current_risk=risk_score,
        current_confidence=confidence,
        key_findings=key_findings[:50],
        current_hypotheses=hypotheses,
        missing_evidence=[],
        completed_tools=tools_used[:15],
        failed_tools=[],
        budget_status=BudgetStatus.AVAILABLE,
        supporting_evidence=[f"DEMO-RSN-{i:03d}" for i in range(min(3, len(risk_reasons)))],
        contradictory_evidence=[],
        historical_context=f"Demo mode investigation. Verdict: {verdict}. Risk: {risk_score:.1f}/100.",
        untrusted_content=untrusted,
        user_query=user_query,
    )

    correlation_id = str(uuid.uuid4())
    _start = _time.monotonic()

    result = await _reasoning_service.reason(snapshot)

    _latency_ms = int((_time.monotonic() - _start) * 1000)

    if isinstance(result, ReasoningUnavailable):
        return {
            "investigation_id": investigation_id,
            "reasoning_status": "unavailable",
            "reason": result.reason,
            "category": result.category.value,
            "correlation_id": correlation_id,
        }

    artifact = _reasoning_service.build_artifact(result, snapshot.compute_hash())
    return {
        "investigation_id": investigation_id,
        "reasoning_status": "available",
        "reasoning_result": result.model_dump(mode="json"),
        "artifact": {
            "source_type": artifact.source_type,
            "model": artifact.model,
            "prompt_version": artifact.prompt_version,
            "snapshot_hash": artifact.snapshot_hash[:32],
            "timestamp": artifact.timestamp.isoformat(),
            "validation_status": artifact.validation_status,
        },
    }



class ReasoningQuestion(BaseModel):
    user_query: str | None = Field(default=None, max_length=1000)


@router.post(
    "/{investigation_id}/reason",
    summary="Request reasoning analysis for an investigation",
    description=(
        "Triggers a bounded LLM reasoning call for the specified investigation. "
        "The server constructs the evidence snapshot from persisted data — "
        "clients cannot submit arbitrary snapshot data, system prompts, or "
        "influence risk/confidence/verdict. Returns validated reasoning "
        "result or explicit unavailable status."
    ),
    tags=["Reasoning"],
)
async def request_reasoning(
    investigation_id: str,
    request: Request,
    auth=Depends(verify_api_key_or_jwt),
):
    """On-demand reasoning analysis endpoint.

    Auth: accepts X-API-Key (service) OR Bearer JWT (user).
    RBAC: JWT users can only reason about their own cases (or admin).

    The snapshot is constructed SERVER-SIDE from persisted evidence.
    The client cannot:
        - Submit arbitrary evidence snapshot
        - Submit or modify the system prompt
        - Set risk, confidence, or verdict
        - Execute tools through the reasoning layer
    """
    import json
    from app.core.config import settings as app_settings

    # --- Check if reasoning is enabled ---
    if not app_settings.REASONING_ENABLED:
        return {
            "investigation_id": investigation_id,
            "reasoning_status": "unavailable",
            "reason": "Reasoning layer is disabled",
            "category": "REASONING_DISABLED",
        }

    # ----------------------------------------------------------------
    # DEMO MODE FAST PATH — build snapshot from request body, skip DB
    # ----------------------------------------------------------------
    if app_settings.DEMO_MODE:
        return await _demo_reasoning(investigation_id, request, app_settings)

    # --- Load the investigation from DB ---
    from app.repositories.db import SessionLocal
    from app.repositories.historical_repository import HistoricalRepository

    with SessionLocal() as db:
        repo = HistoricalRepository(db)
        case = _visible_case(repo, investigation_id, auth)

        # Load evidence
        evidence_records = repo.get_evidence_by_case(investigation_id, tenant_id=case.tenant_id)

        # Load full InvestigationResult from ReportModel for rich state
        report_model = repo.get_report(investigation_id)

    # --- Build evidence store from persisted records ---
    from app.contracts.evidence import EvidenceItem, EvidenceType

    evidence_store: dict[str, EvidenceItem] = {}
    for ev in evidence_records:
        raw = ev.raw_json
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                continue
        try:
            item = EvidenceItem.model_validate(raw)
            evidence_store[item.evidence_id] = item
        except Exception:
            continue

    # --- Reconstruct InvestigationState from persisted InvestigationResult ---
    from app.contracts.investigation import (
        AttackHypothesis,
        InvestigationBudget,
        InvestigationLevel,
        InvestigationState,
    )

    # Try to load the full result for rich context
    persisted_result = None
    if report_model and report_model.raw_json:
        raw_report = report_model.raw_json
        if isinstance(raw_report, str):
            try:
                raw_report = json.loads(raw_report)
            except json.JSONDecodeError:
                raw_report = {}
        if isinstance(raw_report, dict) and "investigation_result" in raw_report:
            try:
                from app.contracts.result import InvestigationResult as _IR
                persisted_result = _IR.model_validate(raw_report["investigation_result"])
            except Exception:
                pass

    # Build evidence ID lists grouped by type
    observed_facts = [eid for eid, e in evidence_store.items() if e.type == EvidenceType.FACT]
    heuristic_findings = [eid for eid, e in evidence_store.items() if e.type == EvidenceType.HEURISTIC]
    ml_signals = [eid for eid, e in evidence_store.items() if e.type == EvidenceType.ML_SIGNAL]
    threat_intelligence = [eid for eid, e in evidence_store.items() if e.type == EvidenceType.THREAT_INTEL]
    historical_matches = [eid for eid, e in evidence_store.items() if e.type == EvidenceType.HISTORICAL]

    if persisted_result:
        # Use real budget and investigation context from the persisted result
        budget = persisted_result.budget
        budget_remaining = persisted_result.budget_remaining
        level = persisted_result.investigation_level_reached
        hypotheses = persisted_result.attack_hypotheses
        tools_used = persisted_result.tools_used
        tools_failed = persisted_result.tools_failed
        missing_evidence = persisted_result.missing_evidence
    else:
        # Fallback: minimal context
        budget = InvestigationBudget(
            max_latency_ms=4000, max_tool_calls=8,
            max_external_calls=4, max_llm_tokens=4000,
        )
        budget_remaining = budget
        level = InvestigationLevel.L2_DEEP
        hypotheses = []
        tools_used = []
        tools_failed = []
        missing_evidence = []

    state = InvestigationState(
        case_id=investigation_id,
        observed_facts=observed_facts,
        heuristic_findings=heuristic_findings,
        ml_signals=ml_signals,
        threat_intelligence=threat_intelligence,
        historical_matches=historical_matches,
        current_risk=case.risk_score or 0.0,
        current_confidence=case.confidence or 0.0,
        investigation_level=level,
        budget=budget,
        budget_remaining=budget_remaining,
        attack_hypotheses=hypotheses,
        tools_used=tools_used,
        tools_failed=tools_failed,
        missing_evidence=missing_evidence,
    )

    # --- Build snapshot (server-side, allowlist) ---
    from app.services.reasoning.snapshot_builder import build_reasoning_snapshot

    snapshot = build_reasoning_snapshot(state, evidence_store)

    body = await request.body()
    if body:
        try:
            question = ReasoningQuestion.model_validate_json(body)
        except ValidationError:
            raise HTTPException(422, "Enter a question of up to 1000 characters") from None
        snapshot = snapshot.model_copy(update={"user_query": question.user_query})

    snapshot_hash = snapshot.compute_hash()


    from app.contracts.reasoning import ReasoningUnavailable
    from app.services.reasoning.prompts import PROMPT_VERSION

    audit_fields = {
        "snapshot_hash": snapshot_hash,
        "model": app_settings.GROQ_REASONING_MODEL,
        "prompt_version": PROMPT_VERSION,
    }
    await run_in_threadpool(_append_reasoning_audit, investigation_id, "attempt", audit_fields)
    started_at = time.monotonic()
    result = await _reasoning_service.reason(snapshot)
    latency_ms = int((time.monotonic() - started_at) * 1000)

    if isinstance(result, ReasoningUnavailable):
        await run_in_threadpool(_append_reasoning_audit, investigation_id, "failure", {
            "failure_category": result.category.value,
            "reason": result.reason,
            "model": app_settings.GROQ_REASONING_MODEL,
            "latency_ms": latency_ms,
        })
        return {
            "investigation_id": investigation_id,
            "reasoning_status": "unavailable",
            "reason": result.reason,
            "category": result.category.value,
            "correlation_id": result.request_correlation_id,
        }

    artifact = _reasoning_service.build_artifact(result, snapshot_hash)
    await run_in_threadpool(_append_reasoning_audit, investigation_id, "success", {
        **audit_fields,
        "latency_ms": latency_ms,
    })

    artifact_response = {
        "source_type": artifact.source_type,
        "model": artifact.model,
        "prompt_version": artifact.prompt_version,
        "snapshot_hash": artifact.snapshot_hash[:32],
        "timestamp": artifact.timestamp.isoformat(),
        "validation_status": artifact.validation_status,
    }

    return {
        "investigation_id": investigation_id,
        "reasoning_status": "available",
        "reasoning_result": result.model_dump(mode="json"),
        "artifact": artifact_response,
    }


def _append_reasoning_audit(case_id: str, event: str, fields: dict) -> None:
    from app.contracts.audit import AuditRecord
    from app.models.schema import AuditRecordModel, CaseModel
    from app.repositories.db import SessionLocal
    from app.services.investigation.audit_logger import AuditLogger

    with SessionLocal.begin() as session:
        if session.get_bind().dialect.name == "sqlite":
            session.execute(text("BEGIN IMMEDIATE"))
        if session.get(CaseModel, case_id, with_for_update=True) is None:
            raise HTTPException(404, "Investigation not found")
        previous = session.scalar(
            select(AuditRecordModel).where(AuditRecordModel.case_id == case_id)
            .order_by(AuditRecordModel.step.desc()).limit(1)
        )
        tail = AuditRecord.model_validate(previous.raw_json) if previous else None
        audit = AuditLogger(case_id, previous=tail)
        if event == "attempt":
            record = audit.log_reasoning_attempt(**fields)
        elif event == "success":
            record = audit.log_reasoning_success(**fields)
        else:
            record = audit.log_reasoning_failure(**fields)
        session.add(AuditRecordModel(
            hash_self=record.hash_self, hash_prev=record.hash_prev, case_id=record.case_id, step=record.step,
            raw_json=record.model_dump(mode="json"), timestamp=record.timestamp,
        ))
