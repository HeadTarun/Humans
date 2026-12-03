"""
api/v1/evidence_api.py

Evidence annotation and verification endpoints.

Design principles:
  - Raw forensic evidence (raw_json) is NEVER modified — immutable.
  - Annotations are stored in a separate JSON column and appended-only.
  - Verification state (UNVERIFIED / VERIFIED / DISPUTED) is analyst-controlled.
  - All endpoints are tenant-scoped via JWT.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from sqlalchemy import select, text

from app.api.auth import require_case_writer, verify_api_key_or_jwt
from app.models.schema import CaseModel, EvidenceModel
from app.models.user_model import UserModel
from app.repositories.db import SessionLocal

logger = logging.getLogger(__name__)
router = APIRouter()


class AnnotateRequest(BaseModel):
    note: str = Field(..., min_length=1, max_length=2000, description="Analyst annotation text")
    author: str | None = Field(None, max_length=255, deprecated=True)


class VerifyRequest(BaseModel):
    state: str = Field(..., pattern="^(VERIFIED|DISPUTED|UNVERIFIED)$")
    author: str | None = Field(None, max_length=255, deprecated=True)


def _visible_evidence(session, evidence_id: str, auth: str | UserModel, *, lock: bool = False) -> EvidenceModel:
    query = select(EvidenceModel).join(CaseModel, CaseModel.case_id == EvidenceModel.case_id).where(
        EvidenceModel.evidence_id == evidence_id,
        EvidenceModel.tenant_id == CaseModel.tenant_id,
    )
    if not isinstance(auth, str):
        query = query.where(CaseModel.tenant_id == auth.tenant_id)
        if not auth.can_read_all():
            query = query.where(CaseModel.user_id == auth.id)
    if lock:
        query = query.with_for_update(of=EvidenceModel)
    evidence = session.scalar(query)
    if evidence is None:
        raise HTTPException(404, "Evidence not found")
    return evidence


def _serialize(evidence: EvidenceModel) -> dict:
    raw = evidence.raw_json or {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = {}
    return {
        **raw,
        "annotations": evidence.annotations or [],
        "verification_state": evidence.verification_state or "UNVERIFIED",
    }


@router.get("/{evidence_id}", summary="Get an evidence item and its annotations")
def get_evidence(evidence_id: str, auth=Depends(verify_api_key_or_jwt)):
    with SessionLocal() as session:
        return _serialize(_visible_evidence(session, evidence_id, auth))


def _update_evidence(
    evidence_id: str,
    auth: str | UserModel,
    *,
    note: str | None = None,
    state: str | None = None,
) -> dict:
    with SessionLocal.begin() as session:
        if session.get_bind().dialect.name == "sqlite":
            session.execute(text("BEGIN IMMEDIATE"))
        evidence = _visible_evidence(session, evidence_id, auth, lock=True)

        author = "service" if isinstance(auth, str) else auth.email
        if note is not None:
            evidence.annotations = [
                *(evidence.annotations or []),
                {"note": note, "author": author, "timestamp": datetime.now(timezone.utc).isoformat()},
            ]
        if state is not None:
            evidence.verification_state = state
            logger.info("Evidence verification updated evidence_id=%s state=%s author=%s", evidence_id, state, author)

        return _serialize(evidence)


@router.post("/{evidence_id}/annotate", summary="Append a note to forensic evidence")
def annotate_evidence(evidence_id: str, body: AnnotateRequest, auth=Depends(require_case_writer)):
    return _update_evidence(evidence_id, auth, note=body.note)


@router.post("/{evidence_id}/verify", summary="Update evidence verification status")
def verify_evidence(evidence_id: str, body: VerifyRequest, auth=Depends(require_case_writer)):
    return _update_evidence(evidence_id, auth, state=body.state)
