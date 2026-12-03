"""
services/tools/handlers/url_ml.py

URL ML Handler (Level 1).
"""

from __future__ import annotations

import logging
from typing import Any, Optional

from starlette.concurrency import run_in_threadpool

from app.contracts.investigation import InvestigationState
from app.contracts.tool import ToolExecutionRequest
from app.services.evidence.models import EmailEvidencePackage
from app.services.ml.url_adapter import URLModelAdapter, URLModelUnavailableError
from app.services.ml.base import ModelFailureError
from app.contracts.evidence import EvidenceItem

logger = logging.getLogger(__name__)

async def handle(
    request: ToolExecutionRequest, 
    state: InvestigationState,
    package: Optional[EmailEvidencePackage] = None
) -> list[EvidenceItem] | dict[str, Any]:
    
    canonical_url = request.input.get("canonical_url")
    if not canonical_url:
        return {"error": "url_ml requires canonical_url in input", "status": "failed"}

    adapter = URLModelAdapter()
    
    try:
        evidence_item = await run_in_threadpool(adapter.analyze, canonical_url, state.case_id)
    except URLModelUnavailableError as e:
        return {"error": str(e), "status": "failed"}
    except ModelFailureError as e:
        logger.error("URL ML failed: %s", e)
        return {"error": str(e), "status": "failed"}
        
    return [evidence_item.model_dump(mode="json")] if evidence_item else []
