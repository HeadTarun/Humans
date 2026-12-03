from fastapi import APIRouter, Depends, Request
from app.api.jwt_auth import require_role
from app.core.config import settings
from app.api.v1 import email, gmail, investigation, reports, cases, messages, users, evidence_api, threat_intel_api

v1_router = APIRouter()
v1_router.include_router(email.router, prefix="/emails", tags=["Emails"])
v1_router.include_router(investigation.router, prefix="/investigations", tags=["Investigations"])
v1_router.include_router(messages.router, prefix="/messages", tags=["Messages"])
v1_router.include_router(reports.router, prefix="/reports", tags=["Reports"])
v1_router.include_router(cases.router, prefix="/cases", tags=["Cases"])
v1_router.include_router(users.router, prefix="/users", tags=["Users"])
v1_router.include_router(evidence_api.router, prefix="/evidence", tags=["Evidence"])
v1_router.include_router(threat_intel_api.router, prefix="/threat-intel", tags=["Threat Intelligence"])
v1_router.include_router(gmail.router, prefix="/integrations/gmail", tags=["Gmail"])


@v1_router.get("/integrations/status", tags=["Integrations"])
def integration_status(request: Request, _user=Depends(require_role("admin"))) -> dict[str, bool]:
    return {
        "Gmail": getattr(request.app.state, "gmail", None) is not None,
        "Groq reasoning": settings.REASONING_ENABLED and bool(settings.GROQ_API_KEY),
        "VirusTotal": bool(settings.VIRUSTOTAL_API_KEY),
        "AbuseIPDB": bool(settings.ABUSEIPDB_API_KEY),
        "Private email storage": bool(settings.SUPABASE_URL and settings.SUPABASE_SERVICE_KEY),
    }
