"""Run local Gmail checks and optionally review standardized evidence with Groq."""

import base64
import ipaddress
import time

import httpx
from starlette.concurrency import run_in_threadpool

from app.services.evidence.normalizer import EvidenceNormalizer
from app.services.intelligence.geoip import LocalGeoIPProvider, get_geoip_adapter
from app.services.ingestion.parser import EmailParser
from app.services.investigation.decision_engine import InvestigationDecisionEngine
from app.services.investigation.result_factory import to_investigation_result
from app.services.gmail_verdict import MODEL, RISKY, groq_available, groq_verdict

MAX_BYTES = 10_000_000
LOCAL_TOOLS = frozenset({"deterministic_heuristics", "header_parse", "nlp_intent_ml", "url_ml"})
CASE_TOOLS = LOCAL_TOOLS | {"relay_reconstruction", "url_canonicalizer", "attachment_hasher"}


def gmail_evidence(raw: str, size: int):
    if size > MAX_BYTES or len(raw) > 4 * ((MAX_BYTES + 2) // 3):
        raise ValueError("Message exceeds the 10 MB scan limit")
    content = base64.b64decode(raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True)
    if not content or len(content) > MAX_BYTES:
        raise ValueError("Message is empty or too large")
    parsed = EmailParser(storage_dir=None).parse(content, trust_auth_headers=False)
    if parsed.parsing_status == "error":
        raise ValueError("Unable to parse the email")
    return EvidenceNormalizer().normalize(parsed)


def public_relay(ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    return address.is_global and not address.is_multicast


async def investigate_gmail(raw: str, size: int, *, tenant_id: str, user_id: str):
    started = time.perf_counter()
    package = await run_in_threadpool(gmail_evidence, raw, size)
    stage = await InvestigationDecisionEngine().run_stage1(
        package, started_at=started, allowed_tools=CASE_TOOLS, tenant_id=tenant_id, history_user_id=user_id,
    )
    result = to_investigation_result(stage)
    public_hops = [hop for hop in package.received_hops if hop.sending_ip and public_relay(hop.sending_ip)]
    ingress = next((hop for hop in public_hops if (hop.receiving_hostname or "").rstrip(".").lower() == "mx.google.com"), None)
    observed = ingress or (public_hops[-1] if public_hops else None)

    # Gmail-derived addresses stay on the server. Use the configured local MaxMind data.
    provider = LocalGeoIPProvider(get_geoip_adapter())
    located = {}
    for ip in dict.fromkeys(hop.sending_ip for hop in public_hops):
        local = await provider.lookup(ip)
        located[ip] = local.model_dump(include={
            "country", "country_code", "region", "city", "asn", "latitude", "longitude", "provider", "source", "success",
        }) if local else {"source": "unavailable", "unavailable_reason": "local_geolocation_unavailable"}
    return stage, result.model_copy(update={
        "email_artifact": result.email_artifact.model_copy(update={"source": "gmail"}),
        "origin_ip": observed.sending_ip if observed else None,
        "origin_basis": "gmail_ingress" if ingress else "earliest_reported_public_relay" if observed else None,
        "geolocation": [hop.model_copy(update=located.get(hop.ip, {})) for hop in result.geolocation],
    })


async def analyze_gmail(raw: str, size: int, *, review_client: httpx.AsyncClient | None = None) -> dict:
    started = time.perf_counter()
    package = await run_in_threadpool(gmail_evidence, raw, size)

    stage = await InvestigationDecisionEngine().run_stage1(
        package, started_at=started, allowed_tools=LOCAL_TOOLS,
    )
    result = to_investigation_result(stage)
    findings: dict[str, dict] = {}
    for item in stage.all_evidence:
        key = item.key
        value = item.value
        if key in {"reply_to_domain_mismatch", "return_path_domain_mismatch"} and value is True:
            label = "Reply-to domain differs from the sender" if key.startswith("reply") else "Return-path domain differs from the sender"
            findings[key] = {"type": "sender", "source": "Header comparison", "label": label}
        elif key == "url_ml_risk" and value in ("MALICIOUS", "SUSPICIOUS"):
            findings[key] = {"type": "links", "source": "Local link model", "label": "A link resembles links used in scams"}
        elif key == "se_flag_credential_request" and value is True:
            findings[key] = {"type": "content", "source": "Message text", "label": "Message contains language asking for sign-in details or verification"}
        elif key == "intent" and value in ("PHISHING", "MALWARE") and item.confidence >= 0.8:
            findings[key] = {"type": "content", "source": "Local message model", "label": "Message resembles a phishing or malware lure"}

    local_verdict = result.verdict.value
    verdict, source = local_verdict, "local"
    local_alert = local_verdict in RISKY and len({finding["type"] for finding in findings.values()}) >= 2
    cited: list[str] = []
    if review_client is not None and groq_available():
        answer = await groq_verdict(review_client, local_verdict, result.risk_score, findings)
        source = "local_fallback"
        if answer is not None:
            if local_alert and answer.verdict not in RISKY:
                source = "local_safety"
            else:
                verdict, cited, source = answer.verdict, answer.finding_codes, "groq"
    risky = verdict in RISKY
    return {
        "verdict": verdict,
        "verdict_source": source,
        "verdict_model": MODEL if source == "groq" else None,
        "local_verdict": local_verdict,
        "status": result.status.value,
        "risk_score": result.risk_score,
        "findings": [{**value, "cited": key in cited} for key, value in findings.items()],
        "checked": result.tools_used,
        "alert": local_alert or (risky and source == "groq"),
        "recommended_action": (
            "Avoid opening links or sharing credentials. Verify the sender through their official app or site."
            if risky else "Verify unusual requests independently before sharing sensitive information or making a payment."
        ),
    }
