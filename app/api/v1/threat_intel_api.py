"""Look up an indicator against configured defensive reputation providers."""

import asyncio
import ipaddress
import logging
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.auth import verify_api_key_or_jwt
from app.contracts.ioc import IOCType
from app.contracts.provider_result import ProviderResult
from app.contracts.threat_intel import ThreatIntelVerdict
from app.core.config import settings
from app.services.intelligence.ip_intel import AbuseIPDBAdapter
from app.services.intelligence.threat_intel import VirusTotalAdapter

logger = logging.getLogger(__name__)
router = APIRouter(dependencies=[Depends(verify_api_key_or_jwt)])

HASH_TYPE = {32: IOCType.HASH_MD5, 40: IOCType.HASH_SHA1, 64: IOCType.HASH_SHA256}
PRIORITY = {
    ThreatIntelVerdict.MALICIOUS: 3, ThreatIntelVerdict.SUSPICIOUS: 2,
    ThreatIntelVerdict.CLEAN: 1, ThreatIntelVerdict.UNKNOWN: 0,
}


class IndicatorLookup(BaseModel):
    indicator: str = Field(min_length=1, max_length=2048)


class Enrichment(BaseModel):
    indicator: str
    indicator_type: Literal["URL", "DOMAIN", "IP", "HASH"]
    verdict: ThreatIntelVerdict = ThreatIntelVerdict.UNKNOWN
    confidence: float = 0.0
    risk_score: float = 0.0
    sources: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    providers: dict[str, ProviderResult | dict[str, str]] = Field(default_factory=dict)
    note: str


def classify(indicator: str) -> IOCType:
    if indicator.lower().startswith(("http://", "https://")):
        return IOCType.URL
    try:
        ipaddress.ip_address(indicator)
    except ValueError:
        pass
    else:
        return IOCType.IP
    if len(indicator) in HASH_TYPE and re.fullmatch(r"[a-fA-F0-9]+", indicator):
        return HASH_TYPE[len(indicator)]
    if len(indicator) <= 253 and re.fullmatch(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}", indicator):
        return IOCType.DOMAIN
    raise HTTPException(422, "Enter an HTTP URL, valid IP, domain or file hash")


async def enrich(indicator: str) -> Enrichment:
    indicator = indicator.strip()
    if len(indicator) > 2048:
        raise HTTPException(422, "Indicator is too long")
    kind = classify(indicator)
    response = Enrichment(
        indicator=indicator, indicator_type="HASH" if kind.name.startswith("HASH") else kind.value,
        note="Configure a reputation provider to check this indicator.",
    )
    queries = {}
    if settings.VIRUSTOTAL_API_KEY:
        virus_total = VirusTotalAdapter()
        if kind.name.startswith("HASH"):
            queries["VirusTotal"] = virus_total.lookup_hash(indicator.lower(), kind)
        else:
            lookup = {IOCType.URL: virus_total.lookup_url, IOCType.IP: virus_total.lookup_ip,
                      IOCType.DOMAIN: virus_total.lookup_domain}[kind]
            queries["VirusTotal"] = lookup(indicator)
    if settings.ABUSEIPDB_API_KEY and kind == IOCType.IP:
        queries["AbuseIPDB"] = AbuseIPDBAdapter().lookup_ip(indicator)
    if not queries:
        return response

    results = await asyncio.gather(*queries.values(), return_exceptions=True)
    for provider, result in zip(queries, results, strict=True):
        if not isinstance(result, ProviderResult):
            logger.info("Enrichment unavailable provider=%s error_type=%s", provider, type(result).__name__)
            response.providers[provider] = {"error": "PROVIDER_UNAVAILABLE"}
            continue
        response.providers[provider] = result
        response.sources.append(provider)
        verdict = result.verdict or ThreatIntelVerdict.UNKNOWN
        if PRIORITY.get(verdict, 0) > PRIORITY.get(response.verdict, 0):
            response.verdict = verdict

    if not response.sources:
        response.note = "Configured reputation providers were unavailable."
    elif response.verdict == ThreatIntelVerdict.UNKNOWN:
        response.note = "The providers returned no reputation verdict."
    else:
        response.note = "Reputation reported by the configured providers."
    return response


@router.post("/lookup", response_model=Enrichment)
async def lookup(body: IndicatorLookup) -> Enrichment:
    return await enrich(body.indicator)


@router.get("/{indicator:path}", response_model=Enrichment, deprecated=True)
async def enrich_indicator(indicator: str) -> Enrichment:
    return await enrich(indicator)
