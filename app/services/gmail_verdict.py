"""Request a Gmail verdict using only standardized evidence from local checks."""

import json
import logging
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict

from app.core.config import settings

logger = logging.getLogger(__name__)
MODEL = "openai/gpt-oss-120b"
RISKY = {"SUSPICIOUS", "MALICIOUS"}


class EvidenceVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["BENIGN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"]
    finding_codes: list[str]


def groq_available() -> bool:
    return settings.REASONING_ENABLED and bool(settings.GROQ_API_KEY.strip())


async def groq_verdict(http: httpx.AsyncClient, local_verdict: str, score: float, findings: dict[str, dict]) -> EvidenceVerdict | None:
    try:
        response = await http.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": "Bearer " + settings.GROQ_API_KEY},
            timeout=10,
            json={
                "model": MODEL,
                "reasoning_effort": "low",
                "max_completion_tokens": 512,
                "temperature": 0,
                "response_format": {"type": "json_schema", "json_schema": {
                    "name": "gmail_verdict", "strict": True, "schema": EvidenceVerdict.model_json_schema(),
                }},
                "messages": [
                    {"role": "system", "content": (
                        "Review the evidence for an email scam. Assess only the supplied standardized signals. "
                        "A sender mismatch or model signal alone can be a false positive. "
                        "Use SUSPICIOUS for a credible risk and MALICIOUS only with corroboration from distinct evidence types. "
                        "Use BENIGN only when the available evidence supports a low-risk assessment. "
                        "Use INCONCLUSIVE if evidence is insufficient. Cite only supplied finding_codes. "
                        "Include at least one finding code for SUSPICIOUS or MALICIOUS."
                    )},
                    {"role": "user", "content": json.dumps({
                        "local_verdict": local_verdict,
                        "local_risk_score": round(score),
                        "findings": [{"code": key, **value} for key, value in findings.items()],
                    })},
                ],
            },
        )
        response.raise_for_status()
        answer = EvidenceVerdict.model_validate_json(response.json()["choices"][0]["message"]["content"])
        codes = set(answer.finding_codes)
        if not codes <= findings.keys() or len(codes) != len(answer.finding_codes):
            return None
        if answer.verdict in RISKY and not codes:
            return None
        if answer.verdict == "MALICIOUS" and len({findings[code]["type"] for code in codes}) < 2:
            return None
        return answer
    except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as error:
        logger.warning("Gmail Groq verdict unavailable (%s)", type(error).__name__)
        return None
