"""On-demand content scans for manually submitted messages."""

from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator

from app.api.auth import verify_api_key_or_jwt
from app.services.ml.m2_intent_classifier import M2IntentClassifier

router = APIRouter(dependencies=[Depends(verify_api_key_or_jwt)])


class MessageScanRequest(BaseModel):
    channel: Literal["sms", "whatsapp", "x"]
    text: str = Field(min_length=1, max_length=4000)

    @field_validator("text")
    @classmethod
    def normalize_text(cls, text: str) -> str:
        text = text.strip()
        if not text:
            raise ValueError("Enter a message to scan.")
        return text


class MessageScanResult(BaseModel):
    verdict: Literal["suspicious", "low_signal", "inconclusive"]
    indicators: list[str]
    recommended_action: str


_INDICATORS = {
    "URGENCY": "The message pressures you to act quickly.",
    "AUTHORITY_IMPERSONATION": "The message claims to represent an authority or support team.",
    "FEAR_TRIGGER": "The message uses a threat or warning to create pressure.",
    "REWARD_TRIGGER": "The message offers a prize or reward.",
    "CREDENTIAL_REQUEST": "The message uses language associated with passwords, sign-in or verification codes.",
}


@router.post("/scan", response_model=MessageScanResult)
def scan_message(body: MessageScanRequest) -> MessageScanResult:
    """Evaluate submitted text locally without fetching links or saving a case."""
    result = M2IntentClassifier().process({
        "module": "M1",
        "status": "success",
        "normalized_text": body.text,
        "language": "und",
    })
    if result["status"] != "success" or result["intent_label"] == "UNKNOWN":
        return MessageScanResult(
            verdict="inconclusive",
            indicators=[],
            recommended_action="Verify the message through the sender's official app or site before acting.",
        )

    flags = set(result["social_engineering_flags"])
    indicators = [description for flag, description in _INDICATORS.items() if flag in flags]
    has_link = bool(result["entities"]["urls"])
    if has_link:
        indicators.append("The message includes a link.")

    risky_intent = result["intent_label"] in {"PHISHING", "MALWARE"} and result["intent_confidence"] >= 0.8
    credential_lure = (
        has_link
        and "CREDENTIAL_REQUEST" in flags
        and bool(flags & {"URGENCY", "FEAR_TRIGGER", "REWARD_TRIGGER"})
    )
    if risky_intent or credential_lure:
        if risky_intent:
            indicators.insert(0, "The local classifier detected a pattern associated with phishing or malware.")
        return MessageScanResult(
            verdict="suspicious",
            indicators=indicators,
            recommended_action="Avoid opening the link or sharing credentials. Verify through the sender's official app or site.",
        )

    return MessageScanResult(
        verdict="low_signal",
        indicators=indicators,
        recommended_action="Check the sender independently before sharing sensitive information or making a payment.",
    )
