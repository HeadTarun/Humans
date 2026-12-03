from fastapi import APIRouter, UploadFile, File, HTTPException, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials
from starlette.concurrency import run_in_threadpool

from app.api.auth import api_key_header, verify_api_key_or_jwt
from app.core.config import settings
from app.core.firebase import verify_token
from app.api.uploads import read_email_upload
from app.services.ingestion.parser import EmailParser
from app.contracts.email import ParsedEmail

router = APIRouter()
parser = EmailParser(storage_dir=None)

async def authorize_parser(request: Request, api_key: str | None = Depends(api_key_header)):
    try:
        return await verify_api_key_or_jwt(request, api_key)
    except HTTPException as exc:
        auth = request.headers.get("Authorization", "")
        if exc.status_code != 401 or not settings.GOOGLE_CLOUD_PROJECT or not auth.lower().startswith("bearer "):
            raise
        credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=auth.split(" ", 1)[1])
        return await run_in_threadpool(verify_token, credentials)


@router.post("/analyze", response_model=ParsedEmail)
async def analyze_email(file: UploadFile = File(...), auth=Depends(authorize_parser)):
    """
    Ingest and parse a raw .eml file.
    Returns the structured EmailArtifact JSON.
    """
    raw_bytes = await read_email_upload(file)
    parsed = await run_in_threadpool(parser.parse, raw_bytes)
    if parsed.parsing_status == "error":
        raise HTTPException(422, "Unable to parse the email")
    return parsed
