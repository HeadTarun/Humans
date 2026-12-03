"""Small server-side client for the Google OAuth and Gmail endpoints."""

from urllib.parse import quote, urlencode

import httpx

from app.core.config import settings

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
TOKEN = "https://oauth2.googleapis.com/token"
REVOKE = "https://oauth2.googleapis.com/revoke"


def authorization_url(state: str, challenge: str) -> str:
    params = {
        "client_id": settings.GMAIL_CLIENT_ID,
        "redirect_uri": settings.GMAIL_REDIRECT_URI,
        "response_type": "code",
        "scope": SCOPE,
        "access_type": "offline",
        "prompt": "select_account consent",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)


class GmailClient:
    def __init__(self, http: httpx.AsyncClient):
        self.http = http

    async def token(self, **params: str) -> dict:
        response = await self.http.post(TOKEN, data={
            "client_id": settings.GMAIL_CLIENT_ID,
            "client_secret": settings.GMAIL_CLIENT_SECRET,
            **params,
        })
        response.raise_for_status()
        return response.json()

    async def get(self, endpoint: str, access: str, **params: str | list[str]) -> dict:
        response = await self.http.get(GMAIL + endpoint, params=params, headers={"Authorization": "Bearer " + access})
        response.raise_for_status()
        return response.json()

    async def message(self, message_id: str, access: str, raw: bool = False) -> dict:
        params: dict[str, str | list[str]] = {"format": "raw" if raw else "metadata"}
        if not raw:
            params["metadataHeaders"] = ["Subject", "From"]
        return await self.get("/messages/" + quote(message_id, safe=""), access, **params)

    async def revoke(self, refresh_token: str) -> bool:
        response = await self.http.post(REVOKE, data={"token": refresh_token})
        return response.is_success
