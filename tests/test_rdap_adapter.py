from __future__ import annotations

import httpx
import pytest

from app.services.intelligence.domain_intel import RDAPAdapter


@pytest.mark.asyncio
async def test_rdap_follows_registry_redirect_and_extracts_registration_date():
    calls: list[str] = []

    def responder(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.host == "rdap.org":
            return httpx.Response(302, headers={"Location": "https://rdap.verisign.com/com/v1/domain/example.com"}, request=request)
        return httpx.Response(200, json={"events": [{"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"}]}, request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(responder), follow_redirects=True) as client:
        result = await RDAPAdapter(client=client).lookup_domain("Example.COM.")

    assert result["registration_date"].year == 2020
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_rdap_rejects_invalid_domain_before_network_request():
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: pytest.fail("network must not be called"))) as client:
        result = await RDAPAdapter(client=client).lookup_domain("../../localhost")
    assert result == {"error": "invalid domain"}
