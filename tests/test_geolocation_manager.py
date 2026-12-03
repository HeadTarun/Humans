"""Deterministic coverage for the resilient geolocation pipeline."""

from __future__ import annotations

from email.message import EmailMessage

import pytest

from app.contracts.geolocation import GeoLocationResult
from app.services.evidence import EvidenceNormalizer
from app.services.ingestion.parser import EmailParser
from app.services.intelligence.geoip import GeoLite2Adapter, GeoLocationManager, LocalGeoIPProvider
from app.services.investigation.adaptive_loop import _map_inputs_for_tool


class FakeProvider:
    def __init__(self, name: str, *, error: Exception | None = None, country: str | None = "United States"):
        self.name = name
        self.error = error
        self.country = country
        self.calls = 0

    async def lookup(self, ip: str):
        self.calls += 1
        if self.error:
            raise self.error
        if self.country is None:
            return None
        return GeoLocationResult(
            ip=ip, country=self.country, country_code="US", provider=self.name,
            source="provider", success=True,
        )


class FakeLocalAdapter:
    def __init__(self, response):
        self.response = response
        self.calls = 0

    def lookup_ip(self, ip: str):
        self.calls += 1
        return self.response


@pytest.mark.asyncio
async def test_public_ipv4_uses_primary_provider_and_caches_result():
    primary = FakeProvider("primary")
    manager = GeoLocationManager(providers=[primary], cache_ttl_seconds=60)
    first = await manager.lookup("8.8.8.8")
    second = await manager.lookup("8.8.8.8")
    assert first.success is True
    assert first.provider == "primary"
    assert second.source == "cache"
    assert primary.calls == 1
    await manager.aclose()


@pytest.mark.asyncio
async def test_public_ipv6_uses_provider():
    manager = GeoLocationManager(providers=[FakeProvider("primary")])
    result = await manager.lookup("2001:4860:4860::8888")
    assert result.success is True
    assert result.ip == "2001:4860:4860::8888"
    await manager.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("ip, expected", [
    ("not-an-ip", "invalid_ip"),
    ("10.0.0.8", "non_public_ip"),
    ("fd00::1", "non_public_ip"),
    ("127.0.0.1", "non_public_ip"),
    ("224.0.0.1", "non_public_ip"),
])
async def test_invalid_and_non_public_addresses_never_call_providers(ip, expected):
    provider = FakeProvider("primary")
    manager = GeoLocationManager(providers=[provider])
    result = await manager.lookup(ip)
    assert result.success is False
    assert result.error == expected
    assert provider.calls == 0
    await manager.aclose()


@pytest.mark.asyncio
async def test_timeout_and_malformed_primary_fall_back():
    primary = FakeProvider("primary", error=TimeoutError("timeout"))
    fallback = FakeProvider("fallback", country="India")
    manager = GeoLocationManager(providers=[primary, fallback])
    result = await manager.lookup("1.1.1.1")
    assert result.success is True
    assert result.provider == "fallback"
    assert primary.calls == 1
    assert fallback.calls == 1
    await manager.aclose()


@pytest.mark.asyncio
async def test_ipinfo_lite_is_used_after_primary_failure_without_city_data():
    from app.services.intelligence.geoip import IPinfoLiteProvider

    class Response:
        status_code = 200
        def raise_for_status(self): pass
        def json(self):
            return {"ip": "8.8.8.8", "country": "United States", "country_code": "US",
                    "asn": "AS15169", "as_name": "Google LLC", "as_domain": "google.com"}
    class Client:
        async def get(self, url, params):
            assert url.endswith("/8.8.8.8")
            assert params == {"token": "test-token"}
            return Response()

    primary = FakeProvider("ipwho.is", error=RuntimeError("unavailable"))
    manager = GeoLocationManager(providers=[primary, IPinfoLiteProvider(Client(), token="test-token")])
    result = await manager.lookup("8.8.8.8")
    assert result.provider == "ipinfo_lite"
    assert result.country_code == "US" and result.asn == "AS15169"
    assert result.city is None and result.region is None and result.latitude is None
    assert primary.calls == 1
    await manager.aclose()


@pytest.mark.asyncio
async def test_local_geoip_is_final_fallback():
    local_adapter = FakeLocalAdapter({"country": "India", "country_code": "IN", "city": "Mumbai"})
    local = LocalGeoIPProvider(adapter=local_adapter)  # type: ignore[arg-type]
    manager = GeoLocationManager(providers=[FakeProvider("down", error=RuntimeError("http error")), local])
    result = await manager.lookup("8.8.4.4")
    assert result.success is True
    assert result.source == "local_geoip"
    assert result.country_code == "IN"
    assert local_adapter.calls == 1
    await manager.aclose()


@pytest.mark.asyncio
async def test_all_provider_failures_return_structured_unavailable_result():
    manager = GeoLocationManager(providers=[FakeProvider("a", error=RuntimeError()), FakeProvider("b", country=None)])
    result = await manager.lookup("9.9.9.9")
    assert result.success is False
    assert result.source == "unavailable"
    assert result.error == "all_providers_unavailable"
    await manager.aclose()


@pytest.mark.asyncio
async def test_lookup_many_deduplicates_work_and_preserves_order():
    provider = FakeProvider("primary")
    manager = GeoLocationManager(providers=[provider])
    results = await manager.lookup_many(["8.8.8.8", "1.1.1.1", "8.8.8.8"])
    assert [item.ip for item in results] == ["8.8.8.8", "1.1.1.1", "8.8.8.8"]
    assert provider.calls == 2
    await manager.aclose()


def test_eml_received_ip_is_available_to_geolocation_pipeline(tmp_path):
    message = EmailMessage()
    message["From"] = "sender@example.com"
    message["To"] = "analyst@example.com"
    message["Received"] = "from relay.example ([8.8.8.8]) by mx.example; Tue, 12 Oct 2021 10:00:00 +0000"
    message.set_content("hello")
    package = EvidenceNormalizer().normalize(EmailParser(storage_dir=str(tmp_path)).parse(message.as_bytes()))
    assert package.received_hops[0].sending_ip == "8.8.8.8"
    assert _map_inputs_for_tool("geoip_lookup", package, []) == [{"ip_address": "8.8.8.8"}]
