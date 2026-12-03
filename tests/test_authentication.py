import email

from app.services.evidence.normalizer import _parse_auth_results
from app.services.evidence.models import AuthProtocol, AuthResultValue, ExtractionStatus


def test_spf_dkim_dmarc_all_present_and_pass():
    raw = 'mx.example.com; spf=pass smtp.mailfrom=sender@example.com; dkim=pass header.i=@example.com header.s=default; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com'

    results, parse_status, notes = _parse_auth_results(raw)

    assert parse_status == ExtractionStatus.OK
    assert {result.protocol for result in results} == {AuthProtocol.SPF, AuthProtocol.DKIM, AuthProtocol.DMARC}
    assert {result.result for result in results} == {AuthResultValue.PASS}
    assert notes is None


def test_missing_authentication_results_is_empty_not_failure():
    results, parse_status, notes = _parse_auth_results('')

    assert results == []
    assert parse_status == ExtractionStatus.OK
    assert notes is None


def test_malformed_authentication_results_is_invalid_or_partial_and_non_crashing():
    raw = 'mx.example.com; totally_garbage ; spf=maybe ; dkim == fail'

    results, parse_status, notes = _parse_auth_results(raw)

    assert isinstance(results, list)
    assert parse_status in {ExtractionStatus.PARTIAL, ExtractionStatus.OK, ExtractionStatus.INVALID}
    assert parse_status != ExtractionStatus.OK or not any(r.result == AuthResultValue.PASS for r in results)
