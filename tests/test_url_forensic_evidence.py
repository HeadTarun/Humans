from app.services.ingestion.parser import EmailParser
from app.services.evidence.normalizer import EvidenceNormalizer


def test_url_forensic_fields_survive_parser_and_normalizer():
    eml = (
        b"From: sender@example.com\r\n"
        b"To: recipient@example.com\r\n"
        b"Subject: Test\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body><a href=\"https://evil.example\">https://bank.example/login</a></body></html>"
    )

    parsed = EmailParser(storage_dir="/tmp/test_url_evidence_emails").parse(eml)
    assert parsed.visible_text
    assert parsed.url_records
    assert parsed.url_records[0]["link_mismatch"] is True
    assert parsed.url_records[0]["visible_domain"] == "bank.example"
    assert parsed.url_records[0]["actual_domain"] == "evil.example"
    assert parsed.url_records[0]["anchor_text"] == "https://bank.example/login"

    package = EvidenceNormalizer().normalize(parsed)
    assert package.urls
    url_indicator = package.urls[0]
    assert url_indicator.anchor_text == "https://bank.example/login"
    assert url_indicator.link_mismatch is True
    assert url_indicator.visible_domain == "bank.example"
    assert url_indicator.actual_domain == "evil.example"
