import pytest
from app.services.evidence.htmlparser import HTMLEmailParser

def test_html_link_mismatch():
    html_content = '<a href="https://evil-example.com/login">https://google.com</a>'
    parser = HTMLEmailParser()
    doc = parser.parse(html_content)

    url_record = doc.url_records[0]

    assert url_record.link_mismatch is True
    assert url_record.visible_domain == "google.com"
    assert url_record.actual_domain == "evil-example.com"
