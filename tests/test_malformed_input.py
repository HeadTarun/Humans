import pytest
from app.services.ingestion.parser import EmailParser

def test_malformed_input_empty_string():
    parser = EmailParser()
    parsed = parser.parse(b"")
    # Python email parser handles empty bytes gracefully
    assert parsed.parsing_status == "success"

def test_malformed_input_null_byte():
    parser = EmailParser()
    parsed = parser.parse(b"From: \x00\r\n\r\nBody")
    assert parsed.parsing_status == "success"

def test_malformed_input_exception(monkeypatch):
    def mock_parse(*args, **kwargs):
        raise ValueError("Fatal crash")

    parser = EmailParser()
    monkeypatch.setattr(parser.html_parser, "parse", mock_parse)

    # HTML that will trigger the mocked crash
    html_msg = b"Content-Type: text/html\r\n\r\n<html>crash</html>"
    parsed = parser.parse(html_msg)

    assert parsed.parsing_status == "error"
    assert "Fatal crash" in parsed.parsing_error
