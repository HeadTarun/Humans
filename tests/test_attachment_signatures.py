import pytest
from app.services.ingestion.file_signatures import (
    detect_file_type, is_executable_type, detect_extension_mismatch
)

def test_attachment_signature_mismatch():
    mz_bytes = b"MZ\x90\x00\x03\x00\x00\x00"
    detected = detect_file_type(mz_bytes)
    assert detect_extension_mismatch("invoice.pdf", detected) is True

def test_attachment_signature_match():
    pdf_bytes = b"%PDF-1.7\n..."
    detected = detect_file_type(pdf_bytes)
    assert detect_extension_mismatch("invoice.pdf", detected) is False
