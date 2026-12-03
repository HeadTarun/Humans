import os
import pytest
from app.services.ingestion.parser import EmailParser

def test_received_hop_ip_extraction():
    fixture_path = os.path.join(os.path.dirname(__file__), "fixtures", "example_received_hops.eml")
    with open(fixture_path, "rb") as f:
        raw_bytes = f.read()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    # The original first hop is actually the second Received header (index 1)
    hop1 = parsed.headers.received_hops[1]

    assert hop1.from_ip == "209.85.220.69"
    assert hop1.ip_classification == "public"
