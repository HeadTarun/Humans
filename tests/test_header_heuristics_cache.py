import pytest
from app.services.evidence.models import EmailEvidencePackage
from app.contracts.headers import HeaderSet
from app.services.analysis.header_heuristics import get_header_heuristics

def test_header_heuristics_cache():
    import os
    from app.services.ingestion.parser import EmailParser
    from app.services.evidence.normalizer import EvidenceNormalizer

    fixture_path = os.path.join(os.path.dirname(__file__), "fixtures", "example_received_hops.eml")
    with open(fixture_path, "rb") as f:
        raw_bytes = f.read()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)
    normalizer = EvidenceNormalizer()
    package = normalizer.normalize(parsed)

    result1 = get_header_heuristics(package, "case_1")
    result2 = get_header_heuristics(package, "case_1")

    # Assert the SAME list object is returned both times
    assert result1 and result1 is result2

    # Sharing the same package requires a new evidence identity for a different case.
    other = get_header_heuristics(package, "case_2")
    assert other is not result1
    assert all(item.case_id == "case_2" for item in other)
    assert not ({item.evidence_id for item in other} & {item.evidence_id for item in result1})
