import pytest
from datetime import datetime, timedelta
from checks import content_consistency
from core.models import DocContext


def _make_doc(cert_id="DU-100001", issue_date="2024-06-15", name="Alice Johnson", text=""):
    return DocContext(
        file_path="test.pdf",
        file_name="test.pdf",
        file_hash="dummy",
        file_type="pdf",
        is_born_digital=True,
        has_text_layer=True,
        page_count=1,
        page_images=[],
        ocr_text=text or "DEMO UNIVERSITY Certificate of Achievement This is to certify that",
        embedded_text=text or "DEMO UNIVERSITY Certificate of Achievement This is to certify that",
        candidate_fields={
            "cert_id": cert_id,
            "issue_date": issue_date,
            "name": name,
            "qualification": "Bachelor of Computer Science",
        },
        qr_codes=[],
        issuer_id="demo_university",
        issuer_profile={
            "display_name": "Demo University",
            "cert_id_regex": r"^DU-[0-9]{6}$",
            "establishment_year": 2000,
            "fixed_phrases": ["DEMO UNIVERSITY", "Certificate of Achievement"],
        },
    )


def test_valid_certificate_content():
    doc = _make_doc()
    res = content_consistency.run(doc)
    assert res.status == "PASS"
    assert res.risk_score < 20


def test_invalid_cert_id_regex():
    doc = _make_doc(cert_id="INVALID-ID-123")
    res = content_consistency.run(doc)
    assert res.status in ("WARN", "FAIL")
    assert any("regex pattern" in e for e in res.evidence)


def test_future_issue_date():
    future_date = (datetime.now() + timedelta(days=100)).strftime("%Y-%m-%d")
    doc = _make_doc(issue_date=future_date)
    res = content_consistency.run(doc)
    assert res.status in ("WARN", "FAIL")
    assert any("in the future" in e for e in res.evidence)


def test_placeholder_name():
    doc = _make_doc(name="John Doe")
    res = content_consistency.run(doc)
    assert res.status in ("WARN", "FAIL")
    assert any("Placeholder holder name" in e for e in res.evidence)


def test_missing_boilerplate_phrases():
    doc = _make_doc(text="Random unrelated document text with no university mentions")
    res = content_consistency.run(doc)
    assert res.status in ("WARN", "FAIL")
    assert any("Missing required issuer boilerplate" in e for e in res.evidence)
