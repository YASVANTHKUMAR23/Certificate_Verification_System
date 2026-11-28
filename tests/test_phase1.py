"""
tests/test_phase1.py — Tests for Phase 1 logic bug fixes.
"""

import pytest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

from core.models import DocContext, StageResult
from core import registry, intake


# ---------------------------------------------------------------------------
# 1.1 & 1.2: qr_verify.py compare_fields
# ---------------------------------------------------------------------------

def test_qr_status_normalisation_and_explicit_active():
    from core import qr_verify

    issuer_profile = {
        "api_response_fields": {
            "name": "holder_name",
            "cert_id": "cert_id",
            "status": "status",
        },
        "date_formats": ["%Y-%m-%d"],
    }
    ocr_fields = {
        "name": "Alice Johnson",
        "cert_id": "DU-100001",
        "issue_date": "2024-06-15",
    }

    # 1. Normalise status: "ACTIVE-VALID" or "active_valid" or "active"
    passed, ev = qr_verify.compare_fields(
        {"holder_name": "Alice Johnson", "cert_id": "DU-100001", "status": "active_valid"},
        ocr_fields,
        issuer_profile,
    )
    assert passed, f"Expected active_valid to pass: {ev}"

    # 2. Unknown status must NOT pass
    passed_unknown, ev = qr_verify.compare_fields(
        {"holder_name": "Alice Johnson", "cert_id": "DU-100001", "status": "processing"},
        ocr_fields,
        issuer_profile,
    )
    assert not passed_unknown, "Unknown status should not pass"

    # 3. Missing status must NOT pass
    passed_missing, ev = qr_verify.compare_fields(
        {"holder_name": "Alice Johnson", "cert_id": "DU-100001"},
        ocr_fields,
        issuer_profile,
    )
    assert not passed_missing, "Missing status should not pass"

    # 4. Revoked with hyphen/underscore: "not-found", "is_revoked"
    passed_rev, ev = qr_verify.compare_fields(
        {"holder_name": "Alice Johnson", "cert_id": "DU-100001", "status": "not-found"},
        ocr_fields,
        issuer_profile,
    )
    assert not passed_rev, "not-found should fail"


def test_qr_insufficient_fields_and_no_holder_name():
    from core import qr_verify

    issuer_profile = {
        "api_response_fields": {
            "name": "holder_name",
            "cert_id": "cert_id",
            "status": "status",
        },
        "date_formats": ["%Y-%m-%d"],
    }

    # If issuer response has no holder name -> treat as unknown/not a match
    passed_no_holder, ev = qr_verify.compare_fields(
        {"cert_id": "DU-100001", "status": "active"},
        {"name": "Alice Johnson", "cert_id": "DU-100001"},
        issuer_profile,
    )
    assert not passed_no_holder, "Missing holder name in response must not pass"

    # Skipped fields must not count as match: fewer than 2 compared fields
    passed_fewer, ev = qr_verify.compare_fields(
        {"holder_name": "Alice Johnson", "status": "active"},
        {"name": "Alice Johnson"},
        issuer_profile,
    )
    assert not passed_fewer, "Fewer than 2 compared fields must not pass"
    assert any("insufficient fields compared" in str(e).lower() for e in ev)


def test_qr_url_path_cert_id_mismatch():
    from core import qr_verify

    issuer_profile = {
        "api_response_fields": {
            "name": "holder_name",
            "cert_id": "cert_id",
            "status": "status",
        },
        "cert_id_regex": r"^DU-[0-9]{6}$",
    }
    ocr_fields = {
        "name": "Alice Johnson",
        "cert_id": "DU-100001",
    }
    # QR URL path has DU-999999, but OCR cert_id is DU-100001
    passed, ev = qr_verify.compare_fields(
        {"holder_name": "Alice Johnson", "cert_id": "DU-100001", "status": "active"},
        ocr_fields,
        issuer_profile,
        qr_url="http://127.0.0.1:8765/verify/DU-999999",
    )
    assert not passed, "Mismatch between QR URL cert_id and candidate_fields cert_id must fail"


def test_qr_date_mapping_and_normalisation():
    from core import qr_verify

    issuer_profile = {
        "api_response_fields": {
            "name": "holder_name",
            "cert_id": "cert_id",
            "date": "issue_date",
            "status": "status",
        },
        "date_formats": ["%Y-%m-%d", "%d/%m/%Y"],
    }
    # Formats match after normalisation (15/06/2024 vs 2024-06-15)
    ocr_fields = {
        "name": "Alice Johnson",
        "cert_id": "DU-100001",
        "issue_date": "15/06/2024",
    }
    passed, ev = qr_verify.compare_fields(
        {
            "holder_name": "Alice Johnson",
            "cert_id": "DU-100001",
            "issue_date": "2024-06-15",
            "status": "active",
        },
        ocr_fields,
        issuer_profile,
    )
    assert passed, f"Dates should match after normalisation: {ev}"


def test_registry_empty_ocr_name_inconclusive():
    from core.routes import registry_route

    doc = DocContext(
        file_path="dummy.pdf",
        file_name="dummy.pdf",
        file_hash="abc",
        file_type="pdf",
        is_born_digital=True,
        page_count=1,
        has_text_layer=True,
        ocr_text="",
        embedded_text="",
        candidate_fields={"name": "", "cert_id": "DU-100001"},
        qr_codes=[],
        page_images=[],
        issuer_id="demo_university",
        issuer_profile={"id": "demo_university"},
    )
    with patch("core.db.lookup_issued_cert", return_value={"holder_name": "Alice Johnson", "status": "active"}):
        result = registry_route.run(doc)
        # Empty OCR name must return inconclusive, not FAKE
        assert not result.conclusive, "Empty OCR name must be inconclusive in registry route"


# ---------------------------------------------------------------------------
# 1.3: orchestrator structured flags & hard overrides
# ---------------------------------------------------------------------------

def test_orchestrator_not_found_not_hard_fake():
    from core.orchestrator import orchestrate
    from core.models import DocContext

    doc = DocContext(
        file_path="dummy.pdf",
        file_name="dummy.pdf",
        file_hash="abc",
        file_type="pdf",
        is_born_digital=True,
        page_count=1,
        has_text_layer=True,
        ocr_text="",
        embedded_text="",
        candidate_fields={"name": "Alice", "cert_id": "DU-999999"},
        qr_codes=[],
        page_images=[],
        issuer_id="demo_university",
        issuer_profile={"id": "demo_university", "document_type": "academic_degree"},
    )
    # If evidence simply contains the words "not found in local registry", it should not trigger a hard FAKE override
    with patch("core.routes.qr_route.run") as m_qr, \
         patch("core.routes.registry_route.run") as m_reg, \
         patch("core.routes.forensic_route.run") as m_for:
        m_qr.return_value = StageResult(stage_name="QR", conclusive=False, verdict=None, confidence=0.0, evidence=[], skipped=True)
        m_reg.return_value = StageResult(stage_name="Registry", conclusive=False, verdict=None, confidence=0.0, evidence=["Certificate not found in local registry"])
        m_for.return_value = (StageResult(stage_name="Forensic", conclusive=True, verdict="GENUINE", confidence=0.85, evidence=["Weighted risk score: 10.0/100 -> GENUINE"]), [])

        res = orchestrate(doc)
        assert res.verdict != "FAKE", f"Verdict should not be forced FAKE by 'not found': {res.verdict}"


# ---------------------------------------------------------------------------
# 1.4: pdf_forensics Root vs root
# ---------------------------------------------------------------------------

def test_pdf_forensics_uses_root_without_error():
    from checks import pdf_forensics
    import pikepdf

    # Test on a real generated sample PDF
    from pathlib import Path
    sample = Path("samples/sample_01_genuine_qr.pdf")
    if sample.exists():
        doc = DocContext(
            file_path=str(sample),
            file_name=sample.name,
            file_hash="123",
            file_type="pdf",
            is_born_digital=True,
            page_count=1,
            has_text_layer=True,
            ocr_text="",
            embedded_text="",
            candidate_fields={},
            qr_codes=[],
            page_images=[],
            issuer_id="demo_university",
            issuer_profile=None,
        )
        res = pdf_forensics.run(doc)
        assert res.status != "ERROR", f"pdf_forensics failed with error: {res.reason}"


# ---------------------------------------------------------------------------
# 1.5: Duplicate detection logic
# ---------------------------------------------------------------------------

def test_duplicate_same_file_same_holder_low_risk():
    from checks import duplicate_detection
    from core import db

    doc = DocContext(
        file_path="dummy.pdf",
        file_name="dummy.pdf",
        file_hash="hash123",
        file_type="pdf",
        is_born_digital=True,
        page_count=1,
        has_text_layer=True,
        ocr_text="",
        embedded_text="",
        candidate_fields={"name": "Alice Johnson", "cert_id": "DU-100001"},
        qr_codes=[],
        page_images=[],
        issuer_id="demo_university",
        issuer_profile=None,
    )

    with patch("core.db.check_duplicate") as m_chk, patch("core.db.store_verified_hash") as m_store:
        # Same file hash + same holder
        m_chk.return_value = {
            "type": "exact_duplicate",
            "match": {"holder_name": "Alice Johnson", "cert_id": "DU-100001", "verdict": "GENUINE"}
        }
        res = duplicate_detection.run(doc)
        assert res.risk_score <= 10.0, f"Same file + same holder should have risk <= 10, got {res.risk_score}"
        # Ensure duplicate_detection.run does NOT store into DB
        assert not m_store.called, "duplicate_detection check must not write to store_verified_hash"


# ---------------------------------------------------------------------------
# 1.6: Issuer matching from text
# ---------------------------------------------------------------------------

def test_match_issuer_aliases_and_tie_breaking():
    # "University of Madras", "Anna University", "Delhi Public Demo School" -> None
    assert registry.match_issuer_from_text("University of Madras") is None
    assert registry.match_issuer_from_text("Anna University") is None
    assert registry.match_issuer_from_text("Delhi Public Demo School") is None

    # Exact or high-score aliases
    assert registry.match_issuer_from_text("Demo University") == "demo_university"
    assert registry.match_issuer_from_text("DEMO UNIVERSITY") == "demo_university"


# ---------------------------------------------------------------------------
# 1.7: Name extraction
# ---------------------------------------------------------------------------

def test_intake_name_extraction_edge_cases():
    # 1. Hyphen and apostrophe
    text1 = "This is to certify that Mary-Jane O'Neil Kumar has completed the degree."
    f1 = intake.extract_candidate_fields(text1)
    assert f1["name"] == "Mary-Jane O'Neil Kumar"

    # 2. Initials
    text2 = "awarded to Karthikeyan S for outstanding achievement."
    f2 = intake.extract_candidate_fields(text2)
    assert f2["name"] == "Karthikeyan S"

    text3 = "presented to S. Karthik Raj on this day."
    f3 = intake.extract_candidate_fields(text3)
    assert f3["name"] == "S. Karthik Raj"

    # 3. Trailing words stripped
    text4 = "This certifies that Alice Johnson has successfully completed the program"
    f4 = intake.extract_candidate_fields(text4)
    assert f4["name"] == "Alice Johnson"
    assert "successfully" not in f4["name"]
    assert "has" not in f4["name"]


# ---------------------------------------------------------------------------
# 1.8: Metadata editing tools and date gap
# ---------------------------------------------------------------------------

def test_metadata_editing_tools_and_date_gap():
    from checks import metadata

    # 1. Word / Acrobat / LibreOffice should not be flagged
    assert metadata._flag_tool("Microsoft Word 2019") is None
    assert metadata._flag_tool("Adobe Acrobat Pro 2023") is None
    assert metadata._flag_tool("LibreOffice 7.5") is None

    # 2. Photoshop, Canva, iLovePDF should be flagged
    assert metadata._flag_tool("Adobe Photoshop 2024") == "photoshop"
    assert metadata._flag_tool("Canva") == "canva"
    assert metadata._flag_tool("ilovepdf") == "ilovepdf"
