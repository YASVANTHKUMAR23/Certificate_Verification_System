"""
tests/test_checks.py — One test per forensic check module.
"""

import sys
import pytest
import numpy as np
from pathlib import Path
from PIL import Image
from unittest.mock import patch

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))


def _blank_doc(file_type="pdf", with_image=True, issuer_id="demo_university"):
    """Build a minimal DocContext with optional synthetic images."""
    from core.models import DocContext

    # Create a simple synthetic image for image-based checks
    page_images = []
    if with_image:
        img = Image.new("RGB", (794, 1123), (240, 240, 255))
        page_images.append(img)

    # Find a real sample PDF if available
    sample_pdf = str(ROOT / "samples" / "sample_01_genuine_qr.pdf")
    if not Path(sample_pdf).exists():
        sample_pdf = str(ROOT / "requirements.txt")  # any real file for hash

    issuer_profile = {
        "id": issuer_id,
        "display_name": "Demo University",
        "trusted_domains": ["127.0.0.1:8765"],
        "cert_id_regex": r"^DU-[0-9]{6}$",
        "date_formats": ["%Y-%m-%d"],
        "template_path": str(ROOT / "reference" / "demo_university" / "template.png"),
        "logo_path": str(ROOT / "reference" / "demo_university" / "logo.png"),
        "seal_path": str(ROOT / "reference" / "demo_university" / "seal.png"),
        "signature_path": str(ROOT / "reference" / "demo_university" / "signature.png"),
        "layout_regions": {
            "logo": [0.02, 0.02, 0.15, 0.12],
            "seal": [0.80, 0.80, 0.15, 0.15],
            "signature": [0.60, 0.80, 0.25, 0.10],
        },
        "document_type": "academic_degree",
    }

    return DocContext(
        file_path=sample_pdf,
        file_name="test.pdf",
        file_hash="deadbeef" * 8,
        file_type=file_type,
        is_born_digital=(file_type == "pdf"),
        page_count=1,
        has_text_layer=(file_type == "pdf"),
        ocr_text="Demo University\nAlice Johnson\nDU-100001\n2024-06-15\nBachelor of Computer Science",
        embedded_text="Demo University\nAlice Johnson\nDU-100001",
        candidate_fields={
            "name": "Alice Johnson",
            "cert_id": "DU-100001",
            "issue_date": "2024-06-15",
            "qualification": "Bachelor of Computer Science",
            "issuer_name": "Demo University",
        },
        qr_codes=[],
        page_images=page_images,
        issuer_id=issuer_id,
        issuer_profile=issuer_profile,
    )


# ---------------------------------------------------------------------------
# Individual check tests
# ---------------------------------------------------------------------------

def test_pdf_forensics_skipped_for_image():
    from checks import pdf_forensics
    doc = _blank_doc(file_type="image")
    result = pdf_forensics.run(doc)
    assert result.status == "SKIPPED"


def test_pdf_forensics_runs_for_pdf():
    from checks import pdf_forensics
    doc = _blank_doc(file_type="pdf")
    # May be PASS or ERROR depending on file; either is acceptable (not a crash)
    result = pdf_forensics.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "ERROR")


def test_image_forensics_runs():
    from checks import image_forensics
    doc = _blank_doc(file_type="image")
    result = image_forensics.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "ERROR")
    assert 0 <= result.risk_score <= 100


def test_ai_generated_detection_simulated():
    from checks import ai_generated_detection
    doc = _blank_doc()
    result = ai_generated_detection.run(doc)
    assert result.status in ("PASS", "WARN", "SIMULATED")
    assert result.risk_score <= 25  # capped low for simulated / clean


def test_template_matching_skipped_without_issuer():
    from checks import template_matching
    doc = _blank_doc()
    doc.issuer_profile = None
    result = template_matching.run(doc)
    assert result.status == "SKIPPED"


def test_template_matching_runs_with_issuer():
    from checks import template_matching
    doc = _blank_doc()
    # Ensure template exists (generate_samples must have been run)
    result = template_matching.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "SKIPPED", "ERROR")


def test_logo_seal_skipped_without_issuer():
    from checks import logo_seal_verification
    doc = _blank_doc()
    doc.issuer_profile = None
    result = logo_seal_verification.run(doc)
    assert result.status == "SKIPPED"


def test_logo_seal_runs_with_issuer():
    from checks import logo_seal_verification
    doc = _blank_doc()
    result = logo_seal_verification.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "SKIPPED", "ERROR")


def test_signature_forensics_skipped_without_issuer():
    from checks import signature_forensics
    doc = _blank_doc()
    doc.issuer_profile = None
    result = signature_forensics.run(doc)
    assert result.status == "SKIPPED"


def test_font_typography_runs():
    from checks import font_typography
    doc = _blank_doc()
    result = font_typography.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "ERROR", "SKIPPED")


def test_metadata_runs_pdf():
    from checks import metadata
    doc = _blank_doc(file_type="pdf")
    result = metadata.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "ERROR")


def test_metadata_runs_image():
    from checks import metadata
    doc = _blank_doc(file_type="image")
    # file_path points to a non-image file → EXIF read might error
    result = metadata.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "ERROR")


def test_hash_analysis_no_conflict():
    from checks import hash_analysis
    doc = _blank_doc()
    result = hash_analysis.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "ERROR")


def test_duplicate_detection_first_time():
    from checks import duplicate_detection
    doc = _blank_doc()
    result = duplicate_detection.run(doc)
    # First time → no duplicate → PASS
    assert result.status in ("PASS", "ERROR")  # ERROR if imagehash not installed


def test_ocr_consistency_valid_id():
    from checks import ocr_consistency
    doc = _blank_doc()
    result = ocr_consistency.run(doc)
    assert result.status in ("PASS", "WARN", "FAIL", "ERROR")
    assert 0 <= result.risk_score <= 100


def test_ocr_consistency_invalid_id():
    from checks import ocr_consistency
    doc = _blank_doc()
    doc.candidate_fields["cert_id"] = "INVALID-ID"
    result = ocr_consistency.run(doc)
    # Should flag invalid format → WARN or FAIL
    assert result.status in ("WARN", "FAIL")
    assert result.risk_score > 0


def test_physical_security_skipped_for_digital_pdf():
    from checks import physical_security
    doc = _blank_doc(file_type="pdf")
    doc.is_born_digital = True
    result = physical_security.run(doc)
    assert result.status == "SKIPPED"


def test_physical_security_simulated_for_image():
    from checks import physical_security
    doc = _blank_doc(file_type="image")
    result = physical_security.run(doc)
    assert result.status in ("SIMULATED", "SKIPPED", "ERROR")
