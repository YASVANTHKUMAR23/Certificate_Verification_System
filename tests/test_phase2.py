"""
tests/test_phase2.py — Tests for Phase 2 forensic enhancements.
"""

import pytest
from pathlib import Path
from PIL import Image
import fitz

from core.models import DocContext, CheckResult


def test_pdf_forensics_detects_hidden_text_and_image_overlay(tmp_path):
    from checks import pdf_forensics

    pdf_path = tmp_path / "tampered.pdf"
    doc = fitz.open()
    page = doc.new_page(width=600, height=800)

    # 1. Hidden text: white-on-white (color 0xFFFFFF)
    page.insert_text(fitz.Point(100, 100), "Hidden Secret Text", color=(1, 1, 1), fontsize=12)

    # 2. Hidden text: off-page (negative coordinates)
    page.insert_text(fitz.Point(-200, -200), "Off-page Text", color=(0, 0, 0), fontsize=12)

    # 3. Hidden text: zero-size text
    page.insert_text(fitz.Point(150, 150), "Zero-size text", color=(0, 0, 0), fontsize=0.01)

    doc.save(str(pdf_path))
    doc.close()

    doc_ctx = DocContext(
        file_path=str(pdf_path),
        file_name="tampered.pdf",
        file_hash="test1234",
        file_type="pdf",
        is_born_digital=True,
        page_count=1,
        has_text_layer=True,
        ocr_text="",
        embedded_text="",
        candidate_fields={},
        qr_codes=[],
        page_images=[Image.new("RGB", (600, 800), "white")],
        issuer_id="demo_university",
        issuer_profile=None,
    )

    res = pdf_forensics.run(doc_ctx)
    assert any("hidden text" in e.lower() for e in res.evidence), f"Should detect hidden text: {res.evidence}"
    assert res.regions_of_concern, "Should record regions of concern for hidden text"


def test_font_typography_detects_mismatched_spans(tmp_path):
    from checks import font_typography

    pdf_path = tmp_path / "font_tampered.pdf"
    doc = fitz.open()
    page = doc.new_page(width=600, height=800)

    # Main text in Helvetica 14pt black
    page.insert_text(fitz.Point(50, 100), "This is to certify that", fontname="helv", fontsize=14, color=(0, 0, 0))
    # Altered name in Times-Roman 22pt red (different font, size, color)
    page.insert_text(fitz.Point(50, 150), "Mallory Hacker", fontname="times-roman", fontsize=22, color=(1, 0, 0))
    page.insert_text(fitz.Point(50, 200), "has completed the program", fontname="helv", fontsize=14, color=(0, 0, 0))

    doc.save(str(pdf_path))
    doc.close()

    doc_ctx = DocContext(
        file_path=str(pdf_path),
        file_name="font_tampered.pdf",
        file_hash="testfont",
        file_type="pdf",
        is_born_digital=True,
        page_count=1,
        has_text_layer=True,
        ocr_text="",
        embedded_text="",
        candidate_fields={"name": "Mallory Hacker"},
        qr_codes=[],
        page_images=[Image.new("RGB", (600, 800), "white")],
        issuer_id="demo_university",
        issuer_profile=None,
    )

    res = font_typography.run(doc_ctx)
    assert res.status in ("WARN", "FAIL")
    assert any("differ" in e.lower() or "mismatch" in e.lower() or "font" in e.lower() for e in res.evidence)
    assert res.regions_of_concern, "Should report region of concern for anomalous font span"


def test_image_forensics_regions_of_concern():
    from checks import image_forensics
    import numpy as np

    # Synthetic image with an obvious high-contrast spliced patch
    arr = np.ones((400, 400, 3), dtype=np.uint8) * 200
    # Add a spliced noise block
    arr[100:180, 100:180] = np.random.randint(0, 255, (80, 80, 3), dtype=np.uint8)
    img = Image.fromarray(arr)

    doc_ctx = DocContext(
        file_path="dummy.png",
        file_name="dummy.png",
        file_hash="img123",
        file_type="image",
        is_born_digital=False,
        page_count=1,
        has_text_layer=False,
        ocr_text="",
        embedded_text="",
        candidate_fields={},
        qr_codes=[],
        page_images=[img],
        issuer_id="demo_university",
        issuer_profile=None,
    )

    res = image_forensics.run(doc_ctx)
    assert res.regions_of_concern, "Image forensics must output normalized regions of concern"
    # Check normalized coordinates [x, y, w, h] between 0 and 1
    for r in res.regions_of_concern:
        assert len(r) == 4
        assert 0.0 <= r[0] <= 1.0
        assert 0.0 <= r[1] <= 1.0


def test_text_layer_consistency_check():
    import importlib
    text_layer = importlib.import_module("checks.text_layer_consistency")

    # When embedded text has Alice Johnson, but OCR says Mallory Hacker
    doc_ctx = DocContext(
        file_path="dummy.pdf",
        file_name="dummy.pdf",
        file_hash="tlc123",
        file_type="pdf",
        is_born_digital=True,
        page_count=1,
        has_text_layer=True,
        embedded_text="Demo University\nAlice Johnson\nDU-100001\n2024-06-15",
        ocr_text="Demo University\nMallory Hacker\nDU-100001\n2024-06-15",
        candidate_fields={"name": "Mallory Hacker", "cert_id": "DU-100001"},
        qr_codes=[],
        page_images=[Image.new("RGB", (200, 200), "white")],
        issuer_id="demo_university",
        issuer_profile=None,
    )

    res = text_layer.run(doc_ctx)
    assert res.status == "FAIL", f"Overlaid text layer mismatch should FAIL: {res.status}"
    assert res.risk_score >= 65.0
