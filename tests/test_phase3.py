import numpy as np
import pytest
from PIL import Image, ImageDraw

from checks import ai_generated_detection
from core.models import DocContext


def test_predict_interface_and_bounds():
    # Test with PIL Image
    img = Image.new("RGB", (300, 300), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((20, 20), "Sample Certificate Text", fill=(0, 0, 0))
    
    score = ai_generated_detection.predict(img)
    assert isinstance(score, float)
    assert 0.0 <= score <= 1.0

    # Test with numpy array
    arr = np.array(img)
    score_arr = ai_generated_detection.predict(arr)
    assert isinstance(score_arr, float)
    assert 0.0 <= score_arr <= 1.0


def test_pure_digital_doc_no_false_positive():
    # Pure digital PDF should not trigger false positive
    doc = DocContext(
        file_path="digital.pdf",
        file_name="digital.pdf",
        file_hash="abc",
        file_type="pdf",
        is_born_digital=True,
        has_text_layer=True,
        page_count=1,
        page_images=[Image.new("RGB", (400, 300), (255, 255, 255))],
        ocr_text="Demo University Certificate of Completion John Doe",
        embedded_text="Demo University Certificate of Completion John Doe",
        candidate_fields={"name": "John Doe", "cert_id": "DU-123456"},
        qr_codes=[],
        issuer_id="demo_university",
        issuer_profile=None,
    )
    result = ai_generated_detection.run(doc)
    assert result.status == "PASS"
    assert result.risk_score <= 30


def test_degraded_synthetic_sample_triggers_warn():
    # Create an image with synthetic periodic micro-patterns and garbled text
    img = Image.new("RGB", (400, 400), color=(240, 240, 240))
    arr = np.array(img, dtype=np.float32)
    # Add strong periodic grid pattern (GAN / checkerboard artifact)
    x = np.arange(400)
    y = np.arange(400)
    xx, yy = np.meshgrid(x, y)
    pattern = 30.0 * np.sin(2 * np.pi * xx / 8) * np.sin(2 * np.pi * yy / 8)
    arr[:, :, 0] = np.clip(arr[:, :, 0] + pattern, 0, 255)
    arr[:, :, 1] = np.clip(arr[:, :, 1] + pattern, 0, 255)
    arr[:, :, 2] = np.clip(arr[:, :, 2] + pattern, 0, 255)
    synth_img = Image.fromarray(arr.astype(np.uint8))

    doc = DocContext(
        file_path="synthetic_ai.png",
        file_name="synthetic_ai.png",
        file_hash="fake_sha",
        file_type="image",
        is_born_digital=False,
        has_text_layer=False,
        page_count=1,
        page_images=[synth_img],
        ocr_text="§⌂# Ꞩⱥmpłє Ɽⱥndøm Gⱥrbłєd",  # garbled text
        embedded_text="",
        candidate_fields={},
        qr_codes=[],
        issuer_id=None,
        issuer_profile=None,
    )
    result = ai_generated_detection.run(doc)
    # Never FAIL unless >= 2 independent checks report tampering, so at most WARN
    assert result.status == "WARN"
    assert result.risk_score <= 50.0


def test_docstring_explains_false_positive_risk():
    docstr = ai_generated_detection.__doc__ or ""
    assert "false-positive" in docstr.lower() or "false positive" in docstr.lower()
    assert "supporting" in docstr.lower()
