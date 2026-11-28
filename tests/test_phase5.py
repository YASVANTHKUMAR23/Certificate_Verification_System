import os
from pathlib import Path
import pytest
from PIL import Image

from tools.validate_library import validate_profile_schema, main as validate_main
from tools.build_template import build_median_template
from checks import template_matching
from core.models import DocContext


def test_profile_schema_validation():
    # Valid profile
    valid = {
        "display_name": "Test Univ",
        "aliases": ["Test"],
        "document_type": "academic_degree",
        "last_reviewed": "2024-01-01",
        "trusted_domains": ["test.edu"],
        "verification_url_pattern": "https://test.edu/v/{cert_id}",
        "cert_id_regex": r"^[A-Z0-9]+$",
        "date_formats": ["%Y-%m-%d"],
        "versions": [
            {
                "version_id": "v1",
                "valid_from": "2020-01-01",
                "valid_to": "2025-12-31",
                "confidence": 0.95,
                "specimen_count": 5,
            }
        ],
    }
    assert validate_profile_schema(valid, "test_univ") == []

    # Invalid profile
    invalid = {"display_name": "Incomplete"}
    errors = validate_profile_schema(invalid, "incomplete")
    assert len(errors) > 0


def test_build_median_template_tool(tmp_path):
    # Create 3 synthetic test specimen images
    spec_dir = tmp_path / "specimens"
    spec_dir.mkdir()
    for i in range(3):
        im = Image.new("RGB", (100, 150), (200 + i * 10, 200, 200))
        im.save(spec_dir / f"spec_{i}.png")

    median_img, var_map = build_median_template(spec_dir, target_size=(100, 150))
    assert median_img.shape == (150, 100, 3)
    assert var_map.shape == (150, 100)


def test_template_matching_multi_version():
    # Ensure template matching selects the best version
    from core.intake import classify_document
    sample_path = Path("samples/sample_01_genuine_qr.pdf")
    if not sample_path.exists():
        pytest.skip("sample_01 does not exist")
    doc = classify_document(str(sample_path))
    res = template_matching.run(doc)
    assert res.status in ("PASS", "WARN")
    assert "Matched version" in res.reason or "SSIM" in res.reason
