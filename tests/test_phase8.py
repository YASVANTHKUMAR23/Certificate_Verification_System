import os
from pathlib import Path
import pytest
from tools.calibrate import run_calibration
from tools.make_tampered import generate_tampered_variants, setup_directories

CALIB_DIR = Path(__file__).parent.parent / "calibration"


def test_make_tampered_and_manifest():
    setup_directories()
    generate_tampered_variants()
    manifest = CALIB_DIR / "manifest.csv"
    assert manifest.exists()
    content = manifest.read_text(encoding="utf-8")
    assert "swapped_name" in content
    assert "TAMPERED" in content


def test_calibration_generates_report():
    setup_directories()
    generate_tampered_variants()
    run_calibration()
    report = CALIB_DIR / "calibration_report.txt"
    assert report.exists()
    text = report.read_text(encoding="utf-8")
    assert "FAR:" in text
    assert "F1 Score:" in text
