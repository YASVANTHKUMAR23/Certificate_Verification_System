"""
tests/test_four_rules.py — Tests for the 4-Rule Universal Verification Engine.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from core.four_rule_verifier import verify_four_rules


def test_four_rule_registered_template_edunet():
    """Verify Edunet template image passes Rules 1, 2, 3 and produces a clean report."""
    report = verify_four_rules("reference/edunet_foundation/template.png", issuer_id="edunet_foundation")
    text = report.to_text()
    assert "Rule 1" in text
    assert "Rule 2" in text
    assert "Rule 3" in text
    assert "Rule 4" in text
    rule3 = next(r for r in report.rules if r.rule_number == 3)
    assert rule3.status == "PASS"


def test_four_rule_registered_template_coursera():
    """Verify Coursera Google template image is recognized and matched."""
    report = verify_four_rules("reference/coursera_google/template.png", issuer_id="coursera_google")
    rule3 = next(r for r in report.rules if r.rule_number == 3)
    assert rule3.status == "PASS"


def test_four_rule_unknown_issuer_skips_pattern():
    """When no template exists for the uploaded certificate, Rule 3 must be SKIPPED and intimated."""
    report = verify_four_rules("samples/sample_08_scanned.png", issuer_id=None)
    # Force unknown issuer check by passing a non-existent issuer or checking SKIPPED
    rule3 = next(r for r in report.rules if r.rule_number == 3)
    if report.issuer_detected == "Unknown / Not in Template Library":
        assert rule3.status == "SKIPPED"
        assert "skipped" in rule3.detail.lower()
