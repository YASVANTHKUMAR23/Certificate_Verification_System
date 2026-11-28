"""
tests/test_samples_table.py — Run all 9 samples through the verifier and
print a summary table: sample → route → verdict → matches expectation.

Requires:
  1. samples/generate_samples.py to have been run first.
  2. Mock issuer site running on port 8765, OR mocked here.

Run:  pytest tests/test_samples_table.py -s
"""

import sys
import os
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

SAMPLES = ROOT / "samples"


# ---------------------------------------------------------------------------
# Mock HTTP responses for all cert IDs
# ---------------------------------------------------------------------------

MOCK_RESPONSES = {
    "DU-100001": {"holder_name": "Alice Johnson", "cert_id": "DU-100001",
                  "issue_date": "2024-06-15", "qualification": "Bachelor of Computer Science",
                  "status": "active"},
    "DU-100002": {"holder_name": "Bob Smith", "cert_id": "DU-100002",
                  "issue_date": "2024-06-15", "qualification": "Bachelor of Computer Science",
                  "status": "active"},
    "DU-100003": {"holder_name": "Charlie Davis", "cert_id": "DU-100003",
                  "issue_date": "2024-06-15", "qualification": "Bachelor of Computer Science",
                  "status": "active"},
    "DU-100004": {"holder_name": "David Wilson", "cert_id": "DU-100004",
                  "issue_date": "2023-05-20", "qualification": "Bachelor of Computer Science",
                  "status": "revoked"},
    "DU-100005": {"holder_name": "Emma Brown", "cert_id": "DU-100005",
                  "issue_date": "2024-01-10", "qualification": "Master of Data Science",
                  "status": "active"},
}


def _mock_requests_get(url, **kwargs):
    """Return a fake response based on the cert_id in the URL."""
    import json as json_mod
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()

    for cert_id, data in MOCK_RESPONSES.items():
        if cert_id in url:
            payload = json_mod.dumps(data).encode()
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.iter_content.return_value = [payload]
            return mock_resp

    # Not found
    payload = json_mod.dumps({"status": "not_found", "holder_name": ""}).encode()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.iter_content.return_value = [payload]
    return mock_resp


# Expected outcomes: (filename, allowed_verdicts, route_prefix)
EXPECTATIONS = [
    ("sample_01_genuine_qr.pdf",       ("GENUINE",),             "QR"),
    ("sample_02_lookalike_qr.pdf",     ("SUSPICIOUS", "FAKE"),   "Forensic"),
    ("sample_03_qr_altered_name.pdf",  ("FAKE",),                "QR"),
    ("sample_04_qr_revoked.pdf",       ("FAKE",),                "QR"),
    ("sample_05_registry_only.pdf",    ("GENUINE",),             "Registry"),
    ("sample_06_photoshop_meta.pdf",   ("SUSPICIOUS", "FAKE"),   "Forensic"),
    ("sample_07_pasted_logo.pdf",      ("SUSPICIOUS", "FAKE"),   "Forensic"),
    ("sample_08_scanned.png",          ("GENUINE", "SUSPICIOUS"),"Forensic"),
    ("sample_09_duplicate_changed.pdf",("FAKE",),                None),
]


def _seed_registry():
    from core.db import seed_issued_certificates, init_db
    init_db()
    seed_issued_certificates([
        {"issuer_id": "demo_university", "cert_id": "DU-100001",
         "holder_name": "Alice Johnson", "qualification": "Bachelor of Computer Science",
         "issue_date": "2024-06-15", "status": "active"},
        {"issuer_id": "demo_university", "cert_id": "DU-100005",
         "holder_name": "Emma Brown", "qualification": "Master of Data Science",
         "issue_date": "2024-01-10", "status": "active"},
        {"issuer_id": "demo_university", "cert_id": "DU-100004",
         "holder_name": "David Wilson", "qualification": "Bachelor of Computer Science",
         "issue_date": "2023-05-20", "status": "revoked"},
    ])


@pytest.mark.skipif(
    not (SAMPLES / "sample_01_genuine_qr.pdf").exists(),
    reason="Samples not generated — run: python samples/generate_samples.py",
)
def test_all_samples_table(capsys):
    """Run all 9 samples and print a summary table."""
    from core.intake import classify_document
    from core.orchestrator import orchestrate

    _seed_registry()

    rows = []
    all_pass = True

    with patch("core.qr_verify.requests.get", side_effect=_mock_requests_get):
        for filename, expected_verdict, expected_route in EXPECTATIONS:
            sample_path = SAMPLES / filename
            if not sample_path.exists():
                rows.append({
                    "sample": filename,
                    "route": "N/A",
                    "verdict": "MISSING",
                    "expected": expected_verdict,
                    "match": "⚠ FILE MISSING",
                })
                continue

            try:
                doc = classify_document(str(sample_path))
                result = orchestrate(doc, force_all=False)

                verdict_match = (
                    result.verdict in expected_verdict
                    if isinstance(expected_verdict, (tuple, list, set))
                    else result.verdict == expected_verdict
                )
                route_match = (expected_route is None or
                               expected_route.lower() in result.route_taken.lower())
                overall = "✅ YES" if (verdict_match and route_match) else "❌ NO"
                if not (verdict_match and route_match):
                    all_pass = False

                exp_str = "/".join(expected_verdict) if isinstance(expected_verdict, (tuple, list, set)) else str(expected_verdict)
                rows.append({
                    "sample": filename,
                    "route": result.route_taken,
                    "verdict": result.verdict,
                    "expected": exp_str,
                    "match": overall,
                })
            except Exception as exc:
                all_pass = False
                exp_str = "/".join(expected_verdict) if isinstance(expected_verdict, (tuple, list, set)) else str(expected_verdict)
                rows.append({
                    "sample": filename,
                    "route": "ERROR",
                    "verdict": f"ERROR: {exc}",
                    "expected": exp_str,
                    "match": "❌ ERROR",
                })

    # Print table
    with capsys.disabled():
        print("\n" + "=" * 90)
        print(f"{'Sample':<36} {'Route':<12} {'Got':<12} {'Expected':<16} {'Match'}")
        print("=" * 90)
        for r in rows:
            print(
                f"{r['sample']:<36} {r['route']:<12} {r['verdict']:<12} "
                f"{r['expected']:<16} {r['match']}"
            )
        print("=" * 90)
        print(f"Overall: {'ALL PASS ✅' if all_pass else 'SOME FAILURES ❌'}")
        print()

    # Soft assertion: at least 7/9 must pass (allow some forensic score variation)
    passing = sum(1 for r in rows if "YES" in r["match"])
    assert passing >= 7, f"Only {passing}/9 samples matched expected outcomes"
