import pytest
from core.orchestrator import orchestrate
from core.models import DocContext, CheckResult, StageResult
from core import scoring


def test_verification_result_has_basis():
    doc = DocContext(
        file_path="dummy.pdf",
        file_name="dummy.pdf",
        file_hash="dummy",
        file_type="pdf",
        is_born_digital=True,
        has_text_layer=True,
        page_count=1,
        page_images=[],
        ocr_text="Demo University",
        embedded_text="Demo University",
        candidate_fields={},
        qr_codes=[],
        issuer_id=None,  # unknown issuer
        issuer_profile=None,
    )
    res = orchestrate(doc)
    assert hasattr(res, "basis")
    assert res.basis in {
        "CRYPTOGRAPHIC_SIGNATURE",
        "QR_VERIFIED",
        "NO_FORGERY_EVIDENCE",
        "FORGERY_EVIDENCE",
        "INSUFFICIENT_EVIDENCE",
    }
    # Unknown issuer must cap at SUSPICIOUS and INSUFFICIENT_EVIDENCE
    assert res.verdict != "GENUINE"
    assert res.basis == "INSUFFICIENT_EVIDENCE"
    assert res.needs_review is True


def test_scoring_escalation_rules():
    # 3 independent FAIL checks should escalate risk to >= 65
    checks = [
        CheckResult("logo_seal_verification", "FAIL", 70.0, "Mismatch"),
        CheckResult("signature_forensics", "FAIL", 70.0, "Mismatch"),
        CheckResult("template_matching", "FAIL", 65.0, "Mismatch"),
    ]
    s_res = scoring.compute_score(checks)
    assert hasattr(s_res, "escalations")
    assert len(s_res.escalations) > 0
    assert s_res.risk_score >= 65.0
    assert s_res.verdict == "FAKE"


def test_forensic_only_wording():
    doc = DocContext(
        file_path="dummy.pdf",
        file_name="dummy.pdf",
        file_hash="dummy",
        file_type="pdf",
        is_born_digital=True,
        has_text_layer=True,
        page_count=1,
        page_images=[],
        ocr_text="Demo University",
        embedded_text="Demo University",
        candidate_fields={"cert_id": "DU-100001", "name": "Alice Johnson"},
        qr_codes=[],
        issuer_id="demo_university",
        issuer_profile={"document_type": "academic_degree"},
    )
    res = orchestrate(doc)
    if res.route_taken == "Forensic" and res.verdict == "GENUINE":
        assert "not issuer-verified" in res.one_line_reason.lower()
