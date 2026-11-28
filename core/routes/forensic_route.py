"""
core/routes/forensic_route.py — Route C: Forensic check runner.

Selects the appropriate subset of the 12 forensic checks based on file type
and issuer document-type profile, runs them (each wrapped in try/except),
and aggregates the results through scoring.py.
"""

from __future__ import annotations

import importlib

from core import registry, scoring
from core.models import CheckResult, DocContext, StageResult

# All 12 check module names (must match checks/<name>.py)
_ALL_CHECKS = [
    "pdf_forensics",
    "image_forensics",
    "ai_generated_detection",
    "template_matching",
    "logo_seal_verification",
    "signature_forensics",
    "font_typography",
    "metadata",
    "hash_analysis",
    "duplicate_detection",
    "ocr_consistency",
    "text_layer_consistency",
    "content_consistency",
    "physical_security",
]

# Always skip pdf_forensics for images; always skip physical_security unless image
_PDF_ONLY = {"pdf_forensics", "text_layer_consistency"}
_IMAGE_SCAN_ONLY = {"physical_security"}


def _select_checks(doc: DocContext) -> list[str]:
    """
    Return the ordered list of check names to run, based on file type
    and the document-type profile from the issuer registry.
    """
    # Start from the doc-type profile's relevant_checks list
    if doc.issuer_profile:
        doc_type = doc.issuer_profile.get("document_type", "unknown")
    else:
        doc_type = "unknown"

    profile = registry.get_document_type_profile(doc_type)
    relevant: list[str] = profile.get("relevant_checks", _ALL_CHECKS)

    selected = []
    for name in _ALL_CHECKS:
        if name not in relevant:
            continue
        # PDF-only checks: skip for images
        if name in _PDF_ONLY and doc.file_type != "pdf":
            continue
        # physical_security: only for scanned photos (images)
        if name in _IMAGE_SCAN_ONLY and doc.file_type == "pdf" and doc.is_born_digital:
            continue
        selected.append(name)

    return selected


def run(doc: DocContext) -> StageResult:
    """
    Run the selected forensic checks and produce a scored StageResult.
    Each check is imported lazily and wrapped in try/except.
    """
    selected = _select_checks(doc)
    check_results: list[CheckResult] = []

    for check_name in _ALL_CHECKS:
        if check_name not in selected:
            # Explicitly mark as skipped
            check_results.append(
                CheckResult(
                    check_name=check_name,
                    status="SKIPPED",
                    risk_score=0.0,
                    reason=f"Not applicable for this document type ({doc.file_type})",
                )
            )
            continue

        try:
            mod = importlib.import_module(f"checks.{check_name}")
            result: CheckResult = mod.run(doc)
        except Exception as exc:
            result = CheckResult(
                check_name=check_name,
                status="ERROR",
                risk_score=50.0,
                reason=f"Check crashed: {exc}",
                evidence=[str(exc)],
            )

        check_results.append(result)

    # Aggregate via weighted scoring
    score_result = scoring.compute_score(check_results)

    # Build evidence summary from individual check results
    evidence = [
        f"[{cr.status}] {cr.check_name}: {cr.reason} (risk={cr.risk_score:.0f})"
        for cr in check_results
        if cr.status != "SKIPPED"
    ]
    evidence.append(
        f"Weighted risk score: {score_result.risk_score:.1f}/100 → {score_result.verdict}"
    )
    if score_result.low_confidence:
        evidence.append(
            "⚠ Low confidence: fewer than 4 checks produced results"
        )

    return StageResult(
        stage_name="Route C: Forensic",
        conclusive=True,
        verdict=score_result.verdict,
        confidence=score_result.confidence,
        evidence=evidence,
    ), check_results
