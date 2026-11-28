"""
checks/text_layer_consistency.py — Comparison of embedded text layer against rendered OCR.

For born-digital PDFs, compares the embedded text layer with OCR of the rendered page.
Large disagreement in key fields (name, cert_id, issue_date) indicates that text
was overlaid on top of an existing PDF or modified without updating both representations.

Returns FAIL with risk >= 65 if key fields disagree.
"""

from __future__ import annotations

from rapidfuzz import fuzz
from core.models import CheckResult, DocContext


def run(doc: DocContext) -> CheckResult:
    # Only applicable for born-digital PDFs with both layers
    if doc.file_type != "pdf" or not doc.is_born_digital:
        return CheckResult(
            "text_layer_consistency", "SKIPPED", 0.0,
            "Skipped: not a born-digital PDF", [], []
        )

    emb_text = (doc.embedded_text or "").strip()
    ocr_text = (doc.ocr_text or "").strip()

    if not emb_text or not ocr_text:
        return CheckResult(
            "text_layer_consistency", "SKIPPED", 0.0,
            "Skipped: missing embedded text or rendered OCR text layer", [], []
        )

    issues: list[str] = []
    regions: list[list[float]] = []
    risk = 0.0

    # 1. Overall text layer similarity
    overall_ratio = fuzz.token_sort_ratio(emb_text.lower(), ocr_text.lower())
    if overall_ratio < 65:
        issues.append(f"Overall text layer disagreement: similarity {overall_ratio:.0f}% < 65%")
        risk += 40.0

    # 2. Check key fields (name, cert_id, issue_date)
    fields = doc.candidate_fields or {}
    key_fields = ["name", "cert_id", "issue_date"]
    critical_mismatch = False

    for k in key_fields:
        val = (fields.get(k) or "").strip()
        if not val or len(val) < 2:
            continue

        in_emb = val.lower() in emb_text.lower() or fuzz.partial_ratio(val.lower(), emb_text.lower()) >= 85
        in_ocr = val.lower() in ocr_text.lower() or fuzz.partial_ratio(val.lower(), ocr_text.lower()) >= 85

        if in_emb and not in_ocr:
            issues.append(f"Field '{k}' ('{val}') present in embedded PDF text but missing in rendered OCR image")
            risk += 50.0
            critical_mismatch = True
        elif in_ocr and not in_emb:
            issues.append(f"Field '{k}' ('{val}') visible in rendered OCR image but missing from embedded PDF text layer (overlaid text)")
            risk += 60.0
            critical_mismatch = True

    if critical_mismatch:
        risk = max(risk, 75.0)

    risk = min(100.0, risk)

    if not issues:
        return CheckResult(
            "text_layer_consistency", "PASS", 0.0,
            f"Embedded text and rendered OCR agree ({overall_ratio:.0f}% similarity)",
            [f"Similarity: {overall_ratio:.0f}%"],
            [],
        )

    status = "FAIL" if risk >= 60 else "WARN"
    return CheckResult(
        "text_layer_consistency", status, risk,
        f"{len(issues)} text layer discrepancy(ies) detected",
        issues,
        regions,
    )
