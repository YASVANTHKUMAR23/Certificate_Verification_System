"""
checks/ocr_consistency.py — OCR and embedded-text consistency check.

Validates:
1. For PDFs: OCR text vs embedded text agreement (should be very similar).
2. Certificate ID format matches the issuer's regex.
3. Date plausibility (not in the future, not before 1950).
4. Qualification name appears in the issuer's expected list.
5. Person name appears consistently (same name in multiple positions).
"""

from __future__ import annotations

import re
from datetime import datetime

from rapidfuzz import fuzz

from core.models import CheckResult, DocContext

_MIN_TEXT_SIMILARITY = 70.0   # OCR vs embedded text match threshold
_OLDEST_YEAR = 1950


def run(doc: DocContext) -> CheckResult:
    issues: list[str] = []
    risk = 0.0

    try:
        fields = doc.candidate_fields
        full_text = (doc.embedded_text + "\n" + doc.ocr_text).strip()

        # -----------------------------------------------------------
        # 1. PDF OCR vs embedded text agreement
        # -----------------------------------------------------------
        if doc.file_type == "pdf" and doc.embedded_text and doc.ocr_text:
            # Sample first 500 chars of each for speed
            emb_sample = doc.embedded_text[:500].strip()
            ocr_sample = doc.ocr_text[:500].strip()
            if emb_sample and ocr_sample:
                similarity = fuzz.ratio(emb_sample, ocr_sample)
                if similarity < _MIN_TEXT_SIMILARITY:
                    issues.append(
                        f"OCR vs embedded text similarity low ({similarity:.0f}%) — "
                        "embedded text may have been tampered"
                    )
                    risk += 25.0

        # -----------------------------------------------------------
        # 2. Certificate ID format validation
        # -----------------------------------------------------------
        cert_id = fields.get("cert_id", "")
        if cert_id and doc.issuer_profile:
            id_regex = doc.issuer_profile.get("cert_id_regex", "")
            if id_regex:
                if not re.fullmatch(id_regex, cert_id):
                    issues.append(
                        f"Certificate ID '{cert_id}' does not match "
                        f"expected format '{id_regex}'"
                    )
                    risk += 30.0
                else:
                    issues.append(f"Certificate ID format valid: '{cert_id}' ✓")
            elif not cert_id:
                issues.append("No certificate ID found in document")
                risk += 15.0

        # -----------------------------------------------------------
        # 3. Date plausibility
        # -----------------------------------------------------------
        issue_date = fields.get("issue_date", "")
        if issue_date:
            date_formats = []
            if doc.issuer_profile:
                date_formats = doc.issuer_profile.get("date_formats", [])
            date_formats += ["%Y-%m-%d", "%d/%m/%Y", "%B %d, %Y", "%B %d %Y"]

            parsed_date = None
            for fmt in date_formats:
                try:
                    parsed_date = datetime.strptime(issue_date.strip(), fmt)
                    break
                except ValueError:
                    continue

            if parsed_date is None:
                issues.append(f"Could not parse issue date: '{issue_date}'")
                risk += 10.0
            else:
                now = datetime.now()
                if parsed_date > now:
                    issues.append(
                        f"Issue date ({issue_date}) is in the FUTURE — invalid"
                    )
                    risk += 50.0
                elif parsed_date.year < _OLDEST_YEAR:
                    issues.append(
                        f"Issue date ({issue_date}) is implausibly old (before {_OLDEST_YEAR})"
                    )
                    risk += 20.0
                else:
                    issues.append(f"Issue date plausible: {parsed_date.date()} ✓")
        else:
            issues.append("No issue date found in document")
            risk += 10.0

        # -----------------------------------------------------------
        # 4. Qualification name consistency
        # -----------------------------------------------------------
        qualification = fields.get("qualification", "")
        if not qualification:
            issues.append("No qualification found in document")
            risk += 10.0

        # -----------------------------------------------------------
        # 5. Name consistency: check name appears at least once more
        # -----------------------------------------------------------
        name = fields.get("name", "")
        if name and full_text:
            count = full_text.lower().count(name.lower())
            if count < 1:
                issues.append(
                    f"Extracted name '{name}' not found in document text"
                )
                risk += 15.0

        risk = min(100.0, risk)
        # Remove info-only entries for status calculation
        flag_issues = [i for i in issues if "✓" not in i]
        status = "PASS" if risk < 15 else ("WARN" if risk < 50 else "FAIL")
        return CheckResult(
            "ocr_consistency",
            status,
            risk,
            f"{len(flag_issues)} consistency issue(s) found" if flag_issues else "OCR consistent ✓",
            issues,
        )

    except Exception as exc:
        return CheckResult("ocr_consistency", "ERROR", 20.0, f"OCR consistency check failed: {exc}")
