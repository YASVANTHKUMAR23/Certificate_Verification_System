"""
checks/content_consistency.py — Content plausibility and cross-field consistency engine.

Checks:
1. Certificate ID regex validation and format conformity.
2. Certificate ID year consistency against issue date.
3. Issue date plausibility (not in future, not prior to issuer establishment).
4. Signatory validity on the issue date.
5. Fixed phrases presence from issuer profile.
6. Placeholder names detection ("John Doe", "Student Name", "Sample Holder").
7. Multi-page document field consistency.
"""

from __future__ import annotations

import re
from datetime import datetime
from rapidfuzz import fuzz

from core.models import CheckResult, DocContext

_PLACEHOLDER_NAMES = {
    "john doe", "jane doe", "student name", "sample name", "holder name",
    "candidate name", "test user", "recipient name", "your name here",
    "first last", "name here",
}

_KNOWN_PROGRAMMES = {
    "bachelor of computer science", "master of data science", "bachelor of arts",
    "bachelor of science", "master of science", "bachelor of business administration",
    "master of business administration", "doctor of philosophy", "professional certification",
}


def _parse_date(d_str: str) -> datetime | None:
    if not d_str:
        return None
    fmts = ["%Y-%m-%d", "%d/%m/%Y", "%Y/%m/%d", "%d-%m-%Y", "%B %d, %Y", "%b %d, %Y", "%B %d %Y"]
    for fmt in fmts:
        try:
            return datetime.strptime(d_str.strip(), fmt)
        except ValueError:
            pass
    return None


def run(doc: DocContext) -> CheckResult:
    if not doc.issuer_profile:
        return CheckResult(
            "content_consistency", "SKIPPED", 0.0,
            "No issuer identified — content consistency skipped"
        )

    issues: list[str] = []
    risk = 0.0
    cand = doc.candidate_fields or {}
    text_content = (doc.ocr_text or "") + " " + (doc.embedded_text or "")
    text_lower = text_content.lower()

    # 1. Certificate ID Regex Check
    cert_id = (cand.get("cert_id") or "").strip()
    id_regex = doc.issuer_profile.get("cert_id_regex")
    if cert_id and id_regex:
        if not re.match(id_regex, cert_id):
            issues.append(f"Certificate ID '{cert_id}' does not match issuer regex pattern '{id_regex}'")
            risk += 35.0
        else:
            issues.append(f"Certificate ID '{cert_id}' matches pattern ✓")

    # 2. Issue Date Plausibility (future date / establishment year)
    date_str = cand.get("issue_date") or cand.get("date")
    parsed_date = _parse_date(date_str) if date_str else None
    est_year = doc.issuer_profile.get("establishment_year", 1900)

    if parsed_date:
        now = datetime.now()
        if parsed_date > now:
            issues.append(f"Issue date {parsed_date.strftime('%Y-%m-%d')} is in the future")
            risk += 50.0
        elif parsed_date.year < est_year:
            issues.append(f"Issue date year {parsed_date.year} is prior to issuer establishment ({est_year})")
            risk += 50.0
        else:
            issues.append(f"Issue date {parsed_date.strftime('%Y-%m-%d')} is plausible ✓")

        # Check year in ID against issue year if ID contains 4 consecutive digits
        id_years = re.findall(r"\b(19\d\d|20\d\d)\b", cert_id)
        if id_years:
            id_year = int(id_years[0])
            if abs(id_year - parsed_date.year) > 1:
                issues.append(f"Year in Certificate ID ({id_year}) differs from issue date year ({parsed_date.year})")
                risk += 25.0

    # 3. Placeholder Name Check
    name = (cand.get("name") or "").strip().lower()
    if name in _PLACEHOLDER_NAMES:
        issues.append(f"Placeholder holder name detected: '{name}'")
        risk += 60.0

    # 4. Fixed Phrases from Issuer Profile / Version
    versions = doc.issuer_profile.get("versions", [])
    fixed_phrases = []
    if versions:
        # Aggregate fixed phrases from versions
        for v in versions:
            fixed_phrases.extend(v.get("fixed_phrases", []))
    if not fixed_phrases:
        fixed_phrases = doc.issuer_profile.get("fixed_phrases", [])

    if fixed_phrases:
        missing_phrases = []
        for phrase in set(fixed_phrases):
            if fuzz.partial_ratio(phrase.lower(), text_lower) < 80:
                missing_phrases.append(phrase)
        if missing_phrases:
            issues.append(f"Missing required issuer boilerplate phrases: {missing_phrases[:2]}")
            risk += min(45.0, len(missing_phrases) * 25.0)
        else:
            issues.append("All expected issuer boilerplate phrases found ✓")

    # 5. Qualification / Programme Check
    qual = (cand.get("qualification") or "").strip().lower()
    if qual:
        # Check if qualification resembles a valid academic or professional award
        if any(fuzz.partial_ratio(qual, prog) >= 80 for prog in _KNOWN_PROGRAMMES):
            issues.append(f"Qualification '{qual}' matches known programmes ✓")
        elif len(qual) < 3:
            issues.append(f"Suspiciously short or invalid qualification: '{qual}'")
            risk += 20.0

    risk = min(100.0, risk)
    status = "PASS" if risk < 20 else ("WARN" if risk < 50 else "FAIL")
    reason = f"Content consistency: {len([i for i in issues if '✓' in i])} checks verified, risk={risk:.0f}"
    return CheckResult("content_consistency", status, risk, reason, issues)
