"""
core/orchestrator.py — Central verification orchestrator.

Inspects a DocContext, runs routes in order (A→B→C→D), short-circuits on
conclusive results, and returns a fully-populated VerificationResult.
"""

from __future__ import annotations

from core.models import DocContext, StageResult, VerificationResult
from core.routes import qr_route, registry_route, forensic_route


# Hard-override triggers in structured flags
_HARD_FAKE_FLAGS = {
    "REVOKED",
    "INVALID_SIGNATURE",
    "HASH_MISMATCH_KNOWN_ORIGINAL",
    "ID_REUSE_DIFFERENT_HOLDER",
}


def _get_conclusive_hard_fake(stage_trace: list[StageResult], flags: list[str]) -> str | None:
    """Return flag name if any conclusive stage set a hard fake flag."""
    for st in stage_trace:
        if st.conclusive and st.flags:
            for f in st.flags:
                if f in _HARD_FAKE_FLAGS:
                    return f
    for f in flags:
        if f in _HARD_FAKE_FLAGS:
            return f
    return None


def orchestrate(
    doc: DocContext,
    force_all: bool = False,
) -> VerificationResult:
    """
    Run routes in order. With force_all=True all routes run regardless of
    conclusive results (useful for testing/comparison).

    Returns a VerificationResult with a complete stage trace.
    """
    stage_trace: list[StageResult] = []
    check_results: list = []
    flags: list[str] = []
    final_verdict: str | None = None
    final_confidence: float = 0.0
    final_risk: float = 50.0
    route_taken: str = "Fallback"
    one_line_reason: str = "No conclusive result reached"
    short_circuited_by: str | None = None

    # ==================================================================
    # Route A: QR Verification
    # ==================================================================
    qr_tuple = qr_route.run(doc)
    # qr_route.run now returns (StageResult, []) tuple
    if isinstance(qr_tuple, tuple):
        qr_result, _ = qr_tuple
    else:
        qr_result = qr_tuple
    stage_trace.append(qr_result)

    # Collect any flags from QR stage
    for ev in qr_result.evidence:
        if "HIGH RISK" in ev or "flag" in ev.lower():
            flags.append(ev)

    if qr_result.conclusive and not force_all:
        final_verdict = qr_result.verdict
        final_confidence = qr_result.confidence
        final_risk = 5.0 if final_verdict == "GENUINE" else 95.0
        route_taken = "QR"
        one_line_reason = (
            "Verified via issuer QR link"
            if final_verdict == "GENUINE"
            else "QR verification failed or certificate revoked/not found"
        )
        short_circuited_by = "Route A: QR Verification"

        # Mark subsequent routes as skipped
        for name in ["Route B: Registry / Cryptographic", "Route C: Forensic"]:
            stage_trace.append(
                StageResult(
                    stage_name=name,
                    conclusive=False,
                    verdict=None,
                    confidence=0.0,
                    evidence=[],
                    skipped=True,
                    skip_reason=f"Short-circuited by {short_circuited_by}",
                )
            )
        # Hard override check
        override = _get_conclusive_hard_fake(stage_trace, flags)
        if override:
            final_verdict = "FAKE"
            one_line_reason = f"Hard override: {override}"

        res = _build_result(
            final_verdict, final_risk, final_confidence, route_taken,
            one_line_reason, stage_trace, check_results, flags,
            doc=doc,
        )
        _save_verified_hash(doc, final_verdict)
        return res

    # ==================================================================
    # Route B: Registry / Cryptographic
    # ==================================================================
    reg_result = registry_route.run(doc)
    stage_trace.append(reg_result)

    # Collect flags from stage
    if reg_result.flags:
        flags.extend(reg_result.flags)

    if reg_result.conclusive and not force_all:
        final_verdict = reg_result.verdict
        final_confidence = reg_result.confidence
        final_risk = 5.0 if final_verdict == "GENUINE" else 95.0
        route_taken = "Registry"
        one_line_reason = (
            "Verified via digital signature"
            if final_verdict == "GENUINE"
            else "Registry check failed — certificate revoked, not found, or signature invalid"
        )
        short_circuited_by = "Route B: Registry / Cryptographic"

        stage_trace.append(
            StageResult(
                stage_name="Route C: Forensic",
                conclusive=False,
                verdict=None,
                confidence=0.0,
                evidence=[],
                skipped=True,
                skip_reason=f"Short-circuited by {short_circuited_by}",
            )
        )

        override = _get_conclusive_hard_fake(stage_trace, flags)
        if override:
            final_verdict = "FAKE"
            one_line_reason = f"Hard override: {override}"

        res = _build_result(
            final_verdict, final_risk, final_confidence, route_taken,
            one_line_reason, stage_trace, check_results, flags,
            doc=doc,
        )
        _save_verified_hash(doc, final_verdict)
        return res

    # ==================================================================
    # Route C: Forensic
    # ==================================================================
    forensic_tuple = forensic_route.run(doc)
    # forensic_route.run returns (StageResult, list[CheckResult])
    if isinstance(forensic_tuple, tuple):
        forensic_result, check_results = forensic_tuple
    else:
        forensic_result = forensic_tuple
        check_results = []

    stage_trace.append(forensic_result)

    final_verdict = forensic_result.verdict
    final_confidence = forensic_result.confidence
    final_risk = _verdict_to_risk(final_verdict, forensic_result)
    route_taken = "Forensic"
    one_line_reason = f"Forensic analysis — {final_verdict.lower()} (risk score: {final_risk:.0f}/100)"

    # Hard override check across all stages
    override = _get_conclusive_hard_fake(stage_trace, flags)
    if override:
        final_verdict = "FAKE"
        one_line_reason = f"Hard override: {override}"

    # Enforce unknown issuer cap: cannot be GENUINE without cryptographic or trusted QR
    if not doc.issuer_id:
        if final_verdict == "GENUINE":
            final_verdict = "SUSPICIOUS"
            one_line_reason = "Unknown issuer — forensic evidence alone cannot prove authenticity"
            flags.append("UNKNOWN_ISSUER_CAPPED")

    res = _build_result(
        final_verdict, final_risk, final_confidence, route_taken,
        one_line_reason, stage_trace, check_results, flags,
        doc=doc,
    )
    _save_verified_hash(doc, final_verdict)
    return res


def _save_verified_hash(doc: DocContext, verdict: str) -> None:
    try:
        from core import db
        import imagehash
        phash_str = ""
        if doc and doc.page_images:
            phash_str = str(imagehash.phash(doc.page_images[0]))
        cert_id = (doc.candidate_fields.get("cert_id") or "").strip()
        holder = (doc.candidate_fields.get("name") or "").strip()
        db.store_verified_hash(
            file_hash=doc.file_hash,
            phash=phash_str,
            cert_id=cert_id,
            holder_name=holder,
            verdict=verdict,
        )
    except Exception:
        pass


def _verdict_to_risk(verdict: str, forensic_result: StageResult) -> float:
    """Extract risk score from forensic stage evidence string."""
    for ev in forensic_result.evidence:
        if "Weighted risk score:" in ev:
            try:
                return float(ev.split(":")[1].split("/")[0].strip())
            except (IndexError, ValueError):
                pass
    # Fallback mapping
    return {"GENUINE": 15.0, "SUSPICIOUS": 50.0, "FAKE": 80.0}.get(verdict, 50.0)


def _determine_basis(
    verdict: str,
    route_taken: str,
    stage_trace: list[StageResult],
    flags: list[str],
    doc: DocContext | None,
) -> str:
    """
    Determine the verification basis from allowed values:
    - CRYPTOGRAPHIC_SIGNATURE
    - QR_VERIFIED
    - NO_FORGERY_EVIDENCE
    - FORGERY_EVIDENCE
    - INSUFFICIENT_EVIDENCE
    """
    if verdict == "FAKE":
        return "FORGERY_EVIDENCE"

    if route_taken == "QR" and verdict == "GENUINE":
        return "QR_VERIFIED"

    for st in stage_trace:
        if st.stage_name == "Route B: Registry / Cryptographic" and st.conclusive and st.verdict == "GENUINE":
            if any("digital signature" in ev.lower() and "valid" in ev.lower() for ev in st.evidence):
                return "CRYPTOGRAPHIC_SIGNATURE"
            return "NO_FORGERY_EVIDENCE"

    if doc and not doc.issuer_id:
        return "INSUFFICIENT_EVIDENCE"

    if any("QR_UNTRUSTED_DOMAIN" in f for f in flags):
        return "INSUFFICIENT_EVIDENCE"

    if verdict == "GENUINE":
        return "NO_FORGERY_EVIDENCE"

    if verdict == "SUSPICIOUS":
        if any("LOCAL_REGISTRY_MATCH" in f for f in flags):
            return "NO_FORGERY_EVIDENCE"
        return "INSUFFICIENT_EVIDENCE"

    return "INSUFFICIENT_EVIDENCE"


def _build_result(
    verdict: str,
    risk_score: float,
    confidence: float,
    route_taken: str,
    one_line_reason: str,
    stage_trace: list[StageResult],
    check_results: list,
    flags: list[str],
    doc: DocContext | None = None,
) -> VerificationResult:
    """
    Finalize the VerificationResult, applying Route D (fallback) logic:
    if confidence is low or verdict is contradictory, flag for manual review.
    """
    needs_review = False
    review_reason = ""

    if any("QR_UNTRUSTED_DOMAIN" in f or "QR points to non-issuer" in f for f in flags):
        needs_review = True
        review_reason = "QR domain mismatch with otherwise clean forensics"
        if verdict == "GENUINE":
            verdict = "SUSPICIOUS"
            one_line_reason = "Untrusted or lookalike QR domain detected"
    elif not doc or not doc.issuer_id:
        needs_review = True
        review_reason = "Unknown issuer — forensic evidence alone cannot prove authenticity"
        if verdict == "GENUINE":
            verdict = "SUSPICIOUS"
    elif confidence < 0.5 and verdict != "FAKE":
        needs_review = True
        review_reason = "Low-confidence result — manual review recommended"
    elif verdict == "SUSPICIOUS":
        needs_review = True
        review_reason = review_reason or "Suspicious result — manual review recommended"

    basis = _determine_basis(verdict, route_taken, stage_trace, flags, doc)

    # Standardize output wording for forensic-only findings
    if route_taken == "Forensic" and verdict == "GENUINE":
        one_line_reason = "No evidence of tampering; matches known issuer pattern (not issuer-verified)"
    elif basis == "INSUFFICIENT_EVIDENCE" and verdict == "SUSPICIOUS" and (not doc or not doc.issuer_id):
        one_line_reason = "Unable to conclusively verify this certificate. Manual review required."

    regions_of_concern = []
    if check_results:
        for cr in check_results:
            if hasattr(cr, "regions_of_concern") and cr.regions_of_concern:
                regions_of_concern.extend(cr.regions_of_concern)

    return VerificationResult(
        verdict=verdict,
        basis=basis,
        risk_score=risk_score,
        confidence=confidence,
        route_taken=route_taken,
        one_line_reason=one_line_reason,
        stage_trace=stage_trace,
        check_results=check_results,
        flags=flags,
        needs_review=needs_review,
        review_reason=review_reason,
        regions_of_concern=regions_of_concern,
    )
