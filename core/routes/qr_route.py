"""
core/routes/qr_route.py — Route A: QR / verification-link route (Phase 4 upgraded).

Checks EVERY QR code on the document:
- Prefers the first trusted QR that returns a conclusive result.
- If any untrusted/lookalike QR is found, sets QR_UNTRUSTED_DOMAIN flag.
- If both a trusted (genuine) and an untrusted QR exist → SUSPICIOUS.
- Unreachable site → inconclusive with QR_UNVERIFIABLE.
- Returns (StageResult, list[CheckResult-like dicts]) for orchestrator consumption.
"""

from __future__ import annotations

from dataclasses import field as dc_field

from core.models import DocContext, StageResult
from core import qr_verify


def run(doc: DocContext) -> tuple[StageResult, list]:
    """
    Attempt QR-based verification over all QR codes.

    Returns a tuple (StageResult, []) — the empty list keeps the same interface
    as forensic_route which returns (StageResult, check_results).
    conclusive=True when we get a definitive verdict (GENUINE or FAKE).
    conclusive=False when we can't decide (inconclusive or no URL QR found).
    """
    if not doc.qr_codes:
        return StageResult(
            stage_name="Route A: QR Verification",
            conclusive=False,
            verdict=None,
            confidence=0.0,
            evidence=[],
            skipped=True,
            skip_reason="No QR code or barcode found in document",
        ), []

    all_evidence: list[str] = []
    flags: list[str] = []
    has_url_qr = False

    trusted_outcome: str | None = None      # outcome from a trusted QR
    trusted_evidence: list[str] = []
    untrusted_seen: bool = False            # any untrusted/lookalike QR found
    inconclusive_count: int = 0

    for qr in doc.qr_codes:
        data: str = qr.get("data", "").strip()
        all_evidence.append(f"QR payload: {data[:120]}")

        # --- URL QR code ---
        if data.startswith("http://") or data.startswith("https://"):
            has_url_qr = True
            outcome, ev = qr_verify.verify_url(data, doc)
            all_evidence.extend(ev)

            if outcome == "UNTRUSTED":
                untrusted_seen = True
                if "QR_UNTRUSTED_DOMAIN" not in flags:
                    flags.append("QR_UNTRUSTED_DOMAIN")
                flags.append("QR points to non-issuer / lookalike domain — HIGH RISK")

            elif outcome == "GENUINE":
                if trusted_outcome is None:
                    trusted_outcome = "GENUINE"
                    trusted_evidence = list(ev)

            elif outcome == "FAKE":
                if trusted_outcome is None:
                    trusted_outcome = "FAKE"
                    trusted_evidence = list(ev)
                # FAKE from a trusted domain is conclusive; check remaining for untrusted only
                # but we don't short-circuit so we scan ALL for untrusted detection

            elif outcome == "INCONCLUSIVE":
                inconclusive_count += 1
                if "QR_UNVERIFIABLE" not in flags:
                    flags.append("QR_UNVERIFIABLE")
                all_evidence.append("QR present but verification site unreachable or unparseable")

        else:
            # Raw certificate ID or signed token — handled by registry route
            all_evidence.append(f"Non-URL QR payload (passed to registry route): {data[:60]}")

    # --- Determine final outcome ---

    if trusted_outcome == "GENUINE":
        if untrusted_seen:
            # Genuine from trusted QR, but untrusted QR also present → SUSPICIOUS
            combined_evidence = all_evidence + [
                "⚠ Untrusted QR code also found on document — verdict downgraded to SUSPICIOUS"
            ] + flags
            return StageResult(
                stage_name="Route A: QR Verification",
                conclusive=True,
                verdict="SUSPICIOUS",
                confidence=0.75,
                evidence=combined_evidence,
                flags=flags,
            ), []
        else:
            # Clean genuine — no untrusted QR
            return StageResult(
                stage_name="Route A: QR Verification",
                conclusive=True,
                verdict="GENUINE",
                confidence=0.97,
                evidence=all_evidence,
                flags=[],
            ), []

    elif trusted_outcome == "FAKE":
        # Determine specific fake flags
        fake_flags = list(flags)
        for e in all_evidence:
            if "revok" in e.lower():
                if "REVOKED" not in fake_flags:
                    fake_flags.append("REVOKED")
                break
        if not any(f in ("REVOKED",) for f in fake_flags):
            fake_flags.append("QR_FIELD_MISMATCH")
        return StageResult(
            stage_name="Route A: QR Verification",
            conclusive=True,
            verdict="FAKE",
            confidence=0.97,
            evidence=all_evidence,
            flags=fake_flags,
        ), []

    # No conclusive trusted QR result
    combined_evidence = all_evidence + flags
    return StageResult(
        stage_name="Route A: QR Verification",
        conclusive=False,
        verdict=None,
        confidence=0.0,
        evidence=combined_evidence,
        skipped=not has_url_qr,
        skip_reason="No URL QR code found" if not has_url_qr else "",
        flags=flags,
    ), []
