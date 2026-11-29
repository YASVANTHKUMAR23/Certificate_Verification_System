"""
core/four_rule_verifier.py — 4-Rule Universal Certificate Verification Engine.

Implements the streamlined 4-rule verification flow:
  Rule 4 (First): QR Code Verification — if QR is present and verified, short-circuit to GENUINE/FAKE.
  Rule 1: Enhanced AI-Generated Certificate Detection (FFT, noise residual, OCR garble, micro-patterns).
  Rule 2: Modification / Editing Detection (ELA, metadata editing tools, PDF/text-layer tampering).
  Rule 3: Issuer Pattern Matching — matches against known issuer templates; if no template exists,
          skips and intimates on the report.

Outputs a simple, human-readable report dictionary and formatted text summary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from core.intake import classify_document
from core.models import DocContext
from core.routes import qr_route
from checks import (
    ai_generated_detection,
    image_forensics,
    metadata,
    pdf_forensics,
    template_matching,
    text_layer_consistency,
)


@dataclass
class RuleOutcome:
    rule_number: int
    rule_name: str
    status: str          # PASS, FAIL, WARN, SKIPPED
    detail: str
    risk_score: float = 0.0


@dataclass
class FourRuleReport:
    file_name: str
    issuer_detected: str
    final_verdict: str   # GENUINE, FAKE, SUSPICIOUS
    short_circuited_by_qr: bool
    rules: list[RuleOutcome] = field(default_factory=list)
    summary: str = ""

    def to_text(self) -> str:
        lines = [
            "============================================================",
            "           CERTIFICATE VERIFICATION REPORT (4-RULE)         ",
            "============================================================",
            f"File           : {self.file_name}",
            f"Issuer         : {self.issuer_detected}",
            f"Final Verdict  : {self.final_verdict}",
            f"QR Short-Circuit: {'Yes' if self.short_circuited_by_qr else 'No'}",
            "------------------------------------------------------------",
        ]
        for r in self.rules:
            lines.append(f"Rule {r.rule_number} [{r.status:<7}] {r.rule_name}")
            lines.append(f"   -> {r.detail}")
        lines.append("------------------------------------------------------------")
        lines.append(f"Summary: {self.summary}")
        lines.append("============================================================")
        return "\n".join(lines)


def verify_four_rules(file_path: str, issuer_id: Optional[str] = None) -> FourRuleReport:
    """
    Run the 4-rule verification pipeline on a certificate file (PDF, JPG, PNG).
    """
    doc: DocContext = classify_document(file_path, issuer_id=issuer_id)
    issuer_label = (
        doc.issuer_profile.get("display_name", doc.issuer_id)
        if doc.issuer_profile
        else "Unknown / Not in Template Library"
    )

    rules_out: list[RuleOutcome] = []

    # ------------------------------------------------------------------
    # RULE 4 (First): QR Code Verification (Short-circuit)
    # ------------------------------------------------------------------
    if doc.qr_codes:
        qr_res, _ = qr_route.run(doc)
        if qr_res.conclusive:
            verdict = qr_res.verdict or "SUSPICIOUS"
            status = "PASS" if verdict == "GENUINE" else "FAIL"
            rules_out.append(
                RuleOutcome(
                    rule_number=4,
                    rule_name="QR Code Verification",
                    status=status,
                    detail=f"QR verified via issuer link -> {verdict}. ({'; '.join(qr_res.evidence[:2])})",
                    risk_score=0.0 if verdict == "GENUINE" else 95.0,
                )
            )
            return FourRuleReport(
                file_name=doc.file_name,
                issuer_detected=issuer_label,
                final_verdict=verdict,
                short_circuited_by_qr=True,
                rules=rules_out,
                summary=f"Verified directly via QR code link ({verdict}). Other checks skipped.",
            )
        else:
            rules_out.append(
                RuleOutcome(
                    rule_number=4,
                    rule_name="QR Code Verification",
                    status="WARN",
                    detail="QR code found but could not be verified online; proceeding to Rules 1-3.",
                    risk_score=20.0,
                )
            )
    else:
        rules_out.append(
            RuleOutcome(
                rule_number=4,
                rule_name="QR Code Verification",
                status="SKIPPED",
                detail="No QR code found in certificate; proceeding to Rules 1-3.",
                risk_score=0.0,
            )
        )

    # ------------------------------------------------------------------
    # RULE 1: Enhanced AI-Generated Certificate Detection
    # ------------------------------------------------------------------
    ai_res = ai_generated_detection.run(doc)
    ai_prob = 0.0
    if doc.page_images:
        ai_prob = ai_generated_detection.predict(doc.page_images[0])
    ai_is_fake = ai_res.status == "FAIL" or ai_prob >= 0.65
    rules_out.append(
        RuleOutcome(
            rule_number=1,
            rule_name="AI-Generated Detection",
            status="FAIL" if ai_is_fake else ("WARN" if ai_res.status == "WARN" else "PASS"),
            detail=f"{ai_res.reason} (AI probability={ai_prob:.2f})",
            risk_score=max(ai_res.risk_score, ai_prob * 100.0 if ai_is_fake else ai_res.risk_score),
        )
    )

    # ------------------------------------------------------------------
    # RULE 2: Modification / Editing Detection
    # ------------------------------------------------------------------
    mod_checks = [image_forensics.run(doc), metadata.run(doc)]
    if doc.file_type == "pdf":
        mod_checks.append(pdf_forensics.run(doc))
        mod_checks.append(text_layer_consistency.run(doc))

    mod_fails = [c for c in mod_checks if c.status == "FAIL"]
    mod_warns = [c for c in mod_checks if c.status == "WARN"]
    max_mod_risk = max((c.risk_score for c in mod_checks), default=0.0)

    if mod_fails:
        mod_status = "FAIL"
        mod_detail = "Modifications detected: " + "; ".join(f"{c.check_name}: {c.reason}" for c in mod_fails)
    elif mod_warns:
        mod_status = "WARN"
        mod_detail = "Minor editing signals: " + "; ".join(f"{c.check_name}: {c.reason}" for c in mod_warns)
    else:
        mod_status = "PASS"
        mod_detail = "No tampering or editing artifacts detected."

    rules_out.append(
        RuleOutcome(
            rule_number=2,
            rule_name="Modification / Editing Detection",
            status=mod_status,
            detail=mod_detail,
            risk_score=max_mod_risk,
        )
    )

    # ------------------------------------------------------------------
    # RULE 3: Issuer Pattern Matching
    # ------------------------------------------------------------------
    if not doc.issuer_profile or not doc.issuer_profile.get("template_path"):
        rules_out.append(
            RuleOutcome(
                rule_number=3,
                rule_name="Issuer Pattern Matching",
                status="SKIPPED",
                detail="No template available for this issuer in the library — skipped.",
                risk_score=0.0,
            )
        )
        pattern_status = "SKIPPED"
    else:
        tmpl_res = template_matching.run(doc)
        pattern_status = tmpl_res.status
        rules_out.append(
            RuleOutcome(
                rule_number=3,
                rule_name="Issuer Pattern Matching",
                status=tmpl_res.status,
                detail=tmpl_res.reason,
                risk_score=tmpl_res.risk_score,
            )
        )

    # ------------------------------------------------------------------
    # Final Verdict Aggregation
    # ------------------------------------------------------------------
    if ai_is_fake or mod_status == "FAIL" or pattern_status == "FAIL":
        final_verdict = "FAKE"
        summary = "Certificate failed one or more core integrity rules (AI / Modification / Pattern)."
    elif mod_status == "WARN" or pattern_status == "WARN":
        final_verdict = "SUSPICIOUS"
        summary = "Minor anomalies detected; manual review recommended."
    elif pattern_status == "SKIPPED":
        final_verdict = "GENUINE"
        summary = "No AI generation or modification detected. (Issuer template not in library — pattern check skipped.)"
    else:
        final_verdict = "GENUINE"
        summary = "Passed AI-generation, modification, and issuer pattern checks."

    return FourRuleReport(
        file_name=doc.file_name,
        issuer_detected=issuer_label,
        final_verdict=final_verdict,
        short_circuited_by_qr=False,
        rules=rules_out,
        summary=summary,
    )
