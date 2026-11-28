"""
core/scoring.py — Evidence-based weighted scoring for Route C.

Computes a risk score (0–100) from CheckResult objects using weights defined
in config.yaml. Applies verdict thresholds to produce GENUINE/SUSPICIOUS/FAKE.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from core.models import CheckResult, ScoringResult

# ---------------------------------------------------------------------------
# Load config once
# ---------------------------------------------------------------------------

_CFG_PATH = Path(__file__).parent.parent / "config.yaml"
with open(_CFG_PATH) as _f:
    _CFG = yaml.safe_load(_f)

WEIGHTS: dict[str, float] = _CFG.get("weights", {})
THRESHOLDS: dict[str, int] = _CFG.get("thresholds", {"genuine_max": 30, "suspicious_max": 60})

# Map status strings that are non-scoring (skip them)
_SKIP_STATUSES = {"SKIPPED", "ERROR"}

# Score to assign per status when present
_STATUS_SCORES: dict[str, float] = {
    "PASS": 0.0,
    "WARN": 40.0,
    "FAIL": 100.0,
    "SIMULATED": 20.0,  # low-weight placeholder
}


def compute_score(check_results: list[CheckResult]) -> ScoringResult:
    """
    Weighted average of risk scores from all non-skipped checks.

    If fewer than 4 checks produced real results, marks low_confidence=True
    and sets confidence proportionally lower.
    """
    total_weight = 0.0
    weighted_sum = 0.0
    weights_used: dict[str, float] = {}

    active_count = 0

    for cr in check_results:
        if cr.status in _SKIP_STATUSES:
            continue  # excluded from scoring

        weight = WEIGHTS.get(cr.check_name, 0.0)
        if weight == 0.0:
            continue  # check not in config → skip

        # Use the check's own risk_score (0–100); clamp to valid range
        score = max(0.0, min(100.0, cr.risk_score))
        weighted_sum += weight * score
        total_weight += weight
        weights_used[cr.check_name] = weight
        active_count += 1

    if total_weight == 0.0:
        # No checks ran at all — maximum uncertainty
        return ScoringResult(
            risk_score=50.0,
            verdict="SUSPICIOUS",
            confidence=0.1,
            low_confidence=True,
            weights_used={},
        )

    risk_score = weighted_sum / total_weight

    # Confidence: higher when more checks ran, lower when many skipped
    low_confidence = active_count < 4
    # Base confidence on fraction of total possible weight that was covered
    max_possible_weight = sum(WEIGHTS.values()) or 1.0
    weight_coverage = min(1.0, total_weight / max_possible_weight)
    confidence = round(0.3 + 0.7 * weight_coverage, 2)
    if low_confidence:
        confidence = round(confidence * 0.6, 2)

    # -----------------------------------------------------------------------
    # Configurable Risk Escalation Rules
    # -----------------------------------------------------------------------
    escalations: list[str] = []
    esc_cfg = _CFG.get("escalation", {})

    fail_checks = [cr for cr in check_results if cr.status == "FAIL"]
    error_checks = [cr for cr in check_results if cr.status == "ERROR"]

    # Rule: Error count triggers low confidence
    max_errors = esc_cfg.get("max_errors_low_confidence", 3)
    if len(error_checks) > max_errors:
        low_confidence = True
        confidence = min(confidence, 0.40)
        escalations.append(f"Low confidence: {len(error_checks)} checks failed with ERROR (threshold: >{max_errors})")

    # Rule 1: A single severe FAIL with risk >= 80 escalates total risk
    severe_fails = [cr for cr in fail_checks if cr.risk_score >= 80.0]
    single_severe_min = esc_cfg.get("single_severe_fail_min_risk", 65.0)
    if severe_fails and risk_score < single_severe_min:
        names = ", ".join(cr.check_name for cr in severe_fails)
        risk_score = single_severe_min
        escalations.append(f"Escalated to {risk_score:.0f} due to severe check failure: {names}")

    # Rule 2: 3+ independent FAIL checks escalates to at least 65 (FAKE)
    three_fails_min = esc_cfg.get("three_or_more_fails_min_risk", 65.0)
    two_fails_min = esc_cfg.get("two_or_more_fails_min_risk", 45.0)
    if len(fail_checks) >= 3:
        if risk_score < three_fails_min:
            risk_score = three_fails_min
        escalations.append(f"Risk escalation rule triggered: 3+ independent FAIL checks ({len(fail_checks)} failed)")
    elif len(fail_checks) >= 2:
        if risk_score < two_fails_min:
            risk_score = two_fails_min
        escalations.append(f"Risk escalation rule triggered: 2 independent FAIL checks ({len(fail_checks)} failed)")

    # Rule 3: Metadata editing evidence combined with logo, template, signature, or image_forensics failure
    meta_cr = next((cr for cr in check_results if cr.check_name == "metadata"), None)
    visual_tamper = any(cr.check_name in ("logo_seal_verification", "signature_forensics", "template_matching", "image_forensics") and cr.status in ("WARN", "FAIL") for cr in check_results)
    meta_vis_min = esc_cfg.get("metadata_plus_visual_tamper_min_risk", 61.0)
    if meta_cr and meta_cr.risk_score >= 40.0 and visual_tamper and risk_score < meta_vis_min:
        risk_score = meta_vis_min
        escalations.append(f"Escalated to {risk_score:.0f}: editing metadata detected alongside visual tampering")

    # Rule 4: Text layer replacement or text over image
    tl_cr = next((cr for cr in check_results if cr.check_name == "text_layer_consistency"), None)
    pdf_cr = next((cr for cr in check_results if cr.check_name == "pdf_forensics"), None)
    tl_min = esc_cfg.get("text_layer_replacement_min_risk", 65.0)
    if ((tl_cr and tl_cr.status == "FAIL") or (pdf_cr and any("over image" in e.lower() for e in pdf_cr.evidence))) and risk_score < tl_min:
        risk_score = tl_min
        escalations.append(f"Escalated to {risk_score:.0f}: text-layer replacement or image text overlay detected")

    # Apply verdict thresholds
    genuine_max = THRESHOLDS.get("genuine_max", 30)
    suspicious_max = THRESHOLDS.get("suspicious_max", 60)

    if risk_score <= genuine_max:
        verdict = "GENUINE"
    elif risk_score <= suspicious_max:
        verdict = "SUSPICIOUS"
    else:
        verdict = "FAKE"

    return ScoringResult(
        risk_score=round(risk_score, 1),
        verdict=verdict,
        confidence=confidence,
        low_confidence=low_confidence,
        weights_used=weights_used,
        escalations=escalations,
    )
