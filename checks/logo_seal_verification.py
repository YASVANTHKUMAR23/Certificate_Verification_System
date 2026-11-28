"""
checks/logo_seal_verification.py — Logo and seal presence/authenticity check.

Multi-scale OpenCV template matching for the issuer's reference logo and seal.
Flags missing or low-confidence matches.
"""

from __future__ import annotations

from pathlib import Path

import cv2
import numpy as np
from PIL import Image

from core.models import CheckResult, DocContext

_MATCH_THRESHOLD = 0.65   # Min normalized cross-correlation score (0–1)
_SCALES = [0.5, 0.75, 1.0, 1.25, 1.5]   # Multi-scale search


def _multiscale_match(haystack_gray: np.ndarray, needle_gray: np.ndarray) -> float:
    """
    Multi-scale template matching. Returns the best match score (0–1).
    Resizes the needle at each scale and runs normalized cross-correlation.
    """
    best_score = 0.0
    for scale in _SCALES:
        h = max(1, int(needle_gray.shape[0] * scale))
        w = max(1, int(needle_gray.shape[1] * scale))
        if h > haystack_gray.shape[0] or w > haystack_gray.shape[1]:
            continue
        resized = cv2.resize(needle_gray, (w, h))
        result = cv2.matchTemplate(haystack_gray, resized, cv2.TM_CCOEFF_NORMED)
        _, max_val, _, _ = cv2.minMaxLoc(result)
        best_score = max(best_score, float(max_val))
    return best_score


def _load_gray(path: str) -> np.ndarray | None:
    """Load an image file as a grayscale numpy array."""
    p = Path(path)
    if not p.exists():
        return None
    img = Image.open(p).convert("L")
    return np.array(img)


def run(doc: DocContext) -> CheckResult:
    if not doc.issuer_profile:
        return CheckResult(
            "logo_seal_verification", "SKIPPED", 0.0,
            "No issuer identified — logo/seal check skipped"
        )

    if not doc.page_images:
        return CheckResult(
            "logo_seal_verification", "SKIPPED", 0.0, "No page image available"
        )

    try:
        doc_gray = np.array(doc.page_images[0].convert("L"))
        issues: list[str] = []
        risk = 0.0

        for asset_key, label in [("logo_path", "Logo"), ("seal_path", "Seal")]:
            asset_path = doc.issuer_profile.get(asset_key, "")
            if not asset_path:
                issues.append(f"{label}: no reference path configured")
                continue

            ref_gray = _load_gray(asset_path)
            if ref_gray is None or ref_gray.size < 64:
                # Missing reference assets must produce SKIPPED, not proof of forgery
                issues.append(f"{label}: reference asset missing at {asset_path} (skipped)")
                continue

            score = _multiscale_match(doc_gray, ref_gray)
            if score >= _MATCH_THRESHOLD:
                issues.append(f"{label}: found (match score={score:.2f} ≥ {_MATCH_THRESHOLD}) ✓")
            else:
                issues.append(
                    f"{label}: NOT found or low confidence (score={score:.2f} < {_MATCH_THRESHOLD}) ✗"
                )
                risk += 35.0

        risk = min(100.0, risk)
        status = "PASS" if risk == 0 else ("WARN" if risk < 50 else "FAIL")
        reason = f"{len([i for i in issues if '✓' in i])} of 2 assets matched"
        return CheckResult("logo_seal_verification", status, risk, reason, issues)

    except Exception as exc:
        return CheckResult(
            "logo_seal_verification", "ERROR", 30.0, f"Logo/seal check failed: {exc}"
        )
