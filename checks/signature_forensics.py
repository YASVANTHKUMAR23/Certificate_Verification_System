"""
checks/signature_forensics.py — Signature region authenticity check.

Crops the signature region from the document, compares it to the issuer's
reference signature using SSIM and ORB, and flags pixel-identical signatures
reused across stored certificates (clone detection).
"""

from __future__ import annotations

from pathlib import Path

import cv2
import numpy as np
from PIL import Image

from core.models import CheckResult, DocContext

_SSIM_THRESHOLD = 0.75   # Very high match → possible cloned signature
_SSIM_LOW = 0.30         # Very low match → signature might be absent/fake
_ORB_MIN = 10


def _ssim_simple(a: np.ndarray, b: np.ndarray) -> float:
    """Lightweight SSIM on two grayscale arrays (skimage optional)."""
    try:
        from skimage.metrics import structural_similarity as ssim
        b_r = cv2.resize(b, (a.shape[1], a.shape[0]))
        score, _ = ssim(a, b_r, full=True)
        return float(score)
    except ImportError:
        # Fallback: normalized cross-correlation
        a_f = a.astype(np.float32)
        b_r = cv2.resize(b, (a.shape[1], a.shape[0])).astype(np.float32)
        denom = (np.std(a_f) * np.std(b_r) * a_f.size + 1e-6)
        return float(np.sum((a_f - a_f.mean()) * (b_r - b_r.mean())) / denom)


def _crop_region(img: np.ndarray, region: list) -> np.ndarray:
    """Crop using normalized [x, y, w, h] region spec."""
    h, w = img.shape[:2]
    x = int(region[0] * w)
    y = int(region[1] * h)
    cw = int(region[2] * w)
    ch = int(region[3] * h)
    return img[y:y+ch, x:x+cw]


def run(doc: DocContext) -> CheckResult:
    if not doc.issuer_profile:
        return CheckResult(
            "signature_forensics", "SKIPPED", 0.0,
            "No issuer — signature check skipped"
        )

    sig_path = doc.issuer_profile.get("signature_path", "")
    if not sig_path or not Path(sig_path).exists():
        return CheckResult(
            "signature_forensics", "SKIPPED", 0.0,
            f"Reference signature not found: {sig_path}"
        )

    if not doc.page_images:
        return CheckResult(
            "signature_forensics", "SKIPPED", 0.0, "No page image"
        )

    try:
        doc_gray = np.array(doc.page_images[0].convert("L"))
        ref_gray = np.array(Image.open(sig_path).convert("L"))

        issues: list[str] = []
        risk = 0.0

        # Crop signature region if layout defined
        layout = doc.issuer_profile.get("layout_regions", {})
        sig_region = layout.get("signature")
        if sig_region:
            doc_sig = _crop_region(doc_gray, sig_region)
        else:
            # Fall back to bottom-right quadrant
            h, w = doc_gray.shape
            doc_sig = doc_gray[h//2:, w//2:]

        # --- SSIM comparison ---
        ssim_val = _ssim_simple(ref_gray, doc_sig)

        if ssim_val > _SSIM_THRESHOLD:
            issues.append(
                f"Signature SSIM very high ({ssim_val:.3f}) — possible pixel-identical clone"
            )
            risk += 30.0
        elif ssim_val < _SSIM_LOW:
            issues.append(
                f"Signature SSIM very low ({ssim_val:.3f}) — signature absent or fake"
            )
            risk += 50.0
        else:
            issues.append(f"Signature SSIM reasonable ({ssim_val:.3f}) ✓")

        # --- ORB matching ---
        orb = cv2.ORB_create(nfeatures=200)
        _, des_ref = orb.detectAndCompute(ref_gray, None)
        _, des_doc = orb.detectAndCompute(doc_sig, None)
        match_count = 0
        if des_ref is not None and des_doc is not None:
            bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
            matches = bf.match(des_ref, des_doc)
            match_count = len(matches)
        if match_count < _ORB_MIN:
            issues.append(f"Low ORB signature match: {match_count} < {_ORB_MIN}")
            risk += 20.0
        else:
            issues.append(f"ORB signature match: {match_count} features ✓")

        risk = min(100.0, risk)
        status = "PASS" if risk < 20 else ("WARN" if risk < 50 else "FAIL")
        return CheckResult(
            "signature_forensics", status, risk,
            f"Signature SSIM={ssim_val:.2f}, ORB={match_count} matches",
            issues,
        )

    except Exception as exc:
        return CheckResult("signature_forensics", "ERROR", 30.0, f"Check failed: {exc}")
