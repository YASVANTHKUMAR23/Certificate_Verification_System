"""
checks/template_matching.py — Compare document against the issuer's reference template.

Three-step comparison:
1. Aspect ratio check (tolerance ±5%).
2. Structural Similarity Index (SSIM) against the reference template image.
3. ORB feature matching for keypoint overlap.

Skipped when no issuer is identified or no template image is available.
"""

from __future__ import annotations

from pathlib import Path

import cv2
import numpy as np
from PIL import Image

from core.models import CheckResult, DocContext

_SSIM_THRESHOLD = 0.60       # Below this → low visual match
_ORB_MIN_MATCHES = 15        # Fewer → low structural similarity
_ASPECT_TOLERANCE = 0.05     # ±5% acceptable aspect ratio difference


def _ssim_score(img_a: np.ndarray, img_b: np.ndarray) -> float:
    """
    Compute mean SSIM between two grayscale images.
    Resizes img_b to match img_a's dimensions.
    """
    from skimage.metrics import structural_similarity as ssim  # type: ignore
    h, w = img_a.shape
    b_resized = cv2.resize(img_b, (w, h))
    score, _ = ssim(img_a, b_resized, full=True)
    return float(score)


def _orb_match_count(img_a: np.ndarray, img_b: np.ndarray) -> int:
    """ORB feature matching between two grayscale images."""
    orb = cv2.ORB_create(nfeatures=500)
    kp_a, des_a = orb.detectAndCompute(img_a, None)
    kp_b, des_b = orb.detectAndCompute(img_b, None)
    if des_a is None or des_b is None:
        return 0
    bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
    matches = bf.match(des_a, des_b)
    return len([m for m in matches if m.distance < 60])


def run(doc: DocContext) -> CheckResult:
    if not doc.issuer_profile:
        return CheckResult(
            "template_matching", "SKIPPED", 0.0,
            "No issuer identified — template comparison skipped"
        )

    if not doc.page_images:
        return CheckResult(
            "template_matching", "SKIPPED", 0.0, "No page image available"
        )

    try:
        doc_pil = doc.page_images[0].convert("L")
        doc_np = np.array(doc_pil)

        # Multi-version resolution: check all versions if defined
        versions = doc.issuer_profile.get("versions", [])
        best_version = None
        best_ssim = -1.0
        best_orb = 0
        best_issues = []
        best_risk = 100.0

        templates_to_test = []
        if versions:
            for v in versions:
                vid = v.get("version_id")
                # Check version directory
                v_tpl = Path("reference") / (doc.issuer_id or "") / vid / "template.png"
                if v_tpl.exists():
                    templates_to_test.append((vid, str(v_tpl), v))
        if not templates_to_test:
            # Fall back to root template_path
            tpl_path = doc.issuer_profile.get("template_path", "")
            if tpl_path and Path(tpl_path).exists():
                templates_to_test.append(("default", tpl_path, {}))

        if not templates_to_test:
            return CheckResult(
                "template_matching", "SKIPPED", 0.0,
                "No template images found for issuer"
            )

        for vid, tpath, v_meta in templates_to_test:
            ref_pil = Image.open(tpath).convert("L")
            ref_np = np.array(ref_pil)

            issues: list[str] = []
            risk = 0.0

            # 1. Aspect ratio
            ref_ar = ref_pil.width / ref_pil.height
            doc_ar = doc_pil.width / doc_pil.height
            ar_diff = abs(ref_ar - doc_ar) / ref_ar
            if ar_diff > _ASPECT_TOLERANCE:
                issues.append(
                    f"Aspect ratio mismatch: template={ref_ar:.2f} doc={doc_ar:.2f} (diff={ar_diff*100:.1f}%)"
                )
                risk += 20.0

            # 2. SSIM
            ssim_val = _ssim_score(ref_np, doc_np)
            if ssim_val < _SSIM_THRESHOLD:
                issues.append(f"Low SSIM with template ({vid}): {ssim_val:.3f} < {_SSIM_THRESHOLD}")
                risk += max(0.0, ((_SSIM_THRESHOLD - ssim_val) / _SSIM_THRESHOLD) * 50.0)
            else:
                issues.append(f"SSIM OK ({vid}): {ssim_val:.3f}")

            # 3. ORB keypoints
            orb_count = _orb_match_count(ref_np, doc_np)
            if orb_count < _ORB_MIN_MATCHES:
                issues.append(f"Low ORB feature match: {orb_count} < {_ORB_MIN_MATCHES} required")
                risk += min(30.0, ((_ORB_MIN_MATCHES - orb_count) / _ORB_MIN_MATCHES) * 30.0)
            else:
                issues.append(f"ORB features match: {orb_count} matches")

            # Weight scaling by specimen count (low specimen count reduces confidence)
            spec_count = v_meta.get("specimen_count", 5)
            if spec_count < 3:
                issues.append(f"Warning: Low specimen count ({spec_count} < 3) in reference profile")
                risk = risk * 0.7  # reduce impact on risk

            if ssim_val > best_ssim:
                best_ssim = ssim_val
                best_orb = orb_count
                best_version = vid
                best_issues = issues
                best_risk = risk

        best_risk = min(100.0, best_risk)
        status = "PASS" if best_risk < 20 else ("WARN" if best_risk < 50 else "FAIL")
        reason = f"Matched version '{best_version}': SSIM={best_ssim:.2f}, ORB={best_orb} matches"
        return CheckResult("template_matching", status, best_risk, reason, best_issues)

    except Exception as exc:
        return CheckResult("template_matching", "ERROR", 30.0, f"Template matching failed: {exc}")
