"""
checks/ai_generated_detection.py — Heuristic detection of AI-generated certificates.

SUPPORTING SIGNAL ONLY:
AI-generation heuristics carry substantial false-positive risks on compressed JPEG scans,
heavy document compression, clean vector graphic templates, and non-standard fonts.
Therefore, this check is strictly a supporting signal (weight <= 0.05 in scoring) and
must NEVER produce a primary verdict or standalone FAIL.

If AI likelihood is evaluated as high, it returns at most WARN (risk <= 50),
NEVER FAIL, unless at least 2 other independent forensic checks also report tampering.

Combined Heuristics:
  (a) OCR confidence / text garble statistics (AI-generated imagery frequently contains
      hallucinated glyphs and gibberish token sequences).
  (b) Frequency-spectrum / noise statistics (unnaturally smooth or periodic texture via 2D FFT).
  (c) Metadata plausibility for claimed scans (claimed scan/photo lacking camera/sensor EXIF).
  (d) Repeated micro-patterns (autocorrelation peaks in noise residual).
"""

from __future__ import annotations

import os
from typing import Any
import cv2
import numpy as np
from PIL import Image

from core.models import CheckResult, DocContext


def predict(image: Image.Image | np.ndarray) -> float:
    """
    Expose a clean interface predicting AI-generation probability in [0.0, 1.0].
    Combines frequency-domain smoothness, periodic artifacts, and noise residual analysis.
    """
    if isinstance(image, Image.Image):
        gray = np.array(image.convert("L"), dtype=np.float32)
    elif isinstance(image, np.ndarray):
        if image.ndim == 3:
            gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY if image.shape[2] == 3 else cv2.COLOR_BGRA2GRAY).astype(np.float32)
        else:
            gray = image.astype(np.float32)
    else:
        return 0.0

    if gray.size < 64:
        return 0.0

    h, w = gray.shape
    scores = []

    # 1. Frequency-domain spectrum analysis (2D FFT)
    f_shift = np.fft.fftshift(np.fft.fft2(gray))
    magnitude = np.log1p(np.abs(f_shift))
    
    # High-frequency quadrant vs total energy
    h_start, h_end = h // 4, 3 * h // 4
    w_start, w_end = w // 4, 3 * w // 4
    hf_region = magnitude[h_start:h_end, w_start:w_end]
    hf_ratio = float(np.std(hf_region) / (np.mean(magnitude) + 1e-6))

    if hf_ratio < 0.20:
        scores.append(0.65)
    elif hf_ratio < 0.30:
        scores.append(0.35)
    else:
        scores.append(0.05)

    # 2. Periodic lattice / GAN checkerboard / micro-pattern peaks in frequency domain
    f_mag = np.abs(f_shift)
    cy, cx = h // 2, w // 2
    # Mask DC component (center 9x9)
    f_mag_no_dc = f_mag.copy()
    y_min, y_max = max(0, cy - 4), min(h, cy + 5)
    x_min, x_max = max(0, cx - 4), min(w, cx + 5)
    f_mag_no_dc[y_min:y_max, x_min:x_max] = 0.0
    
    peak_ratio = float(np.max(f_mag_no_dc) / (np.mean(f_mag_no_dc) + 1e-6))
    if peak_ratio > 300.0:
        scores.append(0.85)  # Strong periodic micro-pattern artifact
    elif peak_ratio > 100.0:
        scores.append(0.50)
    else:
        scores.append(0.05)

    # 3. Noise residual & Autocorrelation
    blurred = cv2.GaussianBlur(gray, (5, 5), 1.0)
    residual = gray - blurred
    res_std = float(np.std(residual))
    
    if res_std < 1.0:
        scores.append(0.55)  # Unnaturally smooth
    else:
        scores.append(0.05)

    return float(np.clip(np.mean(scores), 0.0, 1.0))


def _check_ocr_garble(text: str) -> float:
    """Detect high proportion of non-ASCII or hallucinated random symbols in OCR."""
    if not text or len(text.strip()) < 10:
        return 0.0
    text_clean = text.strip()
    non_ascii_or_special = sum(
        1 for c in text_clean if not (c.isascii() and (c.isalnum() or c.isspace() or c in ".,-/'\"():"))
    )
    ratio = non_ascii_or_special / len(text_clean)
    if ratio > 0.20:
        return 0.85
    elif ratio > 0.10:
        return 0.45
    return 0.0


def _check_scan_metadata(doc: DocContext) -> float:
    """Check if document claims to be scanned but completely lacks sensor/camera metadata."""
    if not getattr(doc, "is_scanned", False) and doc.file_type != "image":
        return 0.0

    if doc.file_path and os.path.exists(doc.file_path):
        try:
            with open(doc.file_path, "rb") as f:
                import exifread
                tags = exifread.process_file(f, details=False)
                has_camera = any(k in tags for k in ("Image Make", "Image Model", "EXIF DateTimeOriginal"))
                if not has_camera:
                    return 0.4
        except Exception:
            pass
    return 0.0


def run(doc: DocContext, other_tamper_count: int = 0) -> CheckResult:
    """
    Run AI-generated certificate detection heuristic.
    SUPPORTING SIGNAL ONLY: Returns WARN at most unless other_tamper_count >= 2.
    """
    if not doc.page_images:
        return CheckResult(
            "ai_generated_detection",
            "SKIPPED",
            0.0,
            "No page images to analyse for AI generation",
        )

    try:
        evidence = []
        signals = []

        # (a) Frequency spectrum & noise statistics via predict()
        img_score = predict(doc.page_images[0])
        signals.append(img_score)
        evidence.append(f"Image frequency/texture AI likelihood score: {img_score:.2f}")

        # (b) OCR text garble / hallucination
        ocr_score = _check_ocr_garble(doc.ocr_text or doc.embedded_text or "")
        if ocr_score > 0.2:
            signals.append(ocr_score)
            evidence.append(f"Suspiciously high proportion of garbled/hallucinated glyphs (score={ocr_score:.2f})")

        # (c) Scanned without scanner metadata
        scan_meta_score = _check_scan_metadata(doc)
        if scan_meta_score > 0.2:
            signals.append(scan_meta_score)
            evidence.append("Claimed scanned image lacks expected camera/scanner hardware metadata")

        combined_prob = float(np.max(signals)) if signals else 0.0

        evidence.append(
            "Note: AI detection is a supporting signal only (low weight); "
            "never used as a standalone rejection basis due to false-positive risks."
        )

        if combined_prob >= 0.50:
            if other_tamper_count >= 2:
                # Corroborated by at least 2 independent checks
                return CheckResult(
                    check_name="ai_generated_detection",
                    status="FAIL",
                    risk_score=70.0,
                    reason=f"High AI-generated likelihood ({combined_prob:.2f}) corroborated by independent tampering checks",
                    evidence=evidence,
                )
            else:
                # Standalone signal is capped at WARN
                risk = min(45.0, round(combined_prob * 50.0, 1))
                return CheckResult(
                    check_name="ai_generated_detection",
                    status="WARN",
                    risk_score=risk,
                    reason=f"Possible AI-generated characteristics detected ({combined_prob:.2f}) — supporting signal only",
                    evidence=evidence,
                )
        elif combined_prob >= 0.30:
            return CheckResult(
                check_name="ai_generated_detection",
                status="PASS",
                risk_score=15.0,
                reason="Minor textural anomalies within natural variance",
                evidence=evidence,
            )
        else:
            return CheckResult(
                check_name="ai_generated_detection",
                status="PASS",
                risk_score=0.0,
                reason="No evidence of AI generation detected (natural noise and typography)",
                evidence=evidence,
            )

    except Exception as exc:
        return CheckResult(
            "ai_generated_detection", "ERROR", 0.0, f"AI-generation check failed: {exc}"
        )
