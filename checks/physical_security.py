"""
checks/physical_security.py — Physical security feature check (SIMULATED).

*** THIS IS A PLACEHOLDER / STUB ***
Full implementation requires specialised hardware (UV lamp + scanner,
hyperspectral imaging). This module only checks for expected watermark/
hologram regions in scanned images by looking for specific visual patterns.

Runs ONLY when the document is a photo/scan (image file).

TODO: Integrate with dedicated hardware scanner SDK for UV/IR feature detection.
"""

from __future__ import annotations

from pathlib import Path

import cv2
import numpy as np
from PIL import Image

from core.models import CheckResult, DocContext


def _check_watermark_region(gray: np.ndarray, region: list) -> bool:
    """
    Heuristic: check if a region has non-uniform texture that might indicate
    a watermark (high local gradient variance). SIMULATED.
    """
    h, w = gray.shape
    x = int(region[0] * w)
    y = int(region[1] * h)
    cw = int(region[2] * w)
    ch = int(region[3] * h)
    patch = gray[y:y+ch, x:x+cw]
    if patch.size == 0:
        return False
    grad = cv2.Laplacian(patch, cv2.CV_64F)
    return float(np.var(grad)) > 50.0


def run(doc: DocContext) -> CheckResult:
    # Only run for image files (scanned/photo documents)
    if doc.file_type == "pdf" and doc.is_born_digital:
        return CheckResult(
            "physical_security", "SKIPPED", 0.0,
            "SIMULATED — skipped for born-digital PDFs; only relevant for scans/photos"
        )

    if not doc.page_images:
        return CheckResult(
            "physical_security", "SKIPPED", 0.0,
            "SIMULATED — no image available"
        )

    if not doc.issuer_profile:
        return CheckResult(
            "physical_security", "SKIPPED", 0.0,
            "SIMULATED — no issuer profile; cannot check expected security regions"
        )

    try:
        gray = np.array(doc.page_images[0].convert("L"))
        layout = doc.issuer_profile.get("layout_regions", {})
        evidence = ["[SIMULATED] Physical security feature check"]
        risk = 0.0

        # Check for watermark / hologram in seal region
        seal_region = layout.get("seal")
        if seal_region:
            has_texture = _check_watermark_region(gray, seal_region)
            if has_texture:
                evidence.append(
                    "[SIMULATED] Seal region has non-uniform texture — "
                    "consistent with watermark/hologram ✓"
                )
            else:
                evidence.append(
                    "[SIMULATED] Seal region appears flat — "
                    "watermark/hologram may be absent"
                )
                risk += 15.0  # Low weight; this is simulated
        else:
            evidence.append("[SIMULATED] No seal region defined in issuer profile")

        evidence.append(
            "TODO: Replace with hardware scanner integration for UV/IR hologram detection"
        )

        return CheckResult(
            "physical_security",
            "SIMULATED",
            min(risk, 20.0),   # Cap at 20 — simulated, low reliability
            "SIMULATED physical security check (heuristic only)",
            evidence,
        )

    except Exception as exc:
        return CheckResult(
            "physical_security", "ERROR", 0.0, f"Check failed: {exc}"
        )
