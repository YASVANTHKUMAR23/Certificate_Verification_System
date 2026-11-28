"""
checks/image_forensics.py — Image manipulation detection.

Techniques:
1. Error Level Analysis (ELA): re-save at quality 90, amplify difference,
   compute per-block statistics. Outlier blocks are flagged as suspicious.
2. Block-wise noise inconsistency: measure noise-residual variance per 16x16
   block to detect spliced regions.
3. ORB copy-move detection: detect repeated image patches using keypoint
   self-matching (ignoring self-matches closer than N pixels).
4. JPEG block-grid misalignment: check 8x8 DCT grid edge discontinuities.

Reports suspicious regions as normalized coordinates [x, y, w, h].
"""

from __future__ import annotations

import io
import cv2
import numpy as np
from PIL import Image

from core.models import CheckResult, DocContext

_ELA_QUALITY = 90
_ELA_SCALE = 10
_BLOCK_SIZE = 16


def _ela_analysis(pil_img: Image.Image) -> tuple[float, list[list[float]]]:
    """
    Error Level Analysis with per-block statistics.
    Returns (mean_diff, list_of_normalized_suspicious_boxes).
    """
    w, h = pil_img.size
    buf = io.BytesIO()
    pil_img.save(buf, format="JPEG", quality=_ELA_QUALITY)
    buf.seek(0)
    re_img = Image.open(buf).convert("RGB")

    orig = np.array(pil_img.convert("RGB"), dtype=np.float32)
    comp = np.array(re_img, dtype=np.float32)
    diff = np.abs(orig - comp) * _ELA_SCALE
    diff_gray = np.mean(diff, axis=2)

    mean_val = float(np.mean(diff_gray))
    std_val = float(np.std(diff_gray))
    threshold = mean_val + 2.5 * max(std_val, 5.0)

    suspicious_boxes = []
    # Block-wise analysis
    for y in range(0, h - _BLOCK_SIZE, _BLOCK_SIZE):
        for x in range(0, w - _BLOCK_SIZE, _BLOCK_SIZE):
            block = diff_gray[y:y+_BLOCK_SIZE, x:x+_BLOCK_SIZE]
            if float(np.mean(block)) > threshold and float(np.var(block)) > 20.0:
                suspicious_boxes.append([x/w, y/h, _BLOCK_SIZE/w, _BLOCK_SIZE/h])

    return mean_val, suspicious_boxes


def _noise_residual_analysis(gray: np.ndarray) -> tuple[float, list[list[float]]]:
    """
    Compute noise residual via median filtering.
    Measure block-wise variance inconsistency across 16x16 blocks.
    """
    h, w = gray.shape
    blurred = cv2.medianBlur(gray, 3)
    residual = np.abs(gray.astype(np.float32) - blurred.astype(np.float32))

    block_vars = []
    blocks_meta = []
    for y in range(0, h - _BLOCK_SIZE, _BLOCK_SIZE):
        for x in range(0, w - _BLOCK_SIZE, _BLOCK_SIZE):
            blk = residual[y:y+_BLOCK_SIZE, x:x+_BLOCK_SIZE]
            v = float(np.var(blk))
            block_vars.append(v)
            blocks_meta.append((x, y, v))

    if not block_vars:
        return 0.0, []

    mean_v = float(np.mean(block_vars))
    std_v = float(np.std(block_vars))
    inconsistency = std_v

    suspicious_boxes = []
    if std_v > 8.0:
        thresh = mean_v + 2.5 * std_v
        for x, y, v in blocks_meta:
            if v > thresh:
                suspicious_boxes.append([x/w, y/h, _BLOCK_SIZE/w, _BLOCK_SIZE/h])

    return inconsistency, suspicious_boxes


def _copy_move_detection(gray: np.ndarray) -> tuple[int, list[list[float]]]:
    """
    ORB-based copy-move detection: find repeated keypoints within the image.
    Ignores keypoints closer than 35 pixels.
    """
    h, w = gray.shape
    orb = cv2.ORB_create(nfeatures=600)
    kps, descs = orb.detectAndCompute(gray, None)
    if descs is None or len(descs) < 15:
        return 0, []

    bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
    matches = bf.knnMatch(descs, descs, k=2)

    suspicious_pts = []
    for m_pair in matches:
        if len(m_pair) < 2:
            continue
        m1, m2 = m_pair
        # Ratio test
        if m1.distance < 0.75 * m2.distance:
            pt1 = kps[m1.queryIdx].pt
            pt2 = kps[m1.trainIdx].pt
            dist = np.hypot(pt1[0] - pt2[0], pt1[1] - pt2[1])
            if dist > 35.0:  # Regions at least 35px apart
                suspicious_pts.append(pt1)
                suspicious_pts.append(pt2)

    boxes = []
    if len(suspicious_pts) >= 6:
        for pt in suspicious_pts[:10]:
            bx = max(0.0, (pt[0] - 20) / w)
            by = max(0.0, (pt[1] - 20) / h)
            bw = min(1.0 - bx, 40.0 / w)
            bh = min(1.0 - by, 40.0 / h)
            boxes.append([bx, by, bw, bh])

    return len(suspicious_pts) // 2, boxes


def _jpeg_grid_misalignment(gray: np.ndarray) -> float:
    """Detect misalignment with standard 8x8 JPEG grid."""
    h, w = gray.shape
    if h < 32 or w < 32:
        return 0.0
    diff_h = np.abs(gray[1:, :] - gray[:-1, :])
    diff_w = np.abs(gray[:, 1:] - gray[:, :-1])
    grid_h = np.mean(diff_h[7::8, :]) if diff_h.shape[0] >= 8 else 0.0
    grid_w = np.mean(diff_w[:, 7::8]) if diff_w.shape[1] >= 8 else 0.0
    return float(grid_h + grid_w)


def run(doc: DocContext) -> CheckResult:
    if not doc.page_images:
        return CheckResult("image_forensics", "SKIPPED", 0.0, "No images to analyze", [], [])

    # Born-digital vector PDFs rendered to image should not be penalized by rasterizer high-contrast text edges
    is_digital_pdf = (doc.file_type == "pdf" and doc.is_born_digital)

    issues: list[str] = []
    regions: list[list[float]] = []
    risk = 0.0

    try:
        pil_img = doc.page_images[0].convert("RGB")
        gray = np.array(pil_img.convert("L"))

        # 1. Error Level Analysis (ELA)
        ela_val, ela_boxes = _ela_analysis(pil_img)
        # For born-digital vector PDFs, high-contrast text naturally triggers ELA difference; require substantial mean diff
        min_ela_val = 18.0 if is_digital_pdf else 12.0
        min_box_count = 250 if is_digital_pdf else 30
        if ela_val > min_ela_val or len(ela_boxes) > min_box_count:
            count = len(ela_boxes)
            issues.append(f"ELA mean={ela_val:.1f}, {count} suspicious high-error block(s) detected")
            risk += min(45.0, max(15.0, count * 0.5))
            regions.extend(ela_boxes[:8])

        # 2. Block-wise noise inconsistency (applicable primarily to scanned / camera photos)
        noise_var, noise_boxes = _noise_residual_analysis(gray)
        min_noise_var = 120.0 if is_digital_pdf else 15.0
        if noise_var > min_noise_var:
            issues.append(f"Block noise residual inconsistency σ={noise_var:.1f}")
            risk += min(35.0, (noise_var - min_noise_var) * 0.5)
            regions.extend(noise_boxes[:6])

        # 3. Copy-move detection
        cm_count, cm_boxes = _copy_move_detection(gray)
        if cm_count >= 5:
            issues.append(f"Copy-move: {cm_count} repeated feature clusters detected")
            risk += min(40.0, cm_count * 5.0)
            regions.extend(cm_boxes[:6])

        # 4. JPEG grid alignment (only applicable if input was a JPEG/image)
        if doc.file_type == "image":
            grid_score = _jpeg_grid_misalignment(gray)
            if grid_score > 35.0:
                issues.append(f"JPEG block grid discontinuity score: {grid_score:.1f}")
                risk += 15.0

    except Exception as exc:
        return CheckResult("image_forensics", "ERROR", 30.0, f"Image forensics error: {exc}", [], regions)

    risk = min(100.0, risk)

    if not issues:
        return CheckResult(
            "image_forensics", "PASS", 0.0,
            "No image tampering indicators (ELA clean, noise consistent)",
            [],
            [],
        )

    status = "WARN" if risk < 50 else "FAIL"
    return CheckResult("image_forensics", status, risk, "; ".join(issues[:3]), issues, regions)
