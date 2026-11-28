"""
core/intake.py — Stage 0: Intake and document classification.

Computes SHA-256, detects file type, rasterizes PDFs, runs OCR,
detects QR codes / barcodes, and extracts candidate fields.
Returns a DocContext consumed by all later stages.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Optional

import fitz                    # PyMuPDF
import pytesseract
import yaml
from PIL import Image
from pyzbar import pyzbar

from core.models import DocContext
from core import registry

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

_CFG_PATH = Path(__file__).parent.parent / "config.yaml"
with open(_CFG_PATH) as _f:
    _CFG = yaml.safe_load(_f)

_OCR_CFG = _CFG.get("ocr", {})
_DPI = _OCR_CFG.get("dpi", 200)
_TESS_CFG = _OCR_CFG.get("tesseract_config", "--oem 3 --psm 6")

# Supported image extensions
_IMG_EXTS = {".jpg", ".jpeg", ".png", ".bmp", ".tiff", ".tif", ".webp"}


# ---------------------------------------------------------------------------
# SHA-256
# ---------------------------------------------------------------------------

def compute_sha256(file_path: str) -> str:
    """Compute SHA-256 hex digest of a file in streaming chunks."""
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# QR / barcode detection
# ---------------------------------------------------------------------------

def detect_qr_codes(images: list) -> list[dict]:
    """
    Detect QR codes and barcodes on a list of PIL Images.
    If nothing is found at native resolution, retry at 2× scale (small codes).
    """
    found: list[dict] = []
    seen: set[str] = set()

    for img in images:
        for scale in [1, 2]:
            probe = img
            if scale == 2:
                probe = img.resize(
                    (img.width * 2, img.height * 2), Image.LANCZOS
                )
            decoded = pyzbar.decode(probe)
            for sym in decoded:
                data = sym.data.decode("utf-8", errors="replace").strip()
                if data not in seen:
                    seen.add(data)
                    found.append({"data": data, "type": sym.type})
            if found:
                break  # got something at this scale; no need for 2×

    return found


# ---------------------------------------------------------------------------
# Field extraction
# ---------------------------------------------------------------------------

# Common certificate ID patterns (issuer-specific + generic fallback)
_ID_PATTERNS = [
    r"\bDU-\d{6}\b",          # Demo University
    r"\bTC-\d{5}\b",          # TechCert
    r"\b[A-Z]{2,4}-\d{4,8}\b",  # generic pattern
]

_DATE_PATTERNS = [
    r"\b\d{4}-\d{2}-\d{2}\b",           # 2024-06-15
    r"\b\d{1,2}/\d{1,2}/\d{4}\b",       # 15/06/2024
    r"\b(?:January|February|March|April|May|June|July|August|September|"
    r"October|November|December)\s+\d{1,2},?\s+\d{4}\b",
]

_QUAL_KEYWORDS = [
    "Bachelor", "Master", "PhD", "Doctor", "Diploma", "Certificate",
    "Associate", "License", "Licence", "Degree", "BSc", "MSc", "MBA",
    "BEng", "MEng", "BBA", "MPhil", "LLB", "LLM",
]


def extract_candidate_fields(text: str) -> dict:
    """
    Extract candidate name, cert_id, issue_date, qualification, issuer_name
    from raw text using regex and simple heuristics.
    """
    fields: dict = {
        "name": None,
        "cert_id": None,
        "issue_date": None,
        "qualification": None,
        "issuer_name": None,
    }

    # --- Certificate ID ---
    for pat in _ID_PATTERNS:
        m = re.search(pat, text)
        if m:
            fields["cert_id"] = m.group()
            break

    # --- Date (take first found) ---
    for pat in _DATE_PATTERNS:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            fields["issue_date"] = m.group()
            break

    # --- Qualification ---
    for kw in _QUAL_KEYWORDS:
        m = re.search(rf"\b{kw}[^\n]{{0,60}}", text, re.IGNORECASE)
        if m:
            fields["qualification"] = m.group().strip()
            break

    # --- Person name ---
    # Trigger phrases (case-insensitive with (?i:...)), followed by 1-5 tokens
    # Supports initials, hyphens, apostrophes; strips trailing has/have/is/was/successfully/passed/completed
    trigger_pat = (
        r"(?i:this is to certify that|certifies that|certify that|presented to|"
        r"awarded to|conferred upon|this certificate is presented to)\s*\n*\s*([^\n\r,;]+)"
    )
    name_m = re.search(trigger_pat, text)
    if name_m:
        raw_cand = name_m.group(1).strip()
        # Strip trailing stop words
        cleaned = re.sub(
            r"(?i:\s+(?:has|have|is|was|successfully|passed|completed|been|for|on|in))+\b.*$",
            "",
            raw_cand,
        ).strip()
        tokens = cleaned.split()
        if 1 <= len(tokens) <= 5:
            fields["name"] = cleaned

    if not fields["name"]:
        # Fallback: line or tokens matching 1-5 name tokens (initials, hyphens, apostrophes)
        token_pat = r"(?:[A-Z]\.?|[A-Za-z]+(?:[-'][A-Za-z]+)*)"
        standalone_pat = rf"\b({token_pat}(?:[ \t]+{token_pat}){{0,4}})\b"
        _STOP_WORDS = {
            "office", "registrar", "certificate", "achievement", "university",
            "college", "institute", "bachelor", "master", "doctor", "science",
            "arts", "engineering", "dean", "president", "scan", "verify", "date",
            "issue", "demo", "techcert", "date of issue", "certificate id"
        }
        for line in text.splitlines():
            line = line.strip()
            # Strip trailing words if any
            line_cleaned = re.sub(
                r"(?i:\s+(?:has|have|is|was|successfully|passed|completed))+\b.*$",
                "",
                line,
            ).strip()
            if not line_cleaned:
                continue
            words = line_cleaned.split()
            if 1 <= len(words) <= 5:
                if not any(w.lower() in _STOP_WORDS for w in words):
                    # Check if tokens look like initials or names
                    if any(w[0].isupper() for w in words if w):
                        fields["name"] = line_cleaned
                        break
            m = re.search(standalone_pat, line_cleaned)
            if m:
                cand = m.group(1).strip()
                c_words = cand.split()
                if not any(w.lower() in _STOP_WORDS for w in c_words):
                    fields["name"] = cand
                    break

    # --- Issuer name: look for "University", "Institute", "College", etc. ---
    iss_m = re.search(
        r"\b([A-Z][A-Za-z ]{2,40}(?:University|Institute|College|Academy|Board|Council|Authority))\b",
        text,
    )
    if iss_m:
        fields["issuer_name"] = iss_m.group(1).strip()

    return fields


# ---------------------------------------------------------------------------
# Born-digital detection
# ---------------------------------------------------------------------------

def is_born_digital(pdf_path: str) -> bool:
    """
    Return True if the PDF contains a meaningful embedded text layer.
    Heuristic: total character count > 50 chars per page on average.
    """
    try:
        doc = fitz.open(pdf_path)
        total_chars = sum(len(page.get_text()) for page in doc)
        avg = total_chars / max(len(doc), 1)
        return avg > 50
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Main classification function
# ---------------------------------------------------------------------------

def classify_document(
    file_path: str,
    original_file_path: Optional[str] = None,
    issuer_id: Optional[str] = None,
) -> DocContext:
    """
    Classify an uploaded file and return a fully-populated DocContext.
    Accepts PDF, JPG, PNG (and other common image formats).
    """
    path = Path(file_path)
    ext = path.suffix.lower()
    file_name = path.name
    file_hash = compute_sha256(file_path)

    page_images: list = []
    embedded_text: str = ""
    ocr_text_parts: list[str] = []
    page_count: int = 1
    has_text_layer: bool = False
    born_digital: bool = False
    file_type: str = "image"

    # --- PDF branch ---
    if ext == ".pdf":
        file_type = "pdf"
        born_digital = is_born_digital(file_path)
        has_text_layer = born_digital

        doc = fitz.open(file_path)
        page_count = len(doc)
        embedded_parts: list[str] = []

        for page in doc:
            embedded_parts.append(page.get_text())
            # Rasterize at configured DPI for image-based checks
            mat = fitz.Matrix(_DPI / 72, _DPI / 72)
            pix = page.get_pixmap(matrix=mat)
            img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
            page_images.append(img)
            # OCR on rasterized page
            try:
                ocr_text_parts.append(pytesseract.image_to_string(img, config=_TESS_CFG))
            except Exception:
                pass

        embedded_text = "\n".join(embedded_parts)
        doc.close()

    # --- Image branch ---
    elif ext in _IMG_EXTS:
        file_type = "image"
        try:
            img = Image.open(file_path).convert("RGB")
            page_images.append(img)
            try:
                ocr_text_parts.append(pytesseract.image_to_string(img, config=_TESS_CFG))
            except Exception:
                pass
        except Exception as exc:
            raise ValueError(f"Cannot open image file: {exc}") from exc
    else:
        raise ValueError(f"Unsupported file type: {ext}")

    ocr_text = "\n".join(ocr_text_parts)
    full_text = (embedded_text + "\n" + ocr_text).strip()

    # --- Extract fields ---
    candidate_fields = extract_candidate_fields(full_text)

    # --- QR detection ---
    qr_codes = detect_qr_codes(page_images)

    # --- Identify issuer ---
    if not issuer_id:
        issuer_id = registry.match_issuer_from_text(full_text)

    issuer_profile: Optional[dict] = None
    if issuer_id:
        issuer_profile = registry.get_issuer(issuer_id)

    return DocContext(
        file_path=file_path,
        file_name=file_name,
        file_hash=file_hash,
        file_type=file_type,
        is_born_digital=born_digital,
        page_count=page_count,
        has_text_layer=has_text_layer,
        ocr_text=ocr_text,
        embedded_text=embedded_text,
        candidate_fields=candidate_fields,
        qr_codes=qr_codes,
        page_images=page_images,
        issuer_id=issuer_id,
        issuer_profile=issuer_profile,
        original_file_path=original_file_path,
    )
