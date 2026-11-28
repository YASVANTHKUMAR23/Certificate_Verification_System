"""
checks/metadata.py — PDF and image metadata forensics.

Flags:
- Editing tools in metadata (Photoshop, Canva, GIMP, online PDF editors)
- Modify date later than creation date
- Missing metadata (can be normal but noted)
- PDF producer/creator mismatch with issuer profile
"""

from __future__ import annotations

import re
from datetime import datetime

from core.models import CheckResult, DocContext

# Software names that indicate manual editing (not genuine production)
_EDITING_TOOLS = [
    "photoshop", "gimp", "inkscape", "canva", "smallpdf", "ilovepdf",
    "pdfpro", "pdfcandy", "sejda", "paintnet", "affinity",
]


def _flag_tool(text: str) -> str | None:
    if not text:
        return None
    tl = text.lower()
    for tool in _EDITING_TOOLS:
        if tool in tl:
            return tool
    return None


def parse_pdf_date(d: str) -> datetime:
    """Parse PDF date format prefix 'D:YYYYMMDDHHMMSS' once."""
    if not d:
        return datetime.min
    s = d.strip()
    if s.startswith("D:"):
        s = s[2:]
    digits = re.sub(r"[^0-9]", "", s)[:14]
    if len(digits) >= 8:
        digits = digits.ljust(14, "0")
        try:
            return datetime.strptime(digits, "%Y%m%d%H%M%S")
        except ValueError:
            pass
    return datetime.min


def run(doc: DocContext) -> CheckResult:
    issues: list[str] = []
    risk = 0.0

    # ----------------------------------------------------------------
    # PDF metadata
    # ----------------------------------------------------------------
    if doc.file_type == "pdf":
        try:
            import fitz
            pdf = fitz.open(doc.file_path)
            meta = pdf.metadata  # dict: title, author, subject, creator, producer, etc.
            pdf.close()

            if not meta or not any(meta.values()):
                issues.append("PDF has no metadata — unusual for official documents")
                risk += 10.0
            else:
                creator = meta.get("creator", "") or ""
                producer = meta.get("producer", "") or ""

                for field_val, label in [(creator, "Creator"), (producer, "Producer")]:
                    tool = _flag_tool(field_val)
                    if tool:
                        issues.append(
                            f"{label} indicates editing tool: '{field_val}'"
                        )
                        risk += 40.0

                # Modification date > creation date
                mod_date = meta.get("modDate", "") or ""
                create_date = meta.get("creationDate", "") or ""
                if mod_date and create_date:
                    try:
                        cd = parse_pdf_date(create_date)
                        md = parse_pdf_date(mod_date)
                        if md > cd and (md - cd).total_seconds() > 3600:
                            issues.append(
                                f"Modification date ({mod_date[:14]}) is after "
                                f"creation date ({create_date[:14]}) by more than 1 hour"
                            )
                            risk += 20.0
                    except Exception:
                        pass

        except Exception as exc:
            return CheckResult("metadata", "ERROR", 20.0, f"PDF metadata error: {exc}")

    # ----------------------------------------------------------------
    # Image EXIF metadata
    # ----------------------------------------------------------------
    elif doc.file_type == "image":
        try:
            import exifread
            with open(doc.file_path, "rb") as fh:
                tags = exifread.process_file(fh, details=False, stop_tag="UNDEF")

            if not tags:
                issues.append("No EXIF metadata — may indicate digitally created image")
                risk += 10.0
            else:
                # Check for editing software tags
                software_tag = str(tags.get("Image Software", ""))
                if software_tag:
                    tool = _flag_tool(software_tag)
                    if tool:
                        issues.append(f"EXIF Software tag indicates editor: '{software_tag}'")
                        risk += 40.0

                # Modify date vs DateTimeOriginal
                dt_orig = str(tags.get("EXIF DateTimeOriginal", ""))
                dt_mod = str(tags.get("Image DateTime", ""))
                if dt_orig and dt_mod and dt_mod > dt_orig:
                    issues.append(
                        f"Image modification time ({dt_mod}) is after original capture ({dt_orig})"
                    )
                    risk += 15.0

        except Exception as exc:
            return CheckResult("metadata", "ERROR", 10.0, f"EXIF read error: {exc}")

    risk = min(100.0, risk)
    if not issues:
        return CheckResult("metadata", "PASS", 0.0, "No suspicious metadata found", [])

    status = "WARN" if risk < 50 else "FAIL"
    return CheckResult("metadata", status, risk, f"{len(issues)} metadata issue(s)", issues)
