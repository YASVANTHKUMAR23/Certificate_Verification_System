"""
checks/pdf_forensics.py — PDF structural integrity checks.

Detects:
(a) incremental updates (multiple %%EOF / xref sections) and reports revision count;
(b) text objects drawn over embedded images in the same region;
(c) hidden text (white-on-white, zero-size, off-page);
(d) form-field overlays;
(e) JavaScript / embedded files.

Incremental updates alone = WARN;
incremental update + image-over-text in a field region = FAIL.
"""

from __future__ import annotations

import fitz  # PyMuPDF
from core.models import CheckResult, DocContext


def run(doc: DocContext) -> CheckResult:
    if doc.file_type != "pdf":
        return CheckResult("pdf_forensics", "SKIPPED", 0.0, "Not a PDF file")

    issues: list[str] = []
    regions: list[list[float]] = []
    risk = 0.0
    has_incremental = False
    has_image_over_text = False

    try:
        # --- (a) Incremental updates (multiple %%EOF markers) ---
        with open(doc.file_path, "rb") as fh:
            raw = fh.read()
        eof_count = raw.count(b"%%EOF")
        if eof_count > 1:
            has_incremental = True
            revisions = eof_count - 1
            issues.append(f"Incremental updates detected: {eof_count} %%EOF markers ({revisions} revisions)")
            risk += 35.0

        # --- Check via pikepdf for JavaScript / Embedded files ---
        try:
            import pikepdf
            with pikepdf.open(doc.file_path) as pdf:
                # JavaScript
                trailer_str = str(pdf.Root)
                if "/JavaScript" in trailer_str or "/JS " in trailer_str:
                    issues.append("Embedded JavaScript detected")
                    risk += 25.0

                # Embedded files / file attachments
                names = pdf.Root.get("/Names")
                if names and ("/EmbeddedFiles" in names or "/JavaScript" in names):
                    issues.append("Embedded files / Names dictionary detected")
                    risk += 15.0

                # Form fields / AcroForm
                acroform = pdf.Root.get("/AcroForm")
                if acroform and "/Fields" in acroform:
                    fields_list = list(acroform["/Fields"])
                    if fields_list:
                        issues.append(f"{len(fields_list)} AcroForm field(s) present (potential form overlay)")
                        risk += 15.0
        except Exception:
            pass

        # --- Inspect layout with PyMuPDF ---
        mupdf_doc = fitz.open(doc.file_path)
        for page_idx, page in enumerate(mupdf_doc):
            w = page.rect.width or 1.0
            h = page.rect.height or 1.0

            # (b) Image rects on page
            img_rects = []
            for img_info in page.get_images(full=True):
                xref = img_info[0]
                rects = page.get_image_rects(xref)
                img_rects.extend(rects)

            # (c) Hidden text & text-over-image
            page_dict = page.get_text("dict")
            for block in page_dict.get("blocks", []):
                # Text block
                if block.get("type") == 0:
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            bbox = span.get("bbox", [0, 0, 0, 0])
                            bx0, by0, bx1, by1 = bbox
                            span_w = bx1 - bx0
                            span_h = by1 - by0
                            color = span.get("color")
                            size = span.get("size", 1.0)
                            txt = span.get("text", "").strip()

                            if not txt:
                                continue

                            # Off-page text
                            if bx0 < 0 or by0 < 0 or bx1 > w + 5 or by1 > h + 5:
                                issues.append(f"Hidden text (off-page) on page {page_idx+1}: '{txt[:30]}'")
                                risk += 25.0
                                norm_box = [max(0.0, bx0/w), max(0.0, by0/h), min(1.0, span_w/w), min(1.0, span_h/h)]
                                regions.append(norm_box)

                            # Zero-size text
                            elif size < 0.5 or span_w <= 0.1 or span_h <= 0.1:
                                issues.append(f"Hidden text (zero-size: {size:.2f}pt) on page {page_idx+1}: '{txt[:30]}'")
                                risk += 25.0
                                regions.append([bx0/w, by0/h, max(0.01, span_w/w), max(0.01, span_h/h)])

                            # White-on-white text (color 0xFFFFFF = 16777215)
                            elif color in (16777215, 0xFFFFFF):
                                issues.append(f"Hidden text (white-on-white) on page {page_idx+1}: '{txt[:30]}'")
                                risk += 30.0
                                regions.append([bx0/w, by0/h, span_w/w, span_h/h])

                            # Text drawn over embedded image in same region
                            # Ignore large background/template images (> 25% of page area or > 70% page width)
                            span_rect = fitz.Rect(bbox)
                            page_area = max(1.0, w * h)
                            for ir in img_rects:
                                if ir.get_area() > 0.25 * page_area or ir.width > 0.70 * w:
                                    continue
                                if span_rect.intersects(ir) and not span_rect.is_empty:
                                    has_image_over_text = True
                                    issues.append(f"Text drawn over embedded image on page {page_idx+1}: '{txt[:30]}'")
                                    risk += 35.0
                                    regions.append([bx0/w, by0/h, span_w/w, span_h/h])
                                    break

            # (d) Form-field / Widget annotations overlay check
            for annot in page.annots() or []:
                subtype = annot.type[1]  # string name
                rect = annot.rect
                if subtype in ("Widget", "FreeText", "Stamp"):
                    issues.append(f"Form-field overlay ({subtype}) on page {page_idx+1}")
                    risk += 20.0
                    regions.append([rect.x0/w, rect.y0/h, rect.width/w, rect.height/h])

        mupdf_doc.close()

    except Exception as exc:
        return CheckResult("pdf_forensics", "ERROR", 40.0, f"PDF forensics error: {exc}", [], regions)

    # Escalation: incremental updates + image-over-text in a field region = FAIL
    if has_incremental and has_image_over_text:
        risk = max(risk, 85.0)
        issues.append("CRITICAL: Incremental update combined with text over image overlay")

    risk = min(100.0, risk)

    if not issues:
        return CheckResult("pdf_forensics", "PASS", 0.0, "PDF structure looks clean", [], [])

    status = "WARN" if risk < 50 else "FAIL"
    return CheckResult(
        "pdf_forensics", status, risk,
        f"{len(issues)} structural issue(s) found",
        issues,
        regions,
    )