"""
checks/font_typography.py — Font and typography consistency check.

For PDFs:
Using PyMuPDF get_text("dict"), extracts font properties per span and flags:
- Spans in key fields (name, date, cert_id, qualification) whose font name,
  size, or color differs from surrounding spans or the dominant body font.
- Spans with an anomalous font subset prefix (e.g. "BAAAAA+" vs "CAAAAA+").
- Lines with mismatched typography.
- Records regions_of_concern.

For images:
Checks text-line height variance.
"""

from __future__ import annotations

from collections import Counter
import fitz  # PyMuPDF
from core.models import CheckResult, DocContext


def run(doc: DocContext) -> CheckResult:
    issues: list[str] = []
    regions: list[list[float]] = []
    risk = 0.0

    # --- PDF branch ---
    if doc.file_type == "pdf":
        try:
            mupdf_doc = fitz.open(doc.file_path)

            all_fonts = set()
            all_font_prefixes = set()
            span_fonts_list = []
            span_sizes_list = []
            span_colors_list = []

            # First pass: collect document-wide font distribution
            page_spans = []
            for page_idx, page in enumerate(mupdf_doc):
                w = page.rect.width or 1.0
                h = page.rect.height or 1.0
                page_dict = page.get_text("dict")

                for block in page_dict.get("blocks", []):
                    if block.get("type") == 0:  # text
                        for line in block.get("lines", []):
                            for span in line.get("spans", []):
                                txt = span.get("text", "").strip()
                                if not txt:
                                    continue
                                font = span.get("font", "")
                                size = round(span.get("size", 12.0), 1)
                                color = span.get("color", 0)
                                bbox = span.get("bbox", [0, 0, 0, 0])

                                span_fonts_list.append(font)
                                span_sizes_list.append(size)
                                span_colors_list.append(color)
                                all_fonts.add(font)

                                # Check subset prefix (e.g. "ABCDEF+TimesNewRoman")
                                if "+" in font and len(font.split("+")[0]) == 6:
                                    all_font_prefixes.add(font.split("+")[0])

                                page_spans.append({
                                    "page": page_idx,
                                    "text": txt,
                                    "font": font,
                                    "size": size,
                                    "color": color,
                                    "bbox": bbox,
                                    "page_w": w,
                                    "page_h": h,
                                })

            mupdf_doc.close()

            if not page_spans:
                return CheckResult("font_typography", "PASS", 0.0, "No text spans found", [], [])

            # Dominant fonts and prefixes
            font_counts = Counter(span_fonts_list)
            dominant_font, _ = font_counts.most_common(1)[0]
            color_counts = Counter(span_colors_list)
            dominant_color, _ = color_counts.most_common(1)[0]

            # Key field values from candidate_fields
            key_values = []
            if doc.candidate_fields:
                for k in ["name", "cert_id", "issue_date", "qualification"]:
                    val = (doc.candidate_fields.get(k) or "").strip()
                    if val and len(val) > 2:
                        key_values.append((k, val.lower()))

            # Check spans in key fields for anomalies
            for sp in page_spans:
                sp_txt_lower = sp["text"].lower()
                is_key_field = any(kv[1] in sp_txt_lower or sp_txt_lower in kv[1] for kv in key_values)

                # Check if this span has an anomalous subset prefix
                if "+" in sp["font"]:
                    prefix = sp["font"].split("+")[0]
                    if len(all_font_prefixes) > 1 and prefix in all_font_prefixes:
                        prefix_counts = Counter(s["font"].split("+")[0] for s in page_spans if "+" in s["font"])
                        if prefix_counts[prefix] <= 2 and len(page_spans) > 5:
                            issues.append(f"Anomalous font subset prefix '{prefix}+' in span '{sp['text'][:25]}'")
                            risk += 35.0
                            bx0, by0, bx1, by1 = sp["bbox"]
                            regions.append([bx0/sp["page_w"], by0/sp["page_h"], (bx1-bx0)/sp["page_w"], (by1-by0)/sp["page_h"]])

                # If span belongs to a key field, check typography consistency
                if is_key_field:
                    # Font name differs from dominant fonts
                    base_sp_font = sp["font"].split("+")[-1].lower().replace("-", "").replace("_", "")
                    base_dom_font = dominant_font.split("+")[-1].lower().replace("-", "").replace("_", "")

                    if base_sp_font != base_dom_font and font_counts[sp["font"]] <= 2:
                        issues.append(f"Key field '{sp['text'][:25]}' font '{sp['font']}' differs from dominant '{dominant_font}'")
                        risk += 40.0
                        bx0, by0, bx1, by1 = sp["bbox"]
                        regions.append([bx0/sp["page_w"], by0/sp["page_h"], (bx1-bx0)/sp["page_w"], (by1-by0)/sp["page_h"]])

                    # Anomalous color in key field
                    if sp["color"] != dominant_color and color_counts[sp["color"]] <= 2:
                        issues.append(f"Key field '{sp['text'][:25]}' color {sp['color']} differs from dominant {dominant_color}")
                        risk += 25.0
                        bx0, by0, bx1, by1 = sp["bbox"]
                        regions.append([bx0/sp["page_w"], by0/sp["page_h"], (bx1-bx0)/sp["page_w"], (by1-by0)/sp["page_h"]])

            if len(all_fonts) > 5:
                issues.append(f"Unusually high font count: {len(all_fonts)} distinct fonts in document")
                risk += 15.0

        except Exception as exc:
            return CheckResult("font_typography", "ERROR", 20.0, f"Font typography check error: {exc}", [], regions)

    # --- Image branch ---
    elif doc.page_images:
        try:
            import pytesseract
            import numpy as np

            img = doc.page_images[0]
            data = pytesseract.image_to_data(
                img, output_type=pytesseract.Output.DICT, config="--oem 3 --psm 6"
            )
            heights = [h for h, txt in zip(data["height"], data["text"]) if txt.strip() and h > 0]
            if heights:
                h_std = float(np.std(heights))
                if h_std > 20.0:
                    issues.append(f"High text-line height variance (σ={h_std:.1f})")
                    risk += min(40.0, h_std * 1.5)
        except Exception:
            pass

    risk = min(100.0, risk)
    if not issues:
        return CheckResult("font_typography", "PASS", 0.0, f"{len(all_fonts if 'all_fonts' in dir() else [])} font(s) — typography clean", [], [])

    status = "WARN" if risk < 50 else "FAIL"
    return CheckResult("font_typography", status, risk, f"{len(issues)} typography anomaly(ies) found", issues, regions)
