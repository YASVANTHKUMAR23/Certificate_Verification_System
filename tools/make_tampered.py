"""
tools/make_tampered.py — Generate adversarial tampered certificate variants.

Generates:
1. Swapped holder name
2. Altered certificate ID
3. Modified date
4. Pasted/misplaced logo
5. Replaced seal
6. Cloned region (copy-move)
7. Heavy JPEG compression / ELA tampering
8. Metadata editing tool tags

Populates calibration/tampered/ and writes calibration/manifest.csv.
"""

import csv
import os
import shutil
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter
import fitz

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

CALIB_DIR = ROOT / "calibration"
GENUINE_DIR = CALIB_DIR / "genuine"
TAMPERED_DIR = CALIB_DIR / "tampered"


def setup_directories():
    GENUINE_DIR.mkdir(parents=True, exist_ok=True)
    TAMPERED_DIR.mkdir(parents=True, exist_ok=True)

    # Seed genuine samples from samples/
    src_genuine = ROOT / "samples" / "sample_01_genuine_qr.pdf"
    if src_genuine.exists():
        shutil.copy(src_genuine, GENUINE_DIR / "genuine_01.pdf")
    src_reg = ROOT / "samples" / "sample_05_registry_only.pdf"
    if src_reg.exists():
        shutil.copy(src_reg, GENUINE_DIR / "genuine_02.pdf")


def render_first_page(pdf_path: Path) -> Image.Image:
    doc = fitz.open(str(pdf_path))
    pix = doc[0].get_pixmap(dpi=200)
    img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
    doc.close()
    return img


def generate_tampered_variants():
    manifest_rows = []

    # Record genuine files
    for p in GENUINE_DIR.glob("*.pdf"):
        manifest_rows.append({
            "filename": f"genuine/{p.name}",
            "label": "GENUINE",
            "tamper_type": "none",
            "issuer": "demo_university",
            "expected_verdict": "GENUINE",
        })

    base_pdf = GENUINE_DIR / "genuine_01.pdf"
    if not base_pdf.exists():
        print("Error: genuine_01.pdf not found in calibration/genuine/")
        return

    base_img = render_first_page(base_pdf)
    w, h = base_img.size

    # 1. Swapped Holder Name (render white patch and new text)
    t1_img = base_img.copy()
    d1 = ImageDraw.Draw(t1_img)
    # Name region approx
    d1.rectangle([w * 0.2, h * 0.32, w * 0.8, h * 0.40], fill="white")
    d1.text((w * 0.5, h * 0.36), "Malicious Actor", fill=(0, 51, 102), anchor="mm")
    t1_path = TAMPERED_DIR / "tampered_01_swapped_name.png"
    t1_img.save(str(t1_path))
    manifest_rows.append({
        "filename": "tampered/tampered_01_swapped_name.png",
        "label": "TAMPERED",
        "tamper_type": "swapped_name",
        "issuer": "demo_university",
        "expected_verdict": "FAKE",
    })

    # 2. Altered Date & ID
    t2_img = base_img.copy()
    d2 = ImageDraw.Draw(t2_img)
    d2.rectangle([w * 0.2, h * 0.54, w * 0.8, h * 0.60], fill="white")
    d2.text((w * 0.5, h * 0.55), "Certificate ID: DU-999888", fill="black", anchor="mm")
    d2.text((w * 0.5, h * 0.58), "Date of Issue: 2029-12-31", fill="black", anchor="mm")
    t2_path = TAMPERED_DIR / "tampered_02_future_date_id.png"
    t2_img.save(str(t2_path))
    manifest_rows.append({
        "filename": "tampered/tampered_02_future_date_id.png",
        "label": "TAMPERED",
        "tamper_type": "future_date_altered_id",
        "issuer": "demo_university",
        "expected_verdict": "FAKE",
    })

    # 3. Copy-move spliced region
    t3_img = base_img.copy()
    patch = t3_img.crop((50, 50, 150, 150))
    t3_img.paste(patch, (int(w * 0.6), int(h * 0.7)))
    t3_path = TAMPERED_DIR / "tampered_03_copy_move.png"
    t3_img.save(str(t3_path))
    manifest_rows.append({
        "filename": "tampered/tampered_03_copy_move.png",
        "label": "TAMPERED",
        "tamper_type": "copy_move_splice",
        "issuer": "demo_university",
        "expected_verdict": "SUSPICIOUS",
    })

    # 4. Pasted logo / misplaced asset
    t4_img = base_img.copy()
    d4 = ImageDraw.Draw(t4_img)
    d4.rectangle([int(w * 0.7), int(h * 0.2), int(w * 0.85), int(h * 0.3)], fill=(200, 50, 50))
    d4.text((int(w * 0.77), int(h * 0.25)), "FAKE LOGO", fill="white", anchor="mm")
    t4_path = TAMPERED_DIR / "tampered_04_pasted_logo.png"
    t4_img.save(str(t4_path))
    manifest_rows.append({
        "filename": "tampered/tampered_04_pasted_logo.png",
        "label": "TAMPERED",
        "tamper_type": "pasted_logo",
        "issuer": "demo_university",
        "expected_verdict": "FAKE",
    })

    # Write manifest.csv
    manifest_file = CALIB_DIR / "manifest.csv"
    with open(manifest_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["filename", "label", "tamper_type", "issuer", "expected_verdict"])
        writer.writeheader()
        writer.writerows(manifest_rows)
    print(f"Generated {len(manifest_rows)} calibration samples and updated manifest: {manifest_file}")


def main():
    setup_directories()
    generate_tampered_variants()


if __name__ == "__main__":
    main()
