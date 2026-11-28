"""
tools/build_template.py — Build median template and draft profile from specimens.

Usage:
  python tools/build_template.py --issuer <id> --version <v> --specimens <folder>
"""

import argparse
import os
import sys
from pathlib import Path

import cv2
import numpy as np
from PIL import Image
import yaml

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))


def rasterize_or_load(image_path: Path, target_size=(794, 1123)) -> np.ndarray:
    """Load or rasterize specimen to normalized target dimensions."""
    if image_path.suffix.lower() == ".pdf":
        import fitz
        doc = fitz.open(str(image_path))
        page = doc[0]
        pix = page.get_pixmap(dpi=200)
        img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
        doc.close()
    else:
        img = Image.open(image_path).convert("RGB")

    resized = img.resize(target_size, Image.Resampling.LANCZOS)
    return np.array(resized)


def build_median_template(specimens_dir: Path, target_size=(794, 1123)) -> tuple[np.ndarray, np.ndarray]:
    """
    Compute pixel-wise median template and variance map across specimen images.
    """
    valid_exts = {".png", ".jpg", ".jpeg", ".pdf"}
    files = [p for p in specimens_dir.iterdir() if p.suffix.lower() in valid_exts]
    if not files:
        raise ValueError(f"No specimen files found in {specimens_dir}")

    images = [rasterize_or_load(f, target_size) for f in files]
    stack = np.stack(images, axis=0)  # [N, H, W, 3]

    median_img = np.median(stack, axis=0).astype(np.uint8)
    variance_map = np.var(stack, axis=0).mean(axis=2)  # [H, W] grayscale variance
    return median_img, variance_map


def main():
    parser = argparse.ArgumentParser(description="Build template from certificate specimens.")
    parser.add_argument("--issuer", required=True, help="Issuer identifier (e.g. demo_university)")
    parser.add_argument("--version", required=True, help="Design version (e.g. v2023)")
    parser.add_argument("--specimens", required=True, help="Folder containing specimens")
    args = parser.parse_args()

    specimens_path = Path(args.specimens)
    if not specimens_path.exists():
        print(f"Error: specimens folder not found: {specimens_path}")
        sys.exit(1)

    out_dir = ROOT / "reference" / args.issuer / args.version
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Processing specimens from {specimens_path}...")
    median_img, var_map = build_median_template(specimens_path)

    tpl_out = out_dir / "template.png"
    Image.fromarray(median_img).save(str(tpl_out))
    print(f"Saved median template: {tpl_out}")

    profile_path = ROOT / "reference" / args.issuer / "profile.yaml"
    if not profile_path.exists():
        draft_profile = {
            "display_name": args.issuer.replace("_", " ").title(),
            "aliases": [args.issuer.replace("_", " ").title()],
            "document_type": "academic_degree",
            "last_reviewed": "2024-01-01",
            "trusted_domains": [],
            "verification_url_pattern": "",
            "cert_id_regex": "^[A-Z0-9-]+$",
            "date_formats": ["%Y-%m-%d"],
            "versions": [
                {
                    "version_id": args.version,
                    "valid_from": "2020-01-01",
                    "valid_to": "2030-12-31",
                    "confidence": 0.85,
                    "specimen_count": len(list(specimens_path.glob("*"))),
                    "page_dimensions": [794, 1123],
                    "orientation": "portrait",
                    "aspect_ratio": 0.707,
                    "layout_regions": {
                        "logo": [0.05, 0.05, 0.15, 0.10],
                        "signature": [0.60, 0.80, 0.25, 0.10],
                    },
                    "fixed_phrases": [],
                }
            ],
        }
        with open(profile_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(draft_profile, f, sort_keys=False)
        print(f"Created draft profile: {profile_path}")
    else:
        print(f"Profile exists: {profile_path}")

    print("Template generation complete.")


if __name__ == "__main__":
    main()
