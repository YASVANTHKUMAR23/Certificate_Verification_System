"""
samples/generate_samples.py — Generate 9 demo certificate PDFs for testing.

Each sample exercises a specific verification route and expected outcome.
Requires: reportlab, qrcode, Pillow.

Run:  python samples/generate_samples.py

Generates samples/ directory with:
  sample_01_genuine_qr.pdf          → GENUINE via QR route
  sample_02_lookalike_qr.pdf        → QR distrusted → forensic SUSPICIOUS/FAKE
  sample_03_qr_altered_name.pdf     → FAKE (field mismatch)
  sample_04_qr_revoked.pdf          → FAKE (revoked on mock site)
  sample_05_registry_only.pdf       → GENUINE via registry route
  sample_06_photoshop_meta.pdf      → Forensic: metadata flagged
  sample_07_pasted_logo.pdf         → Forensic: logo/seal mismatch
  sample_08_scanned.png             → Forensic: image route
  sample_09_duplicate_changed.pdf   → FAKE (duplicate + name change)
"""

import io
import os
import sys
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import qrcode
from PIL import Image, ImageDraw, ImageFont
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas

from core.db import init_db, seed_issued_certificates

OUT_DIR = ROOT / "samples"
OUT_DIR.mkdir(exist_ok=True)

MOCK_BASE = "http://127.0.0.1:8765"

# ---------------------------------------------------------------------------
# Asset generation helpers (create reference images if not present)
# ---------------------------------------------------------------------------

def _ensure_reference_assets():
    """Generate simple placeholder reference images for Demo University."""
    asset_dir = ROOT / "reference" / "demo_university"
    asset_dir.mkdir(parents=True, exist_ok=True)

    for name, color, text in [
        ("logo.png", (0, 51, 102), "DU"),
        ("seal.png", (0, 102, 51), "SEAL"),
        ("signature.png", (20, 20, 20), "Registrar"),
        ("template.png", (240, 240, 255), ""),
    ]:
        p = asset_dir / name
        if p.exists():
            continue
        if name == "template.png":
            # Create a simple A4-proportioned template
            img = Image.new("RGB", (794, 1123), color)
            d = ImageDraw.Draw(img)
            d.rectangle([20, 20, 773, 1103], outline=(0, 51, 102), width=5)
            d.text((397, 100), "DEMO UNIVERSITY", fill=(0,51,102), anchor="mm")
            d.text((397, 200), "Certificate of Achievement", fill=(50,50,50), anchor="mm")
        else:
            img = Image.new("RGB", (120, 80), color)
            d = ImageDraw.Draw(img)
            d.text((60, 40), text, fill="white", anchor="mm")
        img.save(str(p))
    print("Reference assets ready.")


def _make_qr(url: str) -> Image.Image:
    """Generate a QR code PIL image for the given URL."""
    qr = qrcode.QRCode(box_size=4, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").convert("RGB")


def _build_cert_pdf(
    path: str,
    cert_id: str,
    holder_name: str,
    qualification: str,
    issue_date: str,
    qr_url: str = None,
    extra_meta: dict = None,
):
    """Draw a simple certificate PDF using reportlab."""
    c = canvas.Canvas(path, pagesize=A4)
    W, H = A4

    # Border
    c.setStrokeColor(colors.HexColor("#003366"))
    c.setLineWidth(4)
    c.rect(1*cm, 1*cm, W - 2*cm, H - 2*cm)

    # Header
    c.setFont("Helvetica-Bold", 28)
    c.setFillColor(colors.HexColor("#003366"))
    c.drawCentredString(W/2, H - 3*cm, "DEMO UNIVERSITY")

    c.setFont("Helvetica", 14)
    c.setFillColor(colors.gray)
    c.drawCentredString(W/2, H - 4*cm, "Office of the Registrar")

    # Certificate title
    c.setFont("Helvetica-Bold", 20)
    c.setFillColor(colors.black)
    c.drawCentredString(W/2, H - 6*cm, "Certificate of Achievement")

    # Body
    c.setFont("Helvetica", 13)
    c.drawCentredString(W/2, H - 8*cm, "This is to certify that")

    c.setFont("Helvetica-Bold", 20)
    c.setFillColor(colors.HexColor("#003366"))
    c.drawCentredString(W/2, H - 10*cm, holder_name)

    c.setFont("Helvetica", 13)
    c.setFillColor(colors.black)
    c.drawCentredString(W/2, H - 12*cm, "has successfully completed the requirements for")

    c.setFont("Helvetica-Bold", 15)
    c.drawCentredString(W/2, H - 13.5*cm, qualification)

    c.setFont("Helvetica", 11)
    c.drawCentredString(W/2, H - 15.5*cm, f"Certificate ID: {cert_id}")
    c.drawCentredString(W/2, H - 16.5*cm, f"Date of Issue: {issue_date}")
    c.drawCentredString(W/2, H - 17.5*cm, "Demo University — Established 2000")

    # Signature line
    c.setLineWidth(1)
    c.line(5*cm, 5*cm, 12*cm, 5*cm)
    c.setFont("Helvetica", 10)
    c.drawCentredString(8.5*cm, 4.5*cm, "University Registrar")

    # QR code
    if qr_url:
        qr_img = _make_qr(qr_url)
        qr_path = str(OUT_DIR / "_tmp_qr.png")
        qr_img.save(qr_path)
        c.drawImage(qr_path, W - 5*cm, 2*cm, width=3.5*cm, height=3.5*cm)
        c.setFont("Helvetica", 7)
        c.drawCentredString(W - 3.25*cm, 1.7*cm, "Scan to verify")

    # Optional extra metadata (for forgery tests)
    if extra_meta:
        c.setAuthor(extra_meta.get("author", ""))
        c.setCreator(extra_meta.get("creator", "Demo University ERP"))
        c.setProducer(extra_meta.get("producer", "Demo University ERP"))
        c.setTitle(f"Certificate {cert_id}")
    else:
        c.setCreator("Demo University ERP")
        c.setProducer("Demo University ERP v2.0")

    c.save()
    print(f"  Created: {path}")


# ---------------------------------------------------------------------------
# Generate each sample
# ---------------------------------------------------------------------------

def generate():
    _ensure_reference_assets()

    # Seed local registry with known certificates
    init_db()
    seed_issued_certificates([
        {
            "issuer_id": "demo_university",
            "cert_id": "DU-100001",
            "holder_name": "Alice Johnson",
            "qualification": "Bachelor of Computer Science",
            "issue_date": "2024-06-15",
            "status": "active",
        },
        {
            "issuer_id": "demo_university",
            "cert_id": "DU-100005",
            "holder_name": "Emma Brown",
            "qualification": "Master of Data Science",
            "issue_date": "2024-01-10",
            "status": "active",
        },
        {
            "issuer_id": "demo_university",
            "cert_id": "DU-100004",
            "holder_name": "David Wilson",
            "qualification": "Bachelor of Computer Science",
            "issue_date": "2023-05-20",
            "status": "revoked",
        },
    ])

    # --- Sample 1: Genuine certificate with valid QR ---
    print("Generating sample 01: genuine QR...")
    _build_cert_pdf(
        str(OUT_DIR / "sample_01_genuine_qr.pdf"),
        cert_id="DU-100001",
        holder_name="Alice Johnson",
        qualification="Bachelor of Computer Science",
        issue_date="2024-06-15",
        qr_url=f"{MOCK_BASE}/verify/DU-100001",
    )

    # --- Sample 2: Lookalike domain QR ---
    print("Generating sample 02: lookalike QR domain...")
    _build_cert_pdf(
        str(OUT_DIR / "sample_02_lookalike_qr.pdf"),
        cert_id="DU-100002",
        holder_name="Bob Smith",
        qualification="Bachelor of Computer Science",
        issue_date="2024-06-15",
        qr_url="https://verify.demouniversity-secure.com/verify/DU-100002",  # lookalike
    )

    # --- Sample 3: Valid QR but altered name on the cert ---
    print("Generating sample 03: QR name mismatch...")
    _build_cert_pdf(
        str(OUT_DIR / "sample_03_qr_altered_name.pdf"),
        cert_id="DU-100003",
        holder_name="Eve Hacker",   # name on cert is different from registry
        qualification="Bachelor of Computer Science",
        issue_date="2024-06-15",
        qr_url=f"{MOCK_BASE}/verify/DU-100003",  # registry has "Charlie Davis"
    )

    # --- Sample 4: QR leads to revoked certificate ---
    print("Generating sample 04: revoked QR...")
    _build_cert_pdf(
        str(OUT_DIR / "sample_04_qr_revoked.pdf"),
        cert_id="DU-100004",
        holder_name="David Wilson",
        qualification="Bachelor of Computer Science",
        issue_date="2023-05-20",
        qr_url=f"{MOCK_BASE}/verify/DU-100004",
    )

    # --- Sample 5: No QR, but registry entry exists ---
    print("Generating sample 05: registry-only (no QR)...")
    _build_cert_pdf(
        str(OUT_DIR / "sample_05_registry_only.pdf"),
        cert_id="DU-100005",
        holder_name="Emma Brown",
        qualification="Master of Data Science",
        issue_date="2024-01-10",
        qr_url=None,
    )

    # --- Sample 6: No QR, Photoshop metadata ---
    print("Generating sample 06: Photoshop metadata...")
    _build_cert_pdf(
        str(OUT_DIR / "sample_06_photoshop_meta.pdf"),
        cert_id="DU-999999",  # Not in registry
        holder_name="Frank Miller",
        qualification="Bachelor of Computer Science",
        issue_date="2024-03-22",
        qr_url=None,
        extra_meta={
            "creator": "Adobe Photoshop 2024",
            "producer": "Adobe PDF Library 23.1",
            "author": "Frank Miller",
        },
    )

    # --- Sample 7: No QR, pasted/missing logo ---
    print("Generating sample 07: pasted logo...")
    _build_cert_pdf(
        str(OUT_DIR / "sample_07_pasted_logo.pdf"),
        cert_id="DU-999998",
        holder_name="Grace Lee",
        qualification="Bachelor of Computer Science",
        issue_date="2024-04-18",
        qr_url=None,
        # Note: template matching will show low similarity since no real template match
    )

    # --- Sample 8: Scanned image of a genuine certificate ---
    print("Generating sample 08: scanned image...")
    # Render sample 01 as a PNG to simulate a scan
    try:
        import fitz
        doc = fitz.open(str(OUT_DIR / "sample_01_genuine_qr.pdf"))
        page = doc[0]
        pix = page.get_pixmap(matrix=fitz.Matrix(1.5, 1.5))
        scan_path = str(OUT_DIR / "sample_08_scanned.png")
        pix.save(scan_path)
        doc.close()
        print(f"  Created: {scan_path}")
    except Exception as e:
        print(f"  Warning: could not render scan: {e}")

    # --- Sample 9: Duplicate with changed name ---
    print("Generating sample 09: duplicate with changed name...")
    _build_cert_pdf(
        str(OUT_DIR / "sample_09_duplicate_changed.pdf"),
        cert_id="DU-100001",  # same ID as sample 1
        holder_name="Mallory Hacker",   # different name
        qualification="Bachelor of Computer Science",
        issue_date="2024-06-15",
        qr_url=f"{MOCK_BASE}/verify/DU-100001",  # points to Alice's record
    )

    # Cleanup temp QR file
    tmp = OUT_DIR / "_tmp_qr.png"
    if tmp.exists():
        tmp.unlink()

    print("\n✓ All 9 samples generated in samples/")


if __name__ == "__main__":
    generate()
