# Certificate Verification System

A broad, multi-stage, privacy-preserving certificate verification prototype built with Streamlit, OpenCV, PyMuPDF, scikit-image, and RapidFuzz.

---

## Architecture & Verification Routes

The central orchestrator inspects uploaded certificates and stops early as soon as a conclusive, authoritative verdict is reached:

1. **Route A: QR / Verification Link Route**
   - Extracts QR codes and checks domains against trusted issuer allowlists.
   - Detects punycode, homoglyphs, and lookalike domains (Levenshtein distance $\le 2$).
   - Manually enforces HTTP redirect validation (`max_hops=3`, `allow_redirects=False`) and SSRF protection.
   - Compares structured/JSON/HTML fields against OCR data.
   - Conclusive verdicts: `GENUINE` (basis `QR_VERIFIED`), `FAKE` (revoked/mismatch), `SUSPICIOUS` (mixed trusted and untrusted QRs).

2. **Route B: Registry / Cryptographic Route**
   - Validates digital signatures on signed PDFs using `pyHanko` (`CRYPTOGRAPHIC_SIGNATURE`).
   - Queries local issued certificates registry (SQLite) for supporting evidence.
   - Compares SHA-256 against known original files if provided.

3. **Route C: Evidence-Based Forensic Route**
   Runs only when no authoritative external verification exists. Incorporates 13 checks:
   - **PDF Structural Forensics:** Incremental revisions, hidden text, text over images, embedded JS/files.
   - **Image Forensics:** Error Level Analysis (ELA), block-wise noise variance, ORB copy-move detection, JPEG grid misalignment.
   - **Versioned Template Matching:** Multi-scale normalized cross-correlation and SSIM against versioned median templates.
   - **Logo & Seal Verification:** Region-bounded template matching and pasted-asset detection.
   - **Signature Forensics:** Region cropping, SSIM, and ORB keypoint validation.
   - **Font & Typography:** Font family, color, size, and subset prefix consistency via PyMuPDF dicts.
   - **Content Consistency:** Certificate ID regex & year plausibility, future dates, issuer establishment dates, fixed boilerplate phrases, placeholder names.
   - **Text-Layer Consistency:** Compares embedded PDF text with rendered OCR glyphs.
   - **AI-Generated Detection:** Supporting heuristic combining 2D FFT frequency smoothness, periodic micro-patterns, and noise residuals (capped at `WARN` unless corroborated).
   - **Duplicate Detection & Hash Analysis:** Exact/perceptual hash matching without premature DB storage.

4. **Route D: Fallback & Decision Engine**
   - Applies configurable risk escalation rules (`config.yaml`).
   - Caps unknown issuers at `SUSPICIOUS` with `INSUFFICIENT_EVIDENCE`.
   - Explicitly reports non-issuer verified findings:  
     `"No evidence of tampering; matches known issuer pattern (not issuer-verified)"`

---

## Reference Library & Template Structure

Issuers are organized by versioned design eras:
```
reference/
  issuers.yaml                  # Issuer index & default metadata
  document_types.yaml           # Relevant check profiles per doc type
  demo_university/
    profile.yaml                # Detailed version schema & validation rules
    v2019/                      # Legacy template assets
      template.png, logo.png, seal.png, signatures/
    v2023/                      # Current template assets & specimens
      template.png, logo.png, seal.png, signatures/, specimens/
  techcert_institute/
    profile.yaml
    v2024/
      template.png, logo.png, seal.png, signatures/, specimens/
```

### Building & Validating Templates
- **Generate median template from specimens:**
  ```bash
  python tools/build_template.py --issuer demo_university --version v2023 --specimens reference/demo_university/v2023/specimens
  ```
- **Validate template library integrity & cross-issuer separation:**
  ```bash
  python tools/validate_library.py
  ```

---

## Calibration & Benchmarking

The system includes a calibration harness to benchmark detection accuracy without live QR dependencies:
```bash
# Generate adversarial tampered variants
python tools/make_tampered.py

# Run calibration evaluation & compute FAR/FRR/F1
python tools/calibrate.py
```
Outputs `calibration/calibration_report.txt` with FAR, FRR, confusion matrix, and suggested thresholds.

---

## Quickstart

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Generate demo certificate samples:**
   ```bash
   python samples/generate_samples.py
   ```
3. **Run automated test suite:**
   ```bash
   pytest tests/ -v
   ```
4. **Launch Streamlit App:**
   ```bash
   streamlit run app.py
   ```
