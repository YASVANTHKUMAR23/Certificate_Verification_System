# Certificate Verification Calibration Dataset

This directory contains labelled test specimens used for benchmark testing, accuracy calibration, and threshold optimization.

## Directory Structure
- `genuine/`: Manually labelled and certified genuine certificate files.
- `tampered/`: Systematically generated tampered/forged certificates with known modifications.
- `manifest.csv`: Machine-readable metadata describing each sample (filename, label, modification_type, source, expected_basis).

## Running Calibration
Execute:
```bash
python tools/calibrate.py
```
This runs the complete forensic pipeline across all calibration samples with live QR disabled to compute:
- False Acceptance Rate (FAR)
- False Rejection Rate (FRR)
- Precision, Recall, and F1 Score
- Per-check risk contributions
- Grid-search recommended thresholds for `config.yaml`
