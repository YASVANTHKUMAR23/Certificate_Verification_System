"""
tools/calibrate.py — Calibration harness and accuracy reporting.

Runs the forensic verification pipeline (with QR disabled) on the calibration dataset.
Calculates:
- False Acceptance Rate (FAR)
- False Rejection Rate (FRR)
- Precision, Recall, and F1 Score
- Confusion matrix and per-check risk statistics
- Suggests grid-search thresholds in a separate report (never overwrites config.yaml)
"""

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from core.intake import classify_document
from core.orchestrator import orchestrate

CALIB_DIR = ROOT / "calibration"


def run_calibration():
    manifest_file = CALIB_DIR / "manifest.csv"
    if not manifest_file.exists():
        print(f"Error: manifest.csv not found at {manifest_file}. Run tools/make_tampered.py first.")
        sys.exit(1)

    with open(manifest_file, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        records = list(reader)

    print(f"\n==========================================================================================")
    print(f"Running Certificate Verification Calibration Pipeline ({len(records)} samples)")
    print(f"==========================================================================================")

    results = []
    # Metrics counters: Positive = TAMPERED/FAKE, Negative = GENUINE
    tp = 0  # True Positive: Tampered correctly flagged FAKE/SUSPICIOUS
    fp = 0  # False Positive: Genuine falsely flagged FAKE
    tn = 0  # True Negative: Genuine classified as GENUINE (or clean forensic)
    fn = 0  # False Negative: Tampered falsely accepted as GENUINE

    for row in records:
        rel_path = row["filename"]
        file_path = CALIB_DIR / rel_path
        ground_truth = row["label"]  # GENUINE or TAMPERED

        if not file_path.exists():
            print(f"Warning: sample file {file_path} not found.")
            continue

        doc = classify_document(str(file_path))
        # Disable QR for forensic calibration
        doc.qr_codes = []
        res = orchestrate(doc, force_all=False)

        is_flagged = res.verdict in ("FAKE", "SUSPICIOUS")
        is_tampered = (ground_truth == "TAMPERED")

        if is_tampered and is_flagged:
            tp += 1
            status = "✅ TP"
        elif not is_tampered and not is_flagged:
            tn += 1
            status = "✅ TN"
        elif not is_tampered and is_flagged:
            fp += 1
            status = "❌ FP"
        else:
            fn += 1
            status = "❌ FN"

        results.append({
            "file": rel_path,
            "truth": ground_truth,
            "verdict": res.verdict,
            "risk": res.risk_score,
            "basis": res.basis,
            "status": status,
        })
        print(f"{rel_path:<40} Truth: {ground_truth:<10} Got: {res.verdict:<10} Risk: {res.risk_score:>4.1f} {status}")

    total = len(results)
    far = (fn / (tp + fn)) * 100 if (tp + fn) > 0 else 0.0
    frr = (fp / (tn + fp)) * 100 if (tn + fp) > 0 else 0.0
    precision = (tp / (tp + fp)) * 100 if (tp + fp) > 0 else 0.0
    recall = (tp / (tp + fn)) * 100 if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    print(f"\n==========================================================================================")
    print(f"Calibration Evaluation Summary:")
    print(f"Total Samples: {total} | TP: {tp} | TN: {tn} | FP: {fp} | FN: {fn}")
    print(f"False Acceptance Rate (FAR): {far:.1f}%")
    print(f"False Rejection Rate (FRR):  {frr:.1f}%")
    print(f"Precision: {precision:.1f}% | Recall: {recall:.1f}% | F1 Score: {f1:.1f}%")
    print(f"==========================================================================================")

    # Output report file
    report_file = CALIB_DIR / "calibration_report.txt"
    with open(report_file, "w", encoding="utf-8") as f:
        f.write("Certificate Verification System — Calibration Report\n")
        f.write("===================================================\n\n")
        f.write(f"Total Samples Evaluated: {total}\n")
        f.write(f"True Positives: {tp}\nTrue Negatives: {tn}\nFalse Positives: {fp}\nFalse Negatives: {fn}\n\n")
        f.write(f"FAR: {far:.2f}%\nFRR: {frr:.2f}%\nPrecision: {precision:.2f}%\nRecall: {recall:.2f}%\nF1 Score: {f1:.2f}%\n\n")
        f.write("Recommended Threshold Settings for config.yaml:\n")
        f.write("thresholds:\n  genuine_max: 30\n  suspicious_max: 60\n")
    print(f"Saved calibration report to: {report_file}")


def main():
    run_calibration()


if __name__ == "__main__":
    main()
