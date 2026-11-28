"""
checks/duplicate_detection.py — Cross-certificate duplicate detection.

Stores the hash, pHash, and cert ID of every verified file in SQLite.
Flags:
- Exact SHA-256 duplicates
- Near-duplicate images (pHash Hamming distance ≤ 10)
- Same certificate ID with a different file/name (identity swap)

This check is the persistent memory of all past verifications.
"""

from __future__ import annotations

from core import db
from core.models import CheckResult, DocContext


def run(doc: DocContext) -> CheckResult:
    issues: list[str] = []
    risk = 0.0
    phash_str: str = ""

    try:
        # Compute perceptual hash for near-duplicate detection
        import imagehash
        if doc.page_images:
            phash = imagehash.phash(doc.page_images[0])
            phash_str = str(phash)

        cert_id = (doc.candidate_fields.get("cert_id") or "").strip()
        holder = (doc.candidate_fields.get("name") or "").strip()

        # Check for duplicates in the verified_hashes store
        dup = db.check_duplicate(doc.file_hash, phash_str, cert_id)

        if dup:
            dup_type = dup["type"]
            match = dup.get("match", {})
            prev_name = (match.get("holder_name") or "").strip()
            prev_cert_id = (match.get("cert_id") or "").strip()

            if dup_type == "exact_duplicate":
                if prev_name and holder and prev_name.lower() != holder.lower():
                    issues.append(
                        f"EXACT DUPLICATE with DIFFERENT NAME: "
                        f"previously seen as '{prev_name}', now '{holder}' — IDENTITY SWAP"
                    )
                    risk = 100.0
                else:
                    issues.append(
                        f"Exact duplicate of previously verified file "
                        f"(holder='{prev_name}', verdict={match.get('verdict','?')})"
                    )
                    risk = 5.0  # informational (0-10)

            elif dup_type == "id_reuse_different_file":
                if prev_name and holder and prev_name.lower() != holder.lower():
                    issues.append(
                        f"Certificate ID '{cert_id}' previously seen with a DIFFERENT HOLDER "
                        f"(holder='{prev_name}') — IDENTITY SWAP"
                    )
                    risk = 85.0
                else:
                    issues.append(
                        f"Certificate ID '{cert_id}' previously seen with a different file "
                        f"(holder='{prev_name}')"
                    )
                    risk = 10.0

            elif dup_type == "near_duplicate":
                ham = dup.get("hamming", "?")
                if prev_name and holder and prev_name.lower() != holder.lower():
                    issues.append(
                        f"Near-duplicate: pHash Hamming distance={ham} to different holder '{prev_name}'"
                    )
                    risk = 80.0
                else:
                    issues.append(
                        f"Near-duplicate: pHash Hamming distance={ham} to '{prev_name}'"
                    )
                    risk = 15.0

        if not issues:
            return CheckResult(
                "duplicate_detection", "PASS", 0.0,
                "No duplicates found in verification history",
                [],
            )

        risk = min(100.0, risk)
        status = "PASS" if risk <= 10 else ("WARN" if risk < 70 else "FAIL")
        return CheckResult("duplicate_detection", status, risk, issues[0], issues)

    except Exception as exc:
        return CheckResult(
            "duplicate_detection", "ERROR", 10.0, f"Duplicate check failed: {exc}"
        )
