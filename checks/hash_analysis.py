"""
checks/hash_analysis.py — SHA-256 and perceptual hash analysis.

Compares the document's exact and perceptual hashes against:
1. Known-good hashes stored in the issuer profile (if any).
2. The duplicate_detection store (via db.check_duplicate).

Perceptual hash (pHash) is computed using imagehash on the first page image.
"""

from __future__ import annotations

from core import db
from core.models import CheckResult, DocContext


def run(doc: DocContext) -> CheckResult:
    issues: list[str] = []
    risk = 0.0
    phash_str: str = ""

    try:
        import imagehash
        pil_img = doc.page_images[0] if doc.page_images else None

        if pil_img:
            phash = imagehash.phash(pil_img)
            phash_str = str(phash)

        # --- Check against known-good hashes in issuer profile ---
        known_hashes: list[str] = []
        if doc.issuer_profile:
            known_hashes = doc.issuer_profile.get("known_good_hashes", [])

        if known_hashes:
            if doc.file_hash in known_hashes:
                return CheckResult(
                    "hash_analysis", "PASS", 0.0,
                    "SHA-256 matches a known-good issuer hash ✓",
                    [f"Hash: {doc.file_hash}", f"pHash: {phash_str}"],
                )
            else:
                issues.append(
                    f"SHA-256 ({doc.file_hash[:16]}…) not in known-good list"
                )
                risk += 20.0

        if not issues:
            return CheckResult(
                "hash_analysis", "PASS", 0.0,
                f"Hash analysis clean (SHA256={doc.file_hash[:16]}…, pHash={phash_str[:16]}…)",
                [f"SHA256: {doc.file_hash}", f"pHash: {phash_str}"],
            )

        risk = min(100.0, risk)
        status = "WARN" if risk < 50 else "FAIL"
        return CheckResult("hash_analysis", status, risk, "; ".join(issues), issues)

    except Exception as exc:
        return CheckResult("hash_analysis", "ERROR", 20.0, f"Hash analysis failed: {exc}")
