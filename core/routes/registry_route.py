"""
core/routes/registry_route.py — Route B: Registry / cryptographic route.

1. Validate embedded PDF digital signatures (pyHanko).
2. Look up the certificate ID in the local issued-certificates table.
3. Compare SHA-256 against a known original file (if supplied).
"""

from __future__ import annotations

from core import db, signatures
from core.models import DocContext, StageResult


def _fields_consistent(db_row: dict, ocr_fields: dict) -> tuple[bool | None, str]:
    """
    Compare database record fields against OCR-extracted fields.
    Returns (True, reason), (False, reason), or (None, reason) if OCR name is missing.
    """
    mismatches = []

    db_name = (db_row.get("holder_name") or "").strip().lower()
    ocr_name = (ocr_fields.get("name") or "").strip().lower()
    if not ocr_name:
        return None, "OCR name is empty"

    if db_name and ocr_name and db_name != ocr_name:
        mismatches.append(f"name: DB='{db_row.get('holder_name') or ''}' vs OCR='{ocr_fields.get('name') or ''}'")

    db_qual = (db_row.get("qualification") or "").strip().lower()
    ocr_qual = (ocr_fields.get("qualification") or "").strip().lower()
    if db_qual and ocr_qual and db_qual not in ocr_qual and ocr_qual not in db_qual:
        mismatches.append(f"qualification mismatch: DB='{db_row.get('qualification') or ''}'")

    if mismatches:
        return False, "; ".join(mismatches)
    return True, "All fields consistent with registry"


def run(doc: DocContext) -> StageResult:
    """
    Attempt registry/cryptographic verification.
    Returns a StageResult; conclusive=True when a definitive verdict is reached.
    """
    evidence: list[str] = []
    flags: list[str] = []

    # ------------------------------------------------------------------
    # Step 1: PDF digital signatures
    # ------------------------------------------------------------------
    if doc.file_type == "pdf":
        sigs = signatures.validate_signatures(doc.file_path, doc.issuer_profile)
        # Filter out entries that are pyHanko parse errors (not real signature fields)
        # A parse error has reason starting with "Could not read signatures" or similar
        # and signer=None with valid=False — these mean the PDF has no readable sig structure,
        # not that a signature was tampered.
        real_sigs = [
            s for s in sigs
            if not (
                s.get("signer") is None
                and not s.get("valid")
                and not s.get("intact")
                and s.get("reason", "").startswith("Could not")
            )
        ]
        if real_sigs:
            evidence.append(f"Found {len(real_sigs)} digital signature(s)")
            for sig in real_sigs:
                signer = sig.get("signer") or "unknown"
                if sig.get("valid") and sig.get("intact"):
                    if sig.get("trusted"):
                        evidence.append(
                            f"Signature by '{signer}': VALID, INTACT, TRUSTED ✓"
                        )
                        return StageResult(
                            stage_name="Route B: Registry / Cryptographic",
                            conclusive=True,
                            verdict="GENUINE",
                            confidence=0.99,
                            evidence=evidence,
                            flags=[],
                        )
                    else:
                        evidence.append(
                            f"Signature by '{signer}': valid but signer NOT trusted"
                        )
                else:
                    evidence.append(
                        f"Signature by '{signer}': INVALID or document MODIFIED after signing ✗"
                    )
                    flags.append("INVALID_SIGNATURE")
                    return StageResult(
                        stage_name="Route B: Registry / Cryptographic",
                        conclusive=True,
                        verdict="FAKE",
                        confidence=0.99,
                        evidence=evidence + flags,
                        flags=flags,
                    )
        else:
            evidence.append("No embedded digital signatures found")
    else:
        evidence.append("Skipped digital signature check (image file)")

    # ------------------------------------------------------------------
    # Step 2: Local issued-certificate registry lookup
    # ------------------------------------------------------------------
    issuer_id = doc.issuer_id
    cert_id = (doc.candidate_fields.get("cert_id") or "").strip()

    if issuer_id and cert_id:
        db_row = db.lookup_issued_cert(issuer_id, cert_id)
        if db_row:
            raw_status = (db_row.get("status") or "active").lower()
            if "revok" in raw_status:
                evidence.append(f"Certificate {cert_id} found in registry — STATUS: REVOKED ✗")
                flags.append("REVOKED")
                return StageResult(
                    stage_name="Route B: Registry / Cryptographic",
                    conclusive=True,
                    verdict="FAKE",
                    confidence=0.98,
                    evidence=evidence,
                    flags=flags,
                )

            consistent, reason = _fields_consistent(db_row, doc.candidate_fields)
            if consistent is None:
                evidence.append(f"Certificate {cert_id} found in local registry, but OCR name missing — inconclusive")
            elif consistent:
                evidence.append(f"Certificate {cert_id} verified in local issuer registry — fields match ✓")
                flags.append("LOCAL_REGISTRY_MATCH")
                return StageResult(
                    stage_name="Route B: Registry / Cryptographic",
                    conclusive=True,
                    verdict="GENUINE",
                    confidence=0.95,
                    evidence=evidence,
                    flags=flags,
                )
            else:
                evidence.append(f"Certificate {cert_id} found but FIELDS DIFFER: {reason} ✗")
                flags.append("FIELDS_DIFFER")
                return StageResult(
                    stage_name="Route B: Registry / Cryptographic",
                    conclusive=True,
                    verdict="FAKE",
                    confidence=0.96,
                    evidence=evidence,
                    flags=flags,
                )
        else:
            evidence.append(f"Certificate ID '{cert_id}' not found in local registry")
    else:
        evidence.append(
            "Skipped registry lookup "
            f"(issuer_id={'missing' if not issuer_id else issuer_id}, "
            f"cert_id={'missing' if not cert_id else cert_id})"
        )

    # ------------------------------------------------------------------
    # Step 3: SHA-256 comparison against known original
    # ------------------------------------------------------------------
    if doc.original_file_path:
        from core.intake import compute_sha256
        orig_hash = compute_sha256(doc.original_file_path)
        if orig_hash == doc.file_hash:
            evidence.append("SHA-256 matches the supplied original file ✓")
            return StageResult(
                stage_name="Route B: Registry / Cryptographic",
                conclusive=True,
                verdict="GENUINE",
                confidence=0.98,
                evidence=evidence,
                flags=[],
            )
        else:
            evidence.append("SHA-256 does NOT match the supplied original file ✗")
            flags.append("HASH_MISMATCH_KNOWN_ORIGINAL")

    # Inconclusive — pass to forensic route
    return StageResult(
        stage_name="Route B: Registry / Cryptographic",
        conclusive=False,
        verdict=None,
        confidence=0.0,
        evidence=evidence + flags,
        flags=flags,
    )
