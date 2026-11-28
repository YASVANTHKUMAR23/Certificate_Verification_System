"""
core/signatures.py — PDF digital signature validation via pyHanko.

Wraps pyHanko's reader/validator so the rest of the app doesn't import pyHanko
directly. Returns a plain list of dicts so the caller doesn't need pyHanko
installed to understand the results.

If pyHanko is unavailable or the PDF has no signatures, returns [] safely.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional


def validate_signatures(pdf_path: str, issuer_profile: Optional[dict] = None) -> list[dict]:
    """
    Validate all embedded digital signatures in `pdf_path`.

    Returns a list of dicts, one per signature field:
        {
          "signer":  str | None,
          "valid":   bool,       # cryptographic integrity OK
          "intact":  bool,       # document not modified after signing
          "trusted": bool,       # signer cert chains to a trusted CA
          "reason":  str,        # human-readable explanation
        }

    Returns [] if pyHanko is not installed, the file has no signatures,
    or any other error occurs (error is noted in a single entry).
    """
    try:
        import pyhanko  # noqa: F401 — availability check
        from pyhanko.pdf_utils.reader import PdfFileReader
        from pyhanko.sign.validation import validate_pdf_signature
        from pyhanko.sign.validation.errors import SignatureValidationError
        from pyhanko_certvalidator import ValidationContext
    except ImportError:
        return []

    path = Path(pdf_path)
    if not path.exists() or path.suffix.lower() != ".pdf":
        return []

    results: list[dict] = []

    try:
        with open(pdf_path, "rb") as fh:
            reader = PdfFileReader(fh)
            sig_fields = reader.embedded_signatures

            if not sig_fields:
                return []

            # Build a minimal validation context (no custom trust anchors for prototype)
            vc = ValidationContext(allow_fetching=False, retroactive_revinfo=True)

            for sig in sig_fields:
                try:
                    status = validate_pdf_signature(sig, vc)
                    signer_name = None
                    try:
                        cert = status.signing_cert
                        if cert:
                            cn = cert.subject.get("common_name")
                            signer_name = cn[0] if cn else str(cert.subject)
                    except Exception:
                        pass

                    results.append(
                        {
                            "signer": signer_name,
                            "valid": status.valid,
                            "intact": status.intact,
                            "trusted": status.trusted,
                            "reason": str(status.summary()),
                        }
                    )
                except SignatureValidationError as exc:
                    results.append(
                        {
                            "signer": None,
                            "valid": False,
                            "intact": False,
                            "trusted": False,
                            "reason": f"Validation error: {exc}",
                        }
                    )
    except Exception as exc:
        results.append(
            {
                "signer": None,
                "valid": False,
                "intact": False,
                "trusted": False,
                "reason": f"Could not read signatures: {exc}",
            }
        )

    return results
