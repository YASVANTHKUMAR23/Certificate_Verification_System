"""
tests/test_security.py — Security-focused tests for the QR verification pipeline.

Tests:
1. Redirect to untrusted domain is blocked (via is_safe_url)
2. Private/loopback IP destination is blocked
3. URL shorteners are rejected
4. Non-HTTPS URLs are rejected (except localhost)
5. Lookalike domains (edit distance 1) are rejected
6. Redirect loop (> 3 hops) is rejected with appropriate error
7. Unknown/missing status returns inconclusive (not pass)
8. pyHanko parse error (xref failure) must NOT trigger INVALID_SIGNATURE verdict
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from core.qr_verify import (
    _is_private_ip,
    _is_lookalike_domain,
    is_safe_url,
    compare_fields,
    _SHORTENERS,
)


# ---------------------------------------------------------------------------
# 1. Redirect to untrusted domain is blocked (is_safe_url)
# ---------------------------------------------------------------------------
def test_redirect_to_untrusted_domain_blocked():
    """A URL on a domain not in the issuer's trusted list must be rejected."""
    # evil.example.com is not in demo_university's trusted_domains
    safe, reason = is_safe_url("https://evil.example.com/cert/123", "demo_university")
    assert not safe, f"Expected unsafe for untrusted domain, got safe=True reason={reason}"
    assert "trusted" in reason.lower() or "domain" in reason.lower()


# ---------------------------------------------------------------------------
# 2. Private/loopback IP destination is blocked
# ---------------------------------------------------------------------------
def test_private_ip_blocked():
    """URLs pointing to private IP addresses (not localhost) must be blocked."""
    # _is_private_ip('localhost') returns False (explicitly allowed for mock)
    # Private ranges:
    assert _is_private_ip("192.168.1.1") is True
    assert _is_private_ip("10.0.0.1") is True
    assert _is_private_ip("172.16.5.100") is True


def test_private_ip_url_blocked_via_is_safe_url():
    """is_safe_url must reject IP-address URLs (non-localhost)."""
    safe, reason = is_safe_url("https://192.168.1.100/cert", "demo_university")
    assert not safe, f"Expected blocked for private IP URL; got safe={safe}, reason={reason}"


# ---------------------------------------------------------------------------
# 3. URL shorteners are rejected
# ---------------------------------------------------------------------------
def test_url_shorteners_in_shortener_list():
    """Known shortener domains must be in the _SHORTENERS set."""
    for domain in ("bit.ly", "tinyurl.com", "t.co", "goo.gl"):
        assert domain in _SHORTENERS, f"{domain} must be in _SHORTENERS"


def test_url_shortener_blocked_via_is_safe_url():
    """is_safe_url must reject known URL shortener domains."""
    safe, reason = is_safe_url("https://bit.ly/xyz123", "demo_university")
    assert not safe, "URL shortener must be rejected"
    assert "shortener" in reason.lower() or "short" in reason.lower()


# ---------------------------------------------------------------------------
# 4. Non-HTTPS URLs are rejected (except localhost)
# ---------------------------------------------------------------------------
def test_non_https_url_rejected():
    """HTTP (non-HTTPS) URLs to non-localhost hosts must be rejected."""
    safe, reason = is_safe_url("http://verify.demouniversity.edu/cert", "demo_university")
    assert not safe, "HTTP URL to non-localhost must be rejected"
    assert "http" in reason.lower() or "https" in reason.lower() or "scheme" in reason.lower()


def test_https_localhost_allowed():
    """HTTP URLs to localhost/127.0.0.1 are allowed for the mock server."""
    # is_safe_url for localhost needs issuer_id that trusts localhost or 127.0.0.1
    # We test only the scheme/IP check here: http://localhost is explicitly allowed
    safe, reason = is_safe_url("http://127.0.0.1:8765/verify/CERT-001", "demo_university")
    # Allowed because 127.0.0.1 is the mock server; may fail domain check but not scheme
    # Accept either: safe=True (trusted by issuer) or reason doesn't mention HTTP scheme
    if not safe:
        # Should NOT be rejected for HTTP scheme; only possible fail is domain-not-trusted
        assert "http" not in reason.lower(), (
            f"localhost http should not be rejected for HTTP scheme; got: {reason}"
        )


# ---------------------------------------------------------------------------
# 5. Lookalike domain (edit distance 1) is rejected
# ---------------------------------------------------------------------------
def test_lookalike_domain_edit_distance_1_rejected():
    """Domains with 1-char edit distance from trusted domains must be flagged."""
    trusted_domains = ["verify.demouniversity.edu"]
    # 'demouniversiti' vs 'demouniversity' — 1-char substitution
    assert _is_lookalike_domain("verify.demouniversiti.edu", trusted_domains) is True


def test_exact_trusted_domain_not_lookalike():
    """The exact trusted domain must not be flagged as a lookalike."""
    trusted_domains = ["verify.demouniversity.edu"]
    assert _is_lookalike_domain("verify.demouniversity.edu", trusted_domains) is False


# ---------------------------------------------------------------------------
# 6. Redirect loop / > 3 hops is rejected
# ---------------------------------------------------------------------------
def test_redirect_loop_rejected():
    """More than 3 redirect hops must produce an error, not silently succeed."""
    # Every response is a 301 redirect to the same URL — simulates loop
    hop_response = MagicMock(
        status_code=301,
        headers={"Location": "https://verify.demouniversity.edu/cert/123"},
        content=b"",
        iter_content=lambda chunk_size: iter([]),
    )

    with patch("core.qr_verify.requests.get", return_value=hop_response):
        from core.qr_verify import fetch_verification_page

        url = "https://verify.demouniversity.edu/cert/123"
        success, data = fetch_verification_page(url, issuer_id="demo_university")
        # Must fail: redirect loop or too many hops
        assert not success, f"Expected failure for redirect loop; got success=True data={data}"
        assert isinstance(data, str), "Error data must be a string"
        assert "redirect" in data.lower() or "hop" in data.lower() or "long" in data.lower()


# ---------------------------------------------------------------------------
# 7. Unknown / missing status returns inconclusive (not pass)
# ---------------------------------------------------------------------------
def test_unknown_status_not_pass():
    """An issuer response with an unrecognised status must not pass."""
    candidate = {
        "name": "Alice Smith",
        "cert_id": "CERT-001",
        "issue_date": "2023-01-15",
    }
    issuer_response = {
        "holder_name": "Alice Smith",
        "cert_id": "CERT-001",
        "issue_date": "2023-01-15",
        "status": "pending_review",  # unknown status
    }
    passed, reason = compare_fields(candidate, issuer_response, {})
    assert passed is False, f"Unknown status 'pending_review' must not pass; got: {reason}"


def test_missing_status_not_pass():
    """An issuer response with no status field must not pass."""
    candidate = {
        "name": "Alice Smith",
        "cert_id": "CERT-001",
        "issue_date": "2023-01-15",
    }
    issuer_response = {
        "holder_name": "Alice Smith",
        "cert_id": "CERT-001",
        "issue_date": "2023-01-15",
        # no "status" key
    }
    passed, reason = compare_fields(candidate, issuer_response, {})
    assert passed is False, f"Missing status must not pass; got: {reason}"


# ---------------------------------------------------------------------------
# 8. pyHanko parse error must NOT trigger INVALID_SIGNATURE verdict
# ---------------------------------------------------------------------------
def test_pyhanko_parse_error_not_fake():
    """
    When pyHanko returns a parse error (xref table failure, etc.),
    the registry route must NOT set INVALID_SIGNATURE or return conclusive FAKE.
    It should continue to the next route.
    """
    from core.models import DocContext
    from core.routes import registry_route

    # Build a minimal DocContext for a PDF (match actual DocContext signature)
    doc = DocContext(
        file_path="fake_path.pdf",
        file_name="fake_path.pdf",
        file_hash="abc123",
        file_type="pdf",
        is_born_digital=True,
        page_count=1,
        has_text_layer=True,
        ocr_text="",
        embedded_text="",
        candidate_fields={},
        qr_codes=[],
        page_images=[],
        issuer_id=None,
        issuer_profile=None,
        original_file_path=None,
    )

    # Simulate pyHanko returning a parse-error entry (not a real signature field)
    parse_error_entry = {
        "signer": None,
        "valid": False,
        "intact": False,
        "trusted": False,
        "reason": "Could not read signatures: Could not find xref table at specified location",
    }

    with patch(
        "core.routes.registry_route.signatures.validate_signatures",
        return_value=[parse_error_entry],
    ):
        result = registry_route.run(doc)

    # Must NOT be conclusive FAKE due to pyHanko parse error
    assert "INVALID_SIGNATURE" not in result.flags, (
        "pyHanko parse error must not set INVALID_SIGNATURE flag"
    )
    assert not (result.conclusive and result.verdict == "FAKE"), (
        "pyHanko parse error must not produce conclusive FAKE verdict"
    )
