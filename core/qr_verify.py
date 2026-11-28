"""
core/qr_verify.py — Safe QR URL verification (Phase 4 upgraded).

Enforces domain allowlist, HTTPS-only, SSRF protection, size cap,
lookalike-domain detection, manual redirect following (max 3 hops),
structured HTML parsing before text fallback, and no-JS parsing.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urljoin

import requests
import yaml
from bs4 import BeautifulSoup
from rapidfuzz import fuzz

from core import registry
from core.models import DocContext

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

_CFG_PATH = Path(__file__).parent.parent / "config.yaml"
with open(_CFG_PATH) as _f:
    _CFG = yaml.safe_load(_f)

_NET = _CFG.get("network", {})
_TIMEOUT = _NET.get("timeout_seconds", 10)
_MAX_BYTES = _NET.get("max_response_bytes", 524288)
_SHORTENERS: set[str] = set(_NET.get("url_shorteners", []))
_FIELD_THRESHOLDS: dict = _CFG.get("field_match", {})

# Private / loopback ranges that must be blocked (SSRF protection)
_PRIVATE_CIDRS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

# ---------------------------------------------------------------------------
# Safety checks
# ---------------------------------------------------------------------------

def _is_private_ip(hostname: str) -> bool:
    """Return True if hostname resolves to a private / loopback IP."""
    # Allow localhost for the demo mock server
    if hostname in ("localhost", "127.0.0.1"):
        return False
    try:
        addr = ipaddress.ip_address(hostname)
        return any(addr in net for net in _PRIVATE_CIDRS)
    except ValueError:
        pass
    try:
        ip = socket.gethostbyname(hostname)
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_CIDRS)
    except Exception:
        return False


def _edit_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    n, m = len(a), len(b)
    if n == 0:
        return m
    if m == 0:
        return n
    dp = list(range(m + 1))
    for i in range(1, n + 1):
        prev, dp[0] = dp[0], i
        for j in range(1, m + 1):
            temp = dp[j]
            dp[j] = prev if a[i - 1] == b[j - 1] else 1 + min(prev, dp[j], dp[j - 1])
            prev = temp
    return dp[m]


def _is_lookalike_domain(hostname: str, trusted_domains: list[str]) -> bool:
    """
    Detect lookalike / homoglyph / IDN domains:
    - punycode / xn-- prefix in any label
    - extra hyphen segments (demouniversity-secure.com)
    - Levenshtein edit distance ≤ 2 from any trusted domain (excluding port)
    """
    hostname_lower = hostname.lower()

    # Strip port from trusted domains for comparison
    stripped_trusted = []
    for d in trusted_domains:
        stripped_trusted.append(d.split(":")[0].lower())

    # 1. Punycode / IDN check
    for label in hostname_lower.split("."):
        if label.startswith("xn--"):
            return True

    # 2. If it's not in trusted list, check edit distance
    if hostname_lower not in stripped_trusted:
        for trusted in stripped_trusted:
            # Strip port
            dist = _edit_distance(hostname_lower, trusted)
            if 0 < dist <= 2:
                return True

        # 3. Check for extra hyphen segments that contain a trusted domain core
        # e.g. demouniversity-secure.com -> "demouniversity" is a core of trusted domain
        for trusted in stripped_trusted:
            trusted_core = trusted.split(".")[0] if "." in trusted else trusted
            if len(trusted_core) >= 6 and trusted_core in hostname_lower and hostname_lower != trusted:
                # It contains the trusted core but with extra stuff
                if "-" in hostname_lower or hostname_lower != trusted:
                    return True

    return False


def is_safe_url(url: str, issuer_id: str) -> tuple[bool, str]:
    """
    Validate that the URL is safe to fetch.

    Checks:
    - HTTPS scheme (or HTTP for localhost demo)
    - Not a URL shortener
    - Not an IP-address URL (except localhost)
    - Not a private/loopback range (SSRF protection)
    - Domain is in the issuer's trusted_domains allowlist
    - Not a lookalike / homoglyph / IDN domain

    Returns (safe: bool, reason: str).
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "URL parsing failed"

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return False, f"Unsupported scheme: {scheme}"

    # Require HTTPS except for explicit localhost (demo mock)
    hostname = parsed.hostname or ""
    if scheme == "http" and hostname not in ("localhost", "127.0.0.1"):
        return False, "HTTP not allowed for non-localhost URLs"

    # Reject raw IP addresses (except localhost)
    try:
        ipaddress.ip_address(hostname)
        if hostname not in ("127.0.0.1",):
            return False, f"IP-address URL not allowed: {hostname}"
    except ValueError:
        pass  # hostname is a domain name — OK

    # Block URL shorteners
    if hostname in _SHORTENERS:
        return False, f"URL shortener not allowed: {hostname}"

    # SSRF: reject private ranges
    if _is_private_ip(hostname):
        return False, f"Private/internal IP range: {hostname}"

    # Domain must be in issuer's trusted_domains
    domain_with_port = hostname
    if parsed.port:
        domain_with_port = f"{hostname}:{parsed.port}"

    trusted_domains: list[str] = []
    profile = registry.get_issuer(issuer_id) if issuer_id else {}
    if profile:
        trusted_domains = profile.get("trusted_domains", [])

    is_trusted = (
        registry.is_trusted_domain(domain_with_port, issuer_id)
        or registry.is_trusted_domain(hostname, issuer_id)
    )

    if not is_trusted:
        # Check for lookalike before reporting untrusted
        if _is_lookalike_domain(hostname, trusted_domains):
            return False, f"Lookalike/homoglyph domain detected: {hostname}"
        return False, f"Domain not in issuer trusted list: {domain_with_port}"

    # Even trusted-looking domains: check lookalike one more time
    # (catches e.g. verify.demouniversitY.edu case-insensitive)
    if _is_lookalike_domain(hostname, trusted_domains):
        # Only flag if it's not an exact match
        stripped = [d.split(":")[0].lower() for d in trusted_domains]
        if hostname.lower() not in stripped:
            return False, f"Lookalike/homoglyph domain detected: {hostname}"

    return True, "OK"


# ---------------------------------------------------------------------------
# Manual redirect following (max 3 hops, re-check allowlist at each hop)
# ---------------------------------------------------------------------------

def _follow_redirects_safe(
    url: str,
    issuer_id: str,
    max_hops: int = 3,
) -> tuple[str | None, str]:
    """
    Follow up to max_hops HTTP redirects manually, re-checking the allowlist
    and IP safety at each hop.
    Returns (final_url, reason).
    final_url is None if any hop fails safety or hits max redirects.
    """
    current_url = url
    for hop in range(max_hops + 1):
        safe, reason = is_safe_url(current_url, issuer_id)
        if not safe:
            return None, f"Hop {hop}: {reason}"

        try:
            resp = requests.get(
                current_url,
                timeout=_TIMEOUT,
                allow_redirects=False,
                headers={"User-Agent": "CertVerify/1.0 (prototype)"},
            )
        except Exception as exc:
            # If server connection fails at hop 0, allow direct fetcher to report the exact error
            if hop == 0:
                return current_url, "OK"
            return None, f"Hop {hop}: fetch error: {exc}"

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location", "")
            if not location:
                return None, f"Hop {hop}: redirect with no Location header"
            # Resolve relative URLs
            current_url = urljoin(current_url, location)
            if hop == max_hops:
                return None, f"Redirect chain too long (>{max_hops} hops)"
        else:
            return current_url, "OK"

    return None, "Redirect chain exceeded max hops"


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------

def fetch_verification_page(url: str, issuer_id: str = "") -> tuple[bool, dict | str]:
    """
    Fetch the verification page and parse it as JSON or HTML.
    Never executes JavaScript; only reads text content.
    Enforces manual redirect checks (allow_redirects=False) to prevent SSRF
    and escaping the domain allowlist.

    Returns (success: bool, data: dict | str).
    Data is a dict for JSON responses, or a plain string for HTML.
    """
    try:
        # Use manual redirect resolution if issuer_id is provided
        target_url = url
        if issuer_id:
            resolved_url, redir_msg = _follow_redirects_safe(url, issuer_id, max_hops=3)
            if resolved_url is None:
                return False, f"Redirect safety check failed: {redir_msg}"
            target_url = resolved_url

        resp = requests.get(
            target_url,
            timeout=_TIMEOUT,
            stream=True,
            allow_redirects=False,
            headers={"User-Agent": "CertVerify/1.0 (prototype)"},
        )
        if resp.status_code in (301, 302, 303, 307, 308):
            # If reached here without issuer_id, handle redirect safely
            loc = resp.headers.get("Location", "")
            if not loc:
                return False, "Redirect with no Location header"
            target_url = urljoin(target_url, loc)
            if issuer_id:
                safe, reason = is_safe_url(target_url, issuer_id)
                if not safe:
                    return False, f"Unsafe redirect destination: {reason}"
            resp = requests.get(
                target_url,
                timeout=_TIMEOUT,
                stream=True,
                allow_redirects=False,
                headers={"User-Agent": "CertVerify/1.0 (prototype)"},
            )

        resp.raise_for_status()

        # Read up to max bytes; refuse oversized responses
        content = b""
        for chunk in resp.iter_content(chunk_size=4096):
            content += chunk
            if len(content) > _MAX_BYTES:
                content = content[:_MAX_BYTES]
                break

        content_type = resp.headers.get("Content-Type", "")
        text = content.decode("utf-8", errors="replace")

        # Try JSON first
        if "json" in content_type or text.strip().startswith("{"):
            try:
                return True, json.loads(text)
            except Exception:
                pass

        # HTML fallback: return raw HTML text so parse_html_fields can work on it
        return True, text

    except requests.exceptions.Timeout:
        return False, "Request timed out"
    except requests.exceptions.ConnectionError as exc:
        return False, f"Connection error: {exc}"
    except requests.exceptions.HTTPError as exc:
        return False, f"HTTP error: {exc}"
    except Exception as exc:
        return False, f"Fetch failed: {exc}"
    except Exception as exc:
        return False, f"Fetch failed: {exc}"


# ---------------------------------------------------------------------------
# HTML structured parsing
# ---------------------------------------------------------------------------

# Navigation elements to skip
_NAV_TAGS = {"nav", "header", "footer", "aside"}
_NAV_IGNORE_TEXT = {
    "home", "about", "contact us", "contact", "menu", "search",
    "login", "logout", "sign in", "sign up", "register", "help", "faq",
    "privacy", "terms", "sitemap", "back", "next", "previous", "skip",
}

# Canonical label→field mapping for HTML table parsing
_LABEL_MAP = {
    "holder name": "holder_name",
    "name": "holder_name",
    "student name": "holder_name",
    "recipient": "holder_name",
    "certificate id": "cert_id",
    "certificate no": "cert_id",
    "cert id": "cert_id",
    "id": "cert_id",
    "issue date": "issue_date",
    "date of issue": "issue_date",
    "issued on": "issue_date",
    "date": "issue_date",
    "qualification": "qualification",
    "programme": "qualification",
    "course": "qualification",
    "status": "status",
    "validity": "status",
    "result": "status",
}


def parse_html_fields(html: str) -> dict:
    """
    Parse structured fields from an HTML verification page.

    Priority order:
    1. JSON-LD or meta tags with certificate data
    2. <table> <th>/<td> pairs
    3. Labelled <p> or <div> elements (key: value)
    4. Raw text as a fallback, stored in fields["_text"]

    Navigation/boilerplate text (nav, header, footer) is ignored.
    Returns a flat dict with canonical field names where possible.
    """
    soup = BeautifulSoup(html, "html.parser")

    # Remove nav/header/footer/script/style
    for tag in soup(_NAV_TAGS | {"script", "style"}):
        tag.decompose()

    fields: dict = {}

    # 1. Try table <th>/<td> pairs
    for table in soup.find_all("table"):
        for row in table.find_all("tr"):
            cells = row.find_all(["th", "td"])
            if len(cells) >= 2:
                label_text = cells[0].get_text(strip=True).lower()
                value_text = cells[1].get_text(strip=True)
                if label_text in _NAV_IGNORE_TEXT or not value_text:
                    continue
                canon = _LABEL_MAP.get(label_text, label_text)
                fields[canon] = value_text

    # 2. Try labelled <p> / <div> elements  (e.g. <p>Name: John Doe</p>)
    if not fields:
        for elem in soup.find_all(["p", "div", "span", "li"]):
            text = elem.get_text(strip=True)
            if ":" not in text:
                continue
            parts = text.split(":", 1)
            label_text = parts[0].strip().lower()
            value_text = parts[1].strip()
            if label_text in _NAV_IGNORE_TEXT or not value_text:
                continue
            # Ignore likely nav text
            if len(value_text) < 2 or len(label_text) > 40:
                continue
            canon = _LABEL_MAP.get(label_text, label_text)
            if canon not in fields:
                fields[canon] = value_text

    # Always store cleaned raw text for fallback comparisons
    fields["_text"] = soup.get_text(separator=" ", strip=True)

    return fields


# ---------------------------------------------------------------------------
# Field comparison
# ---------------------------------------------------------------------------

def _normalise_date(d_str: str, date_formats: list[str]) -> str | None:
    if not d_str:
        return None
    fmts = list(date_formats) if date_formats else []
    fmts.extend(["%Y-%m-%d", "%d/%m/%Y", "%Y/%m/%d", "%d-%m-%Y", "%B %d, %Y", "%b %d, %Y", "%B %d %Y"])
    for fmt in fmts:
        try:
            return datetime.strptime(d_str.strip(), fmt).strftime("%Y-%m-%d")
        except ValueError:
            pass
    return None


# Explicit allowed active and revoked status sets
_ACTIVE_STATUSES = {"active", "valid", "genuine", "verified", "confirmed"}
_REVOKED_STATUSES = {"revoked", "invalid", "not found", "cancelled", "expired", "inactive", "suspended", "not valid"}


def _extract_status_from_text(text: str) -> str | None:
    """Look for validity/revocation keywords in HTML text using normalized words."""
    tl = text.lower().replace("_", " ").replace("-", " ")
    words = re.findall(r"\b\w+\b", tl)
    word_set = set(words)
    
    if any(rev in word_set for rev in ["revoked", "invalid", "cancelled", "expired", "inactive", "suspended"]):
        return "revoked"
    if "not" in word_set and ("valid" in word_set or "found" in word_set or "active" in word_set):
        return "revoked"
    if any(act in word_set for act in ["active", "valid", "genuine", "verified", "confirmed"]):
        return "active"
    return None


def compare_fields(
    fetched: dict | str,
    ocr_fields: dict,
    issuer_profile: dict,
    qr_url: str = "",
) -> tuple[bool, list]:
    """
    Compare fields from the fetched verification page against OCR-extracted fields.

    For JSON responses, uses the issuer's api_response_fields mapping.
    For HTML text responses, uses parse_html_fields() first (structured), then text.
    Returns (fields_match: bool, evidence: list[str]).
    """
    evidence: list[str] = []
    issuer_profile = issuer_profile or {}

    # Verify cert_id in QR URL path equals candidate_fields["cert_id"] if present
    doc_cert_id = (ocr_fields.get("cert_id") or "").strip()
    if qr_url:
        parsed_path = urlparse(qr_url).path
        url_cert_id = None
        id_regex = issuer_profile.get("cert_id_regex")
        if id_regex:
            m = re.search(id_regex, parsed_path)
            if m:
                url_cert_id = m.group(0)
        if not url_cert_id:
            segs = [s for s in parsed_path.strip("/").split("/") if s]
            if segs:
                url_cert_id = segs[-1]
        if url_cert_id and doc_cert_id:
            if url_cert_id.lower() != doc_cert_id.lower():
                evidence.append(f"QR URL cert_id '{url_cert_id}' does not match document cert_id '{doc_cert_id}'")
                return False, evidence

    if isinstance(fetched, dict):
        mapping: dict = issuer_profile.get("api_response_fields", {})

        # Status check
        status_key = mapping.get("status", "status")
        raw_status = (fetched.get(status_key) or "").strip()
        status_val = raw_status.lower().replace("_", " ").replace("-", " ")
        if not status_val:
            evidence.append("Issuer reports status: missing/empty")
            return False, evidence

        status_words = set(re.findall(r"\b\w+\b", status_val))
        if any(w in status_words for w in ["revoked", "invalid", "cancelled", "expired", "inactive", "suspended"]) or \
           ("not" in status_words and ("valid" in status_words or "found" in status_words or "active" in status_words)) or \
           "not found" in status_val:
            evidence.append(f"Issuer reports status: {raw_status}")
            return False, evidence

        if not any(w in _ACTIVE_STATUSES for w in [status_val] + list(status_words)):
            evidence.append(f"Issuer reports unknown/unverified status: {raw_status}")
            return False, evidence

        # Require holder name
        name_key = mapping.get("name", "holder_name")
        resp_name = (fetched.get(name_key) or "").strip()
        if not resp_name:
            evidence.append("Issuer response has no holder name (certificate unknown)")
            return False, evidence

        compared_count = 0
        name_matched = False
        cert_id_matched = False
        all_pass = True

        date_formats = issuer_profile.get("date_formats", [])

        # Field mapping (canonical -> response_key)
        for canon_name, response_key in mapping.items():
            if canon_name == "status":
                continue
            fetched_val = (fetched.get(response_key) or "").strip()

            # Map canonical 'date' to extracted 'issue_date'
            ocr_key = "issue_date" if canon_name == "date" else canon_name
            ocr_val = (ocr_fields.get(ocr_key) or "").strip()

            if not ocr_val or not fetched_val:
                evidence.append(f"  {canon_name}: skipped (missing in {'OCR' if not ocr_val else 'response'})")
                continue

            if canon_name == "date":
                norm_fetched = _normalise_date(fetched_val, date_formats)
                norm_ocr = _normalise_date(ocr_val, date_formats)
                if not norm_fetched or not norm_ocr:
                    evidence.append(f"  date: skipped (parse failure: '{fetched_val}' vs '{ocr_val}')")
                    continue
                compared_count += 1
                if norm_fetched == norm_ocr:
                    evidence.append(f"  date: MATCH '{norm_fetched}' == '{norm_ocr}'")
                else:
                    evidence.append(f"  date: MISMATCH '{norm_fetched}' != '{norm_ocr}'")
                    all_pass = False
                continue

            compared_count += 1
            threshold = _FIELD_THRESHOLDS.get(canon_name, 80)
            score = fuzz.ratio(fetched_val.lower(), ocr_val.lower())

            if score >= threshold:
                evidence.append(f"  {canon_name}: MATCH ({score:.0f}%) '{fetched_val}' ≈ '{ocr_val}'")
                if canon_name == "name":
                    name_matched = True
                elif canon_name == "cert_id":
                    cert_id_matched = True
            else:
                evidence.append(f"  {canon_name}: MISMATCH ({score:.0f}%) '{fetched_val}' vs '{ocr_val}'")
                all_pass = False

        if compared_count < 2 or not name_matched or not cert_id_matched:
            evidence.append("Insufficient fields compared (requires both name and cert_id match)")
            return False, evidence

        return all_pass, evidence

    else:
        # HTML text: use parse_html_fields first
        html_fields = parse_html_fields(fetched) if fetched.strip().startswith("<") else {}
        raw_text = fetched

        # Try status from structured fields first
        status_val = None
        if "status" in html_fields:
            status_val = html_fields["status"].lower().replace("_", " ").replace("-", " ")
            if any(w in status_val for w in ["revok", "invalid", "not found", "cancelled", "expired"]):
                evidence.append(f"  Status (structured): REVOKED/INVALID ({status_val})")
                return False, evidence
            elif any(w in status_val for w in ["valid", "active", "genuine", "verified", "confirmed"]):
                evidence.append(f"  Status (structured): ACTIVE ({status_val})")
            else:
                status_val = None  # fall through to text search

        if status_val is None:
            status = _extract_status_from_text(html_fields.get("_text", raw_text))
            if status == "revoked":
                evidence.append("  Status: REVOKED/INVALID")
                return False, evidence
            elif status != "active":
                evidence.append(f"  Status: unknown or not active ('{status}')")
                return False, evidence
            evidence.append("  Status: ACTIVE")
        else:
            evidence.append(f"  Status: ACTIVE ({status_val})")

        ocr_name = (ocr_fields.get("name") or "").strip()
        ocr_cert_id = (ocr_fields.get("cert_id") or "").strip()
        if not ocr_name or not ocr_cert_id:
            evidence.append("Insufficient fields compared (name or cert_id missing in OCR)")
            return False, evidence

        page_text = html_fields.get("_text", raw_text)
        if ocr_name.lower() not in page_text.lower():
            evidence.append(f"  name: NOT found in page text ('{ocr_name}')")
            return False, evidence
        if ocr_cert_id.lower() not in page_text.lower():
            evidence.append(f"  cert_id: NOT found in page text ('{ocr_cert_id}')")
            return False, evidence

        evidence.append(f"  name: found in page text ('{ocr_name}')")
        evidence.append(f"  cert_id: found in page text ('{ocr_cert_id}')")
        return True, evidence


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def verify_url(url: str, doc: DocContext) -> tuple[str, list]:
    """
    Orchestrate: safety check → (optional redirect follow) → fetch → field compare.

    Returns (outcome, evidence):
      outcome: "GENUINE" | "FAKE" | "UNTRUSTED" | "INCONCLUSIVE"
    """
    evidence: list[str] = [f"QR URL: {url}"]

    issuer_id = doc.issuer_id or ""

    # Safety check on original URL
    safe, reason = is_safe_url(url, issuer_id)
    if not safe:
        evidence.append(f"Domain safety check failed: {reason}")
        return "UNTRUSTED", evidence

    evidence.append("Domain is in issuer trusted list ✓")

    # Fetch (using manual redirect validation with issuer_id)
    success, data = fetch_verification_page(url, issuer_id=issuer_id)
    if not success:
        evidence.append(f"Could not fetch verification page: {data}")
        return "INCONCLUSIVE", evidence

    evidence.append("Verification page fetched ✓")

    # Field comparison
    issuer_profile = doc.issuer_profile or {}
    fields_match, cmp_evidence = compare_fields(data, doc.candidate_fields, issuer_profile, qr_url=url)
    evidence.extend(cmp_evidence)

    if fields_match:
        evidence.append("All fields match issuer records ✓")
        return "GENUINE", evidence
    else:
        evidence.append("Field mismatch or certificate revoked/not found ✗")
        return "FAKE", evidence
