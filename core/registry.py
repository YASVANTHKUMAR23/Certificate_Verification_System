"""
core/registry.py — Issuer registry loader.

Loads reference/issuers.yaml and reference/document_types.yaml once at import
time. Provides helpers for issuer lookup, domain trust check, and fuzzy name
matching.
"""

from __future__ import annotations

import re
from pathlib import Path
from functools import lru_cache

import yaml
from rapidfuzz import fuzz

# ---------------------------------------------------------------------------
# Load registry from YAML files
# ---------------------------------------------------------------------------

_BASE = Path(__file__).parent.parent  # project root


def _load_yaml(rel_path: str) -> dict:
    p = _BASE / rel_path
    if not p.exists():
        return {}
    with open(p, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


# Top-level keys: "issuers" (dict of issuer_id → profile)
_REGISTRY_RAW: dict = _load_yaml("reference/issuers.yaml")
ISSUERS: dict[str, dict] = _REGISTRY_RAW.get("issuers", {})

# Top-level keys: each doc-type id → profile
DOC_TYPES: dict[str, dict] = _load_yaml("reference/document_types.yaml")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_issuer(issuer_id: str) -> dict | None:
    """Return the issuer profile dict, or None if not found."""
    profile = ISSUERS.get(issuer_id)
    if profile:
        return {"id": issuer_id, **profile}
    return None


def list_issuers() -> list[dict]:
    """Return all issuers as a list of profile dicts with 'id' injected."""
    return [{"id": iid, **prof} for iid, prof in ISSUERS.items()]


def match_issuer_from_text(text: str) -> str | None:
    """
    Match issuer name or aliases against extracted text.
    - Aliases of 6+ chars need score >= 90.
    - Aliases under 6 chars need a whole-word regex match (\\b..\\b).
    - If two issuers tie within 3 points, returns None.
    """
    if not text:
        return None

    scores: dict[str, float] = {}

    for issuer_id, profile in ISSUERS.items():
        aliases: list[str] = profile.get("aliases", [])
        display = profile.get("display_name", "")
        candidates = [display] + aliases
        best_issuer_score = 0.0

        for alias in candidates:
            alias = alias.strip()
            if not alias:
                continue

            if len(alias) < 6:
                if re.search(rf"\b{re.escape(alias)}\b", text, re.IGNORECASE):
                    best_issuer_score = max(best_issuer_score, 100.0)
            else:
                # Whole word match gives 100
                if re.search(rf"\b{re.escape(alias)}\b", text, re.IGNORECASE):
                    best_issuer_score = max(best_issuer_score, 100.0)
                else:
                    for line in text.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        r = fuzz.ratio(alias.lower(), line.lower())
                        if r >= 90:
                            best_issuer_score = max(best_issuer_score, float(r))
                        else:
                            pr = fuzz.partial_ratio(alias.lower(), line.lower())
                            if pr >= 90 and len(line) <= len(alias) * 2:
                                best_issuer_score = max(best_issuer_score, float(pr))

        if best_issuer_score >= 90.0:
            scores[issuer_id] = best_issuer_score

    if not scores:
        return None

    sorted_scores = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    if len(sorted_scores) > 1:
        top1_id, top1_sc = sorted_scores[0]
        top2_id, top2_sc = sorted_scores[1]
        if abs(top1_sc - top2_sc) <= 3:
            return None  # Tie within 3 points

    return sorted_scores[0][0]


def is_trusted_domain(domain: str, issuer_id: str) -> bool:
    """
    Return True if `domain` is an exact match or registered subdomain of one
    of the issuer's trusted_domains entries.

    E.g. trusted = ["verify.demouniversity.edu"]
    "verify.demouniversity.edu"       → True (exact)
    "foo.verify.demouniversity.edu"   → True (subdomain)
    "evil-demouniversity.edu"         → False (lookalike — no dot-separated suffix match)
    """
    profile = ISSUERS.get(issuer_id, {})
    trusted: list[str] = profile.get("trusted_domains", [])

    domain = domain.lower()
    for td in trusted:
        td = td.lower()
        if domain == td:
            return True
        # Accept registered subdomain: domain ends with ".<trusted>"
        if domain.endswith("." + td):
            return True
    return False


def get_document_type_profile(doc_type: str) -> dict:
    """
    Return the document type profile dict.
    Falls back to 'unknown' if the type is not registered.
    """
    return DOC_TYPES.get(doc_type) or DOC_TYPES.get("unknown", {})


def reload() -> None:
    """Force-reload the registry (useful after editing YAML files)."""
    global ISSUERS, DOC_TYPES
    raw = _load_yaml("reference/issuers.yaml")
    ISSUERS = raw.get("issuers", {})
    DOC_TYPES = _load_yaml("reference/document_types.yaml")
