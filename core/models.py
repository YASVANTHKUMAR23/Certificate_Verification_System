"""
core/models.py — Shared dataclasses used throughout the verification pipeline.
No external dependencies; plain Python dataclasses only.
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class DocContext:
    """Everything known about an uploaded document, produced by Stage 0 (intake)."""
    # --- File info ---
    file_path: str
    file_name: str
    file_hash: str           # SHA-256 hex string
    file_type: str           # "pdf" | "image"

    # --- Classification ---
    is_born_digital: bool    # True if PDF with real text layer (not just OCR)
    page_count: int
    has_text_layer: bool     # True if embedded text exists in PDF

    # --- Extracted content ---
    ocr_text: str            # Raw OCR output from all pages
    embedded_text: str       # Text extracted directly from PDF (empty for images)

    # --- Candidate fields extracted by regex/heuristics ---
    candidate_fields: dict   # keys: name, cert_id, issue_date, qualification, issuer_name

    # --- QR / barcode detections ---
    qr_codes: list           # list of {"data": str, "type": str}

    # --- Rasterized page images for image-based checks ---
    page_images: list        # list of PIL.Image objects

    # --- Issuer identification ---
    issuer_id: Optional[str]        # e.g. "demo_university"
    issuer_profile: Optional[dict]  # full entry from issuers.yaml

    # --- Optional original file for hash comparison ---
    original_file_path: Optional[str] = None


@dataclass
class CheckResult:
    """Result of one forensic check (checks/<name>.py)."""
    check_name: str
    status: str          # "PASS" | "WARN" | "FAIL" | "SKIPPED" | "ERROR" | "SIMULATED"
    risk_score: float    # 0–100 (0 = no risk, 100 = certain fake)
    reason: str
    evidence: list = field(default_factory=list)
    regions_of_concern: list = field(default_factory=list)  # normalized [x, y, w, h]


@dataclass
class StageResult:
    """Result of one route/stage in the orchestrator."""
    stage_name: str
    conclusive: bool
    verdict: Optional[str]   # "GENUINE" | "FAKE" | "SUSPICIOUS" | None
    confidence: float        # 0.0 – 1.0
    evidence: list           # list of human-readable strings
    skipped: bool = False
    skip_reason: str = ""
    flags: list[str] = field(default_factory=list)


@dataclass
class ScoringResult:
    """Output of the weighted scoring step in Route C."""
    risk_score: float        # 0–100 weighted average
    verdict: str             # "GENUINE" | "SUSPICIOUS" | "FAKE"
    confidence: float        # 0.0 – 1.0 (lower when many checks skipped)
    low_confidence: bool     # True when fewer than 4 checks ran
    weights_used: dict       # {check_name: weight_applied}
    escalations: list[str] = field(default_factory=list)  # Triggered risk escalation rule descriptions


@dataclass
class VerificationResult:
    """Final output returned by the orchestrator."""
    verdict: str             # "GENUINE" | "SUSPICIOUS" | "FAKE"
    basis: str               # "CRYPTOGRAPHIC_SIGNATURE" | "QR_VERIFIED" | "NO_FORGERY_EVIDENCE" | "FORGERY_EVIDENCE" | "INSUFFICIENT_EVIDENCE"
    risk_score: float        # 0–100
    confidence: float        # 0.0 – 1.0
    route_taken: str         # e.g. "QR", "Registry", "Forensic", "Fallback"
    one_line_reason: str     # e.g. "Verified via issuer QR link"
    stage_trace: list        # list of StageResult — ordered trace of every stage
    check_results: list      # list of CheckResult — forensic check details
    flags: list              # list of high-risk flag strings
    needs_review: bool
    review_reason: str
    regions_of_concern: list = field(default_factory=list)  # normalized [x, y, w, h]
