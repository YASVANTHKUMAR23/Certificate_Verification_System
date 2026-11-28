"""
core/db.py — SQLite database layer for audit log, issued certificates,
verified hashes, and manual review queue.

All tables are created on first run via init_db().
"""

import os
import sqlite3
import json
from datetime import datetime
from pathlib import Path

import yaml

# Load DB path from config
_cfg_path = Path(__file__).parent.parent / "config.yaml"
with open(_cfg_path) as _f:
    _cfg = yaml.safe_load(_f)
def _get_db_path() -> str:
    return os.environ.get("CERT_VERIFY_DB") or _cfg.get("db_path", "cert_verify.db")


def _connect() -> sqlite3.Connection:
    """Return a connection with row_factory set to Row for dict-like access."""
    conn = sqlite3.connect(_get_db_path())
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create all tables if they don't exist. Safe to call multiple times."""
    conn = _connect()
    cur = conn.cursor()

    cur.executescript("""
    CREATE TABLE IF NOT EXISTS audit_log (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT NOT NULL,
        file_name   TEXT,
        file_hash   TEXT,
        issuer_id   TEXT,
        route_taken TEXT,
        stage_trace TEXT,   -- JSON
        verdict     TEXT,
        risk_score  REAL,
        confidence  REAL,
        evidence    TEXT    -- JSON
    );

    CREATE TABLE IF NOT EXISTS issued_certificates (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        issuer_id     TEXT NOT NULL,
        cert_id       TEXT NOT NULL,
        holder_name   TEXT,
        qualification TEXT,
        issue_date    TEXT,
        file_hash     TEXT,
        status        TEXT DEFAULT 'active'  -- 'active' | 'revoked'
    );

    CREATE TABLE IF NOT EXISTS verified_hashes (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        file_hash    TEXT,
        phash        TEXT,
        cert_id      TEXT,
        holder_name  TEXT,
        verdict      TEXT,
        verified_at  TEXT
    );

    CREATE TABLE IF NOT EXISTS review_queue (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        audit_log_id INTEGER,
        reason       TEXT,
        resolved     INTEGER DEFAULT 0,  -- 0=pending, 1=resolved
        resolved_at  TEXT
    );
    """)

    conn.commit()
    conn.close()


def log_audit(
    file_name: str,
    file_hash: str,
    issuer_id: str,
    route_taken: str,
    stage_trace: list,
    verdict: str,
    risk_score: float,
    confidence: float,
    evidence: list,
) -> int:
    """Insert a row into audit_log and return the new row id."""
    conn = _connect()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO audit_log
           (timestamp, file_name, file_hash, issuer_id, route_taken,
            stage_trace, verdict, risk_score, confidence, evidence)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (
            datetime.utcnow().isoformat(),
            file_name,
            file_hash,
            issuer_id,
            route_taken,
            json.dumps(stage_trace, default=str),
            verdict,
            risk_score,
            confidence,
            json.dumps(evidence, default=str),
        ),
    )
    row_id = cur.lastrowid
    conn.commit()
    conn.close()
    return row_id


def add_to_review(audit_log_id: int, reason: str) -> None:
    """Add an audit log entry to the manual review queue."""
    conn = _connect()
    conn.execute(
        "INSERT INTO review_queue (audit_log_id, reason) VALUES (?,?)",
        (audit_log_id, reason),
    )
    conn.commit()
    conn.close()


def get_audit_log(limit: int = 100) -> list[dict]:
    """Return the most recent audit log entries as plain dicts."""
    conn = _connect()
    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_review_queue() -> list[dict]:
    """Return all unresolved review queue items joined with audit_log info."""
    conn = _connect()
    rows = conn.execute(
        """SELECT rq.id, rq.audit_log_id, rq.reason, rq.resolved, rq.resolved_at,
                  al.file_name, al.verdict, al.timestamp
           FROM review_queue rq
           LEFT JOIN audit_log al ON al.id = rq.audit_log_id
           ORDER BY rq.id DESC"""
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def resolve_review(review_id: int) -> None:
    """Mark a review queue item as resolved."""
    conn = _connect()
    conn.execute(
        "UPDATE review_queue SET resolved=1, resolved_at=? WHERE id=?",
        (datetime.utcnow().isoformat(), review_id),
    )
    conn.commit()
    conn.close()


def check_duplicate(file_hash: str, phash: str, cert_id: str) -> dict | None:
    """
    Check for exact hash duplicate, near-duplicate (pHash), or same ID with
    a different record. Returns a dict with 'type' and 'match' fields, or None.
    """
    conn = _connect()

    # 1. Exact SHA-256 match
    row = conn.execute(
        "SELECT * FROM verified_hashes WHERE file_hash=?", (file_hash,)
    ).fetchone()
    if row:
        conn.close()
        return {"type": "exact_duplicate", "match": dict(row)}

    # 2. Same cert_id with different holder (identity swap)
    if cert_id:
        row = conn.execute(
            "SELECT * FROM verified_hashes WHERE cert_id=? AND file_hash!=?",
            (cert_id, file_hash),
        ).fetchone()
        if row:
            conn.close()
            return {"type": "id_reuse_different_file", "match": dict(row)}

    # 3. Near-duplicate pHash (Hamming distance ≤ 10)
    if phash:
        rows = conn.execute("SELECT * FROM verified_hashes WHERE phash IS NOT NULL").fetchall()
        for r in rows:
            try:
                # pHash stored as hex string; compare bit-by-bit
                stored = int(r["phash"], 16)
                current = int(phash, 16)
                dist = bin(stored ^ current).count("1")
                if dist <= 10:
                    conn.close()
                    return {"type": "near_duplicate", "match": dict(r), "hamming": dist}
            except (ValueError, TypeError):
                continue

    conn.close()
    return None


def store_verified_hash(
    file_hash: str, phash: str, cert_id: str, holder_name: str, verdict: str
) -> None:
    """Store a file's hash info for future duplicate detection."""
    conn = _connect()
    conn.execute(
        """INSERT INTO verified_hashes (file_hash, phash, cert_id, holder_name, verdict, verified_at)
           VALUES (?,?,?,?,?,?)""",
        (file_hash, phash, cert_id, holder_name, verdict, datetime.utcnow().isoformat()),
    )
    conn.commit()
    conn.close()


def lookup_issued_cert(issuer_id: str, cert_id: str) -> dict | None:
    """
    Look up a certificate in the local issued_certificates table.
    Returns the row as a dict, or None if not found.
    """
    conn = _connect()
    row = conn.execute(
        "SELECT * FROM issued_certificates WHERE issuer_id=? AND cert_id=?",
        (issuer_id, cert_id),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def seed_issued_certificates(records: list[dict]) -> None:
    """
    Bulk-insert known-issued certificates (used by sample generator).
    Each record: {issuer_id, cert_id, holder_name, qualification, issue_date, status}
    """
    conn = _connect()
    for rec in records:
        conn.execute(
            """INSERT OR REPLACE INTO issued_certificates
               (issuer_id, cert_id, holder_name, qualification, issue_date, status)
               VALUES (:issuer_id, :cert_id, :holder_name, :qualification, :issue_date, :status)""",
            rec,
        )
    conn.commit()
    conn.close()
