"""
mock_issuer_site/app.py — Tiny FastAPI app that serves as a local mock
verification endpoint for the Demo University issuer.

Run:  uvicorn mock_issuer_site.app:app --port 8765

Endpoints:
  GET /verify/{cert_id}        → JSON verification result
  GET /health                  → {"status": "ok"}

Certificate states are defined in MOCK_CERTS below.
"""

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

app = FastAPI(title="Demo University Mock Verification Site")

# ---------------------------------------------------------------------------
# In-memory certificate store for the demo
# ---------------------------------------------------------------------------
# Format: cert_id → {holder_name, cert_id, issue_date, qualification, status}
# status: "active" | "revoked" | "not_found"
MOCK_CERTS: dict[str, dict] = {
    "DU-100001": {
        "holder_name": "Alice Johnson",
        "cert_id": "DU-100001",
        "issue_date": "2024-06-15",
        "qualification": "Bachelor of Computer Science",
        "status": "active",
    },
    "DU-100002": {
        "holder_name": "Bob Smith",
        "cert_id": "DU-100002",
        "issue_date": "2024-06-15",
        "qualification": "Bachelor of Computer Science",
        "status": "active",
    },
    "DU-100003": {
        # QR altered name test: same ID, different name on certificate
        "holder_name": "Charlie Davis",
        "cert_id": "DU-100003",
        "issue_date": "2024-06-15",
        "qualification": "Bachelor of Computer Science",
        "status": "active",
    },
    "DU-100004": {
        # Revoked certificate
        "holder_name": "David Wilson",
        "cert_id": "DU-100004",
        "issue_date": "2023-05-20",
        "qualification": "Bachelor of Computer Science",
        "status": "revoked",
    },
    "DU-100005": {
        # Registry-only certificate (no QR on the doc)
        "holder_name": "Emma Brown",
        "cert_id": "DU-100005",
        "issue_date": "2024-01-10",
        "qualification": "Master of Data Science",
        "status": "active",
    },
    "DU-100006": {
        # For forensic test (Photoshop metadata)
        "holder_name": "Frank Miller",
        "cert_id": "DU-100006",
        "issue_date": "2024-03-22",
        "qualification": "Bachelor of Computer Science",
        "status": "active",
    },
    "DU-100007": {
        "holder_name": "Grace Lee",
        "cert_id": "DU-100007",
        "issue_date": "2024-04-18",
        "qualification": "Bachelor of Computer Science",
        "status": "active",
    },
    "DU-100008": {
        "holder_name": "Henry Clark",
        "cert_id": "DU-100008",
        "issue_date": "2024-02-28",
        "qualification": "Bachelor of Computer Science",
        "status": "active",
    },
    "DU-100009": {
        "holder_name": "Iris Wang",
        "cert_id": "DU-100009",
        "issue_date": "2024-05-05",
        "qualification": "Bachelor of Computer Science",
        "status": "active",
    },
}


@app.get("/health")
async def health():
    return {"status": "ok", "site": "Demo University Verification"}


@app.get("/verify/{cert_id}")
async def verify(cert_id: str):
    """
    Return certificate verification data for the given cert_id.
    Returns 404 for unknown certificates.
    """
    record = MOCK_CERTS.get(cert_id.upper())
    if record is None:
        # Return a structured "not found" response (not a 404) so the
        # verification parser can read the status field.
        return JSONResponse(
            content={
                "cert_id": cert_id,
                "status": "not_found",
                "holder_name": "",
                "issue_date": "",
                "qualification": "",
            }
        )
    return JSONResponse(content=record)
