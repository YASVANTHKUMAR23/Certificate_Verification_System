"""
tests/test_orchestrator.py — Integration tests for orchestrator routes.

Requires the mock issuer site to be running:
    uvicorn mock_issuer_site.app:app --port 8765

Each test uses pre-generated sample files from samples/.
"""

import sys
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

SAMPLES = ROOT / "samples"


def _make_doc(cert_id, holder_name, qr_codes=None, issuer_id="demo_university",
              file_type="pdf", is_born_digital=True):
    """Build a minimal DocContext for unit testing without file I/O."""
    from core.models import DocContext
    return DocContext(
        file_path=str(SAMPLES / "sample_01_genuine_qr.pdf"),
        file_name="test.pdf",
        file_hash="abc123",
        file_type=file_type,
        is_born_digital=is_born_digital,
        page_count=1,
        has_text_layer=True,
        ocr_text=f"Demo University Certificate\n{holder_name}\n{cert_id}\n2024-06-15\nBachelor of Computer Science",
        embedded_text=f"Demo University\n{holder_name}\n{cert_id}",
        candidate_fields={
            "name": holder_name,
            "cert_id": cert_id,
            "issue_date": "2024-06-15",
            "qualification": "Bachelor of Computer Science",
            "issuer_name": "Demo University",
        },
        qr_codes=qr_codes or [],
        page_images=[],
        issuer_id=issuer_id,
        issuer_profile={
            "id": "demo_university",
            "display_name": "Demo University",
            "trusted_domains": ["127.0.0.1:8765", "localhost:8765"],
            "verification_url_pattern": "http://127.0.0.1:8765/verify/{cert_id}",
            "api_mode": "json",
            "api_response_fields": {
                "name": "holder_name",
                "cert_id": "cert_id",
                "date": "issue_date",
                "qualification": "qualification",
                "status": "status",
            },
            "cert_id_regex": r"^DU-[0-9]{6}$",
            "date_formats": ["%Y-%m-%d"],
        },
    )


# ---------------------------------------------------------------------------
# Route A: QR route tests
# ---------------------------------------------------------------------------

class TestQRRoute:

    def test_genuine_qr(self):
        """Sample 1: Valid QR → GENUINE."""
        from core.routes import qr_route
        doc = _make_doc(
            "DU-100001", "Alice Johnson",
            qr_codes=[{"data": "http://127.0.0.1:8765/verify/DU-100001", "type": "QRCODE"}],
        )
        # Mock the HTTP call to the mock site
        with patch("core.qr_verify.requests.get") as mock_get:
            mock_resp = MagicMock()
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.iter_content.return_value = [
                b'{"holder_name":"Alice Johnson","cert_id":"DU-100001",'
                b'"issue_date":"2024-06-15","qualification":"Bachelor of Computer Science",'
                b'"status":"active"}'
            ]
            mock_resp.raise_for_status = MagicMock()
            mock_get.return_value = mock_resp

            result, _ = qr_route.run(doc)

        assert result.conclusive
        assert result.verdict == "GENUINE"

    def test_revoked_qr(self):
        """Sample 4: QR points to revoked cert → FAKE."""
        from core.routes import qr_route
        doc = _make_doc(
            "DU-100004", "David Wilson",
            qr_codes=[{"data": "http://127.0.0.1:8765/verify/DU-100004", "type": "QRCODE"}],
        )
        with patch("core.qr_verify.requests.get") as mock_get:
            mock_resp = MagicMock()
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.iter_content.return_value = [
                b'{"holder_name":"David Wilson","cert_id":"DU-100004",'
                b'"issue_date":"2023-05-20","qualification":"Bachelor of Computer Science",'
                b'"status":"revoked"}'
            ]
            mock_resp.raise_for_status = MagicMock()
            mock_get.return_value = mock_resp

            result, _ = qr_route.run(doc)

        assert result.conclusive
        assert result.verdict == "FAKE"

    def test_name_mismatch_qr(self):
        """Sample 3: QR valid, but name on cert differs → FAKE."""
        from core.routes import qr_route
        doc = _make_doc(
            "DU-100003", "Eve Hacker",   # name on cert
            qr_codes=[{"data": "http://127.0.0.1:8765/verify/DU-100003", "type": "QRCODE"}],
        )
        with patch("core.qr_verify.requests.get") as mock_get:
            mock_resp = MagicMock()
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.iter_content.return_value = [
                b'{"holder_name":"Charlie Davis","cert_id":"DU-100003",'  # real name
                b'"issue_date":"2024-06-15","qualification":"Bachelor of Computer Science",'
                b'"status":"active"}'
            ]
            mock_resp.raise_for_status = MagicMock()
            mock_get.return_value = mock_resp

            result, _ = qr_route.run(doc)

        assert result.conclusive
        assert result.verdict == "FAKE"

    def test_lookalike_domain(self):
        """Sample 2: QR to lookalike domain → UNTRUSTED (not conclusive)."""
        from core.routes import qr_route
        doc = _make_doc(
            "DU-100002", "Bob Smith",
            qr_codes=[{
                "data": "https://verify.demouniversity-secure.com/verify/DU-100002",
                "type": "QRCODE",
            }],
        )
        result, _ = qr_route.run(doc)
        assert not result.conclusive
        assert any("non-issuer" in str(e).lower() or "not in issuer" in str(e).lower()
                   for e in result.evidence)

    def test_no_qr(self):
        """No QR codes → skipped."""
        from core.routes import qr_route
        doc = _make_doc("DU-100005", "Emma Brown", qr_codes=[])
        result, _ = qr_route.run(doc)
        assert result.skipped


# ---------------------------------------------------------------------------
# Route B: Registry route tests
# ---------------------------------------------------------------------------

class TestRegistryRoute:

    def test_genuine_registry(self):
        """Sample 5: Registry lookup → GENUINE."""
        from core import db
        from core.routes import registry_route

        db.seed_issued_certificates([{
            "issuer_id": "demo_university",
            "cert_id": "DU-100005",
            "holder_name": "Emma Brown",
            "qualification": "Master of Data Science",
            "issue_date": "2024-01-10",
            "status": "active",
        }])

        doc = _make_doc("DU-100005", "Emma Brown", qr_codes=[])
        doc.candidate_fields["qualification"] = "Master of Data Science"
        result = registry_route.run(doc)
        assert result.conclusive
        assert result.verdict == "GENUINE"

    def test_revoked_registry(self):
        """Registry entry exists but status=revoked → FAKE."""
        from core import db
        from core.routes import registry_route

        db.seed_issued_certificates([{
            "issuer_id": "demo_university",
            "cert_id": "DU-100004",
            "holder_name": "David Wilson",
            "qualification": "Bachelor of Computer Science",
            "issue_date": "2023-05-20",
            "status": "revoked",
        }])

        doc = _make_doc("DU-100004", "David Wilson", qr_codes=[])
        result = registry_route.run(doc)
        assert result.conclusive
        assert result.verdict == "FAKE"


# ---------------------------------------------------------------------------
# Orchestrator integration tests
# ---------------------------------------------------------------------------

class TestOrchestrator:

    def test_qr_shortcircuits_forensics(self):
        """When QR route is GENUINE, forensic route must be skipped."""
        from core.orchestrator import orchestrate

        doc = _make_doc(
            "DU-100001", "Alice Johnson",
            qr_codes=[{"data": "http://127.0.0.1:8765/verify/DU-100001", "type": "QRCODE"}],
        )
        with patch("core.qr_verify.requests.get") as mock_get:
            mock_resp = MagicMock()
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.iter_content.return_value = [
                b'{"holder_name":"Alice Johnson","cert_id":"DU-100001",'
                b'"issue_date":"2024-06-15","qualification":"Bachelor of Computer Science",'
                b'"status":"active"}'
            ]
            mock_resp.raise_for_status = MagicMock()
            mock_get.return_value = mock_resp

            result = orchestrate(doc, force_all=False)

        assert result.verdict == "GENUINE"
        assert result.route_taken == "QR"
        # Forensic stage should be in trace but skipped
        forensic_stages = [s for s in result.stage_trace if "Forensic" in s.stage_name]
        assert any(s.skipped for s in forensic_stages)

    def test_force_all_runs_all_routes(self):
        """With force_all=True, all routes run regardless of QR result."""
        from core.orchestrator import orchestrate

        doc = _make_doc("DU-100099", "Test User", qr_codes=[])
        result = orchestrate(doc, force_all=True)
        # All 3 routes should appear in trace (not all skipped)
        stage_names = [s.stage_name for s in result.stage_trace]
        assert any("QR" in n for n in stage_names)
        assert any("Registry" in n for n in stage_names)
        assert any("Forensic" in n for n in stage_names)
