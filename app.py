"""
app.py — Certificate Verification System — Main Streamlit page (Verify).

Run:
    streamlit run app.py

Before running: start the mock issuer site in a separate terminal:
    uvicorn mock_issuer_site.app:app --port 8765
"""

import os
import sys
import tempfile
from pathlib import Path

import streamlit as st

# Project root on path
ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

from core import db, registry
from core.intake import classify_document
from core.models import VerificationResult
from core.orchestrator import orchestrate

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="Certificate Verifier",
    page_icon="🎓",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Ensure DB tables exist
db.init_db()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _verdict_color(verdict: str) -> str:
    return {"GENUINE": "green", "SUSPICIOUS": "orange", "FAKE": "red"}.get(verdict, "gray")


def _verdict_emoji(verdict: str) -> str:
    return {"GENUINE": "✅", "SUSPICIOUS": "⚠️", "FAKE": "❌"}.get(verdict, "❓")


def _status_icon(status: str) -> str:
    return {
        "PASS": "✅", "WARN": "⚠️", "FAIL": "❌",
        "SKIPPED": "⏭️", "ERROR": "🔴", "SIMULATED": "🔬",
    }.get(status, "❓")


def _render_stage_trace(result: VerificationResult):
    """Render the ordered route/stage trace."""
    for stage in result.stage_trace:
        icon = "⏭️" if stage.skipped else ("✅" if stage.verdict == "GENUINE" else ("❌" if stage.verdict == "FAKE" else "🔄"))
        with st.expander(f"{icon} {stage.stage_name}", expanded=not stage.skipped):
            if stage.skipped:
                st.caption(f"Skipped: {stage.skip_reason}")
            else:
                cols = st.columns(3)
                cols[0].metric("Verdict", stage.verdict or "—")
                cols[1].metric("Confidence", f"{stage.confidence*100:.0f}%")
                cols[2].metric("Conclusive", "Yes" if stage.conclusive else "No")

            if stage.evidence:
                st.code("\n".join(str(e) for e in stage.evidence), language=None)


def _render_check_results(result: VerificationResult):
    """Render the per-check forensic results table."""
    if not result.check_results:
        st.info("No forensic checks were run (route short-circuited).")
        return

    for cr in result.check_results:
        icon = _status_icon(cr.status)
        color = {
            "PASS": "#d4edda", "WARN": "#fff3cd", "FAIL": "#f8d7da",
            "SKIPPED": "#e2e3e5", "ERROR": "#f5c6cb", "SIMULATED": "#d1ecf1",
        }.get(cr.status, "#f8f9fa")

        with st.expander(f"{icon} [{cr.status}] {cr.check_name} — risk: {cr.risk_score:.0f}/100"):
            st.markdown(f"**Reason:** {cr.reason}")
            if cr.evidence:
                for ev in cr.evidence:
                    st.caption(str(ev))


# ---------------------------------------------------------------------------
# Main page
# ---------------------------------------------------------------------------

def main():
    st.title("🎓 Certificate Verification System")
    st.caption("Prototype — single-user, local, synchronous. Not for production use.")

    with st.sidebar:
        st.header("⚙️ Options")
        force_all = st.checkbox(
            "Run ALL checks (force_all mode)",
            help="Disables early exits. Useful for testing all routes on the same document.",
        )
        issuers = registry.list_issuers()
        issuer_options = ["(Auto-detect)"] + [
            f"{i['display_name']} [{i['id']}]" for i in issuers
        ]
        issuer_sel = st.selectbox("Override issuer", issuer_options)
        issuer_id_override = None
        if issuer_sel != "(Auto-detect)":
            issuer_id_override = issuer_sel.split("[")[1].rstrip("]")

        st.divider()
        st.markdown(
            "**Pages**\n"
            "- [Verify](/) (this page)\n"
            "- [History](/History)\n"
            "- [Manual Review](/Review)\n"
            "- [Issuers](/Issuers)\n"
        )

    # --- Upload section ---
    col1, col2 = st.columns([2, 1])
    with col1:
        uploaded = st.file_uploader(
            "Upload certificate (PDF, JPG, PNG)",
            type=["pdf", "jpg", "jpeg", "png"],
            key="cert_upload",
        )
    with col2:
        original = st.file_uploader(
            "Upload original file for hash comparison (optional)",
            type=["pdf", "jpg", "jpeg", "png"],
            key="orig_upload",
        )

    verify_btn = st.button("🔍 Verify Certificate", type="primary", disabled=uploaded is None)

    # --- Result display ---
    if verify_btn and uploaded:
        # Save uploads to temp files
        with tempfile.NamedTemporaryFile(
            delete=False, suffix=Path(uploaded.name).suffix
        ) as tf:
            tf.write(uploaded.read())
            cert_path = tf.name

        orig_path = None
        if original:
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=Path(original.name).suffix
            ) as of:
                of.write(original.read())
                orig_path = of.name

        with st.spinner("🔄 Classifying and verifying…"):
            try:
                doc = classify_document(
                    cert_path,
                    original_file_path=orig_path,
                    issuer_id=issuer_id_override,
                )
                result: VerificationResult = orchestrate(doc, force_all=force_all)
            except Exception as exc:
                st.error(f"❌ Verification failed with an unexpected error: {exc}")
                st.exception(exc)
                return

        # --- Persist to audit log ---
        audit_id = db.log_audit(
            file_name=uploaded.name,
            file_hash=doc.file_hash,
            issuer_id=doc.issuer_id or "unknown",
            route_taken=result.route_taken,
            stage_trace=[
                {
                    "stage": s.stage_name,
                    "conclusive": s.conclusive,
                    "verdict": s.verdict,
                    "skipped": s.skipped,
                    "skip_reason": s.skip_reason,
                }
                for s in result.stage_trace
            ],
            verdict=result.verdict,
            risk_score=result.risk_score,
            confidence=result.confidence,
            evidence=result.flags,
        )

        if result.needs_review:
            db.add_to_review(audit_id, result.review_reason)

        # --- Verdict banner ---
        v = result.verdict
        emoji = _verdict_emoji(v)
        color = _verdict_color(v)

        st.markdown(
            f"""
            <div style="
                background-color: {'#d4edda' if v=='GENUINE' else '#f8d7da' if v=='FAKE' else '#fff3cd'};
                border: 2px solid {color};
                border-radius: 10px;
                padding: 20px;
                text-align: center;
                margin: 10px 0;
            ">
                <h1 style="color: {color}; margin:0;">{emoji} {v}</h1>
                <p style="font-weight: bold; margin: 6px 0 0 0; color: #333;">Basis: {getattr(result, 'basis', 'N/A')}</p>
                <p style="font-size: 1.1rem; margin: 4px 0 0 0;">{result.one_line_reason}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Metrics row
        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Route", result.route_taken)
        m2.metric("Basis", getattr(result, "basis", "N/A"))
        m3.metric("Risk Score", f"{result.risk_score:.0f}/100")
        m4.metric("Confidence", f"{result.confidence*100:.0f}%")
        m5.metric("Needs Review", "Yes" if result.needs_review else "No")

        # JSON Report Download
        import json as json_lib
        report_data = {
            "verdict": result.verdict,
            "basis": getattr(result, "basis", "N/A"),
            "risk_score": result.risk_score,
            "confidence": result.confidence,
            "route_taken": result.route_taken,
            "one_line_reason": result.one_line_reason,
            "needs_review": result.needs_review,
            "review_reason": result.review_reason,
            "flags": result.flags,
            "document": {
                "file_name": uploaded.name,
                "file_hash": doc.file_hash,
                "issuer": doc.issuer_id or "unknown",
                "candidate_fields": doc.candidate_fields,
            },
            "stages": [
                {
                    "stage": s.stage_name,
                    "conclusive": s.conclusive,
                    "verdict": s.verdict,
                    "evidence": s.evidence,
                }
                for s in result.stage_trace
            ],
            "forensic_checks": [
                {
                    "check": cr.check_name,
                    "status": cr.status,
                    "risk_score": cr.risk_score,
                    "reason": cr.reason,
                    "evidence": cr.evidence,
                    "regions_of_concern": cr.regions_of_concern,
                }
                for cr in result.check_results
            ],
        }
        st.download_button(
            label="📥 Download Verification Report (JSON)",
            data=json_lib.dumps(report_data, indent=2),
            file_name=f"verification_report_{doc.file_hash[:8]}.json",
            mime="application/json",
        )

        # Regions of concern preview
        if result.regions_of_concern and doc.page_images:
            with st.expander("🚨 Annotated Regions of Concern", expanded=True):
                from PIL import ImageDraw
                preview_img = doc.page_images[0].copy()
                pw, ph = preview_img.size
                draw = ImageDraw.Draw(preview_img)
                for box in result.regions_of_concern[:10]:
                    bx, by, bw, bh = box
                    draw.rectangle(
                        [bx * pw, by * ph, (bx + bw) * pw, (by + bh) * ph],
                        outline="red",
                        width=3,
                    )
                st.image(preview_img, caption="Detected Suspicious Regions (Highlighted in Red)", use_container_width=True)

        if result.flags:
            st.warning("⚠️ **High-risk flags:**\n" + "\n".join(f"- {f}" for f in result.flags))

        # --- Document info ---
        with st.expander("📄 Document info", expanded=False):
            info = {
                "File": uploaded.name,
                "SHA-256": doc.file_hash[:32] + "…",
                "Type": doc.file_type.upper(),
                "Born-digital": str(doc.is_born_digital),
                "Pages": doc.page_count,
                "Issuer detected": doc.issuer_id or "None",
                "QR codes": len(doc.qr_codes),
            }
            for k, val in info.items():
                st.write(f"**{k}:** {val}")

            if doc.candidate_fields:
                st.write("**Extracted fields:**")
                for k, val in doc.candidate_fields.items():
                    if val:
                        st.write(f"  • {k}: {val}")

        # --- Route trace ---
        with st.expander("🔍 How was this decided? (Route trace)", expanded=False):
            _render_stage_trace(result)

        # --- Forensic checks ---
        with st.expander("🔬 Forensic check details", expanded=False):
            _render_check_results(result)

        # Cleanup temp files
        try:
            os.unlink(cert_path)
            if orig_path:
                os.unlink(orig_path)
        except Exception:
            pass


if __name__ == "__main__":
    main()
