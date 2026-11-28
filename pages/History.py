"""
pages/History.py — Audit log viewer page.
"""

import json
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from core import db

st.set_page_config(page_title="Verification History", page_icon="📜", layout="wide")

db.init_db()

st.title("📜 Verification History")
st.caption("All past verification runs, most recent first.")

rows = db.get_audit_log(limit=200)

if not rows:
    st.info("No verifications recorded yet. Upload a certificate to get started.")
else:
    # Build a summary table
    display = []
    for r in rows:
        v = r.get("verdict", "?")
        emoji = {"GENUINE": "✅", "SUSPICIOUS": "⚠️", "FAKE": "❌"}.get(v, "❓")
        display.append({
            "ID": r["id"],
            "Timestamp": r["timestamp"][:19].replace("T", " "),
            "File": r.get("file_name", "?"),
            "Issuer": r.get("issuer_id", "?"),
            "Route": r.get("route_taken", "?"),
            "Verdict": f"{emoji} {v}",
            "Risk": f"{r.get('risk_score', 0):.0f}/100",
            "Confidence": f"{r.get('confidence', 0)*100:.0f}%",
        })

    st.dataframe(display, use_container_width=True)

    st.divider()
    st.subheader("Detailed trace")
    sel_id = st.number_input("Select row ID to view full trace", min_value=1, step=1)
    sel_row = next((r for r in rows if r["id"] == sel_id), None)
    if sel_row:
        st.json(json.loads(sel_row.get("stage_trace", "[]")))
