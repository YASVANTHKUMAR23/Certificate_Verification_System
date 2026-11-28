"""
pages/Review.py — Manual review queue page.
"""

import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from core import db

st.set_page_config(page_title="Manual Review Queue", page_icon="🔎", layout="wide")

db.init_db()

st.title("🔎 Manual Review Queue")
st.caption(
    "Documents flagged as needing human review (low-confidence, contradictory, "
    "or suspicious results)."
)

items = db.get_review_queue()
pending = [i for i in items if not i.get("resolved")]
resolved = [i for i in items if i.get("resolved")]

tab1, tab2 = st.tabs([f"Pending ({len(pending)})", f"Resolved ({len(resolved)})"])

with tab1:
    if not pending:
        st.success("No pending items — queue is clear.")
    for item in pending:
        v = item.get("verdict", "?")
        emoji = {"GENUINE": "✅", "SUSPICIOUS": "⚠️", "FAKE": "❌"}.get(v, "❓")
        with st.expander(
            f"[#{item['id']}] {item.get('file_name','?')} — {emoji} {v} — {item.get('timestamp','')[:19]}"
        ):
            st.write(f"**Reason flagged:** {item.get('reason','?')}")
            st.write(f"**Audit log ID:** {item.get('audit_log_id')}")
            if st.button("Mark as resolved", key=f"resolve_{item['id']}"):
                db.resolve_review(item["id"])
                st.rerun()

with tab2:
    if not resolved:
        st.info("No resolved items.")
    for item in resolved:
        st.write(
            f"[#{item['id']}] {item.get('file_name','?')} — resolved {item.get('resolved_at','')[:19]}"
        )
