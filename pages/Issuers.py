"""
pages/Issuers.py — Read-only issuer registry viewer.
"""

import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from core import registry

st.set_page_config(page_title="Issuer Registry", page_icon="🏛️", layout="wide")

st.title("🏛️ Issuer Registry")
st.caption(
    "Read-only view of `reference/issuers.yaml`. "
    "To add a new issuer, edit that file and add assets to `reference/<issuer_id>/`."
)

issuers = registry.list_issuers()

if not issuers:
    st.warning("No issuers found. Check `reference/issuers.yaml`.")
else:
    for iss in issuers:
        with st.expander(f"🏛️ {iss.get('display_name','?')} [{iss['id']}]"):
            col1, col2 = st.columns(2)

            with col1:
                st.markdown("**General**")
                st.write(f"- **ID:** `{iss['id']}`")
                st.write(f"- **Document type:** {iss.get('document_type','?')}")
                st.write(f"- **Aliases:** {', '.join(iss.get('aliases', []))}")
                st.write(f"- **Cert ID regex:** `{iss.get('cert_id_regex','?')}`")

                st.markdown("**Trusted domains**")
                for d in iss.get("trusted_domains", []):
                    st.write(f"  - `{d}`")

            with col2:
                st.markdown("**Verification**")
                st.write(f"- **URL pattern:** `{iss.get('verification_url_pattern','N/A')}`")
                st.write(f"- **API mode:** {iss.get('api_mode','N/A')}")

                st.markdown("**Assets**")
                for asset in ["logo_path", "seal_path", "signature_path", "template_path"]:
                    p = iss.get(asset, "")
                    exists = Path(p).exists() if p else False
                    icon = "✅" if exists else "❌"
                    st.write(f"  - {asset}: {icon} `{p or 'not configured'}`")

st.divider()
st.subheader("How to add a new issuer")
st.code(
    """
# 1. Add entry to reference/issuers.yaml:

issuers:
  my_new_issuer:
    display_name: "My New Issuer"
    aliases: ["My New Issuer", "MNI"]
    document_type: academic_degree
    trusted_domains:
      - "verify.mynewissuer.org"
    verification_url_pattern: "https://verify.mynewissuer.org/check/{cert_id}"
    api_mode: json
    cert_id_regex: "^MNI-[0-9]{6}$"
    date_formats: ["%Y-%m-%d"]
    expected_fields: [name, cert_id, issue_date, qualification]
    logo_path: "reference/my_new_issuer/logo.png"
    seal_path: "reference/my_new_issuer/seal.png"
    signature_path: "reference/my_new_issuer/signature.png"
    template_path: "reference/my_new_issuer/template.png"

# 2. Create folder: reference/my_new_issuer/
# 3. Add PNG assets: logo.png, seal.png, signature.png, template.png
# 4. Restart the app — registry reloads on startup.
""",
    language="yaml",
)
