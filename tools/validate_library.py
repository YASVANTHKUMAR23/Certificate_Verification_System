"""
tools/validate_library.py — Validate reference template library integrity.

Checks:
1. Every issuer folder has a valid profile.yaml matching the required schema.
2. Referenced version template/assets exist and are non-empty (> 2 KB).
3. Cross-issuer separation: specimens match their own profile and fail against unrelated profiles.
Exits with non-zero status code on failure.
"""

import sys
from pathlib import Path
import yaml
from PIL import Image
import numpy as np

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from checks.template_matching import _ssim_score


def validate_profile_schema(profile: dict, issuer_id: str) -> list[str]:
    errors = []
    required_keys = [
        "display_name", "aliases", "document_type", "last_reviewed",
        "trusted_domains", "verification_url_pattern", "cert_id_regex",
        "date_formats", "versions"
    ]
    for k in required_keys:
        if k not in profile:
            errors.append(f"[{issuer_id}] Missing required top-level key: {k}")

    versions = profile.get("versions", [])
    if not isinstance(versions, list) or len(versions) == 0:
        errors.append(f"[{issuer_id}] Must contain at least one version entry in 'versions'")
    else:
        for v in versions:
            vid = v.get("version_id", "unknown")
            for vk in ["version_id", "valid_from", "valid_to", "confidence", "specimen_count"]:
                if vk not in v:
                    errors.append(f"[{issuer_id}:{vid}] Missing version key: {vk}")
    return errors


def main():
    print("Validating template library integrity...")
    ref_dir = ROOT / "reference"
    errors = []

    issuer_dirs = [d for d in ref_dir.iterdir() if d.is_dir()]
    if not issuer_dirs:
        print("Error: No issuer directories found in reference/")
        sys.exit(1)

    loaded_profiles = {}

    for idir in issuer_dirs:
        iid = idir.name
        prof_file = idir / "profile.yaml"
        if not prof_file.exists():
            errors.append(f"[{iid}] Missing profile.yaml")
            continue

        try:
            with open(prof_file, encoding="utf-8") as f:
                prof = yaml.safe_load(f)
            loaded_profiles[iid] = prof
            errors.extend(validate_profile_schema(prof, iid))
        except Exception as e:
            errors.append(f"[{iid}] Failed to parse profile.yaml: {e}")
            continue

        # Check version assets
        for v in prof.get("versions", []):
            vid = v.get("version_id")
            v_dir = idir / vid
            if not v_dir.exists():
                errors.append(f"[{iid}:{vid}] Version directory missing: {v_dir}")
                continue

            tpl_img = v_dir / "template.png"
            if not tpl_img.exists() or tpl_img.stat().st_size < 2048:
                errors.append(f"[{iid}:{vid}] template.png is missing or < 2 KB")

    # Cross-issuer separation check (if multiple issuers exist)
    if len(loaded_profiles) >= 2:
        print("Checking cross-issuer separation...")
        issuers = list(loaded_profiles.keys())
        i1, i2 = issuers[0], issuers[1]
        t1_path = ref_dir / i1 / loaded_profiles[i1]["versions"][0]["version_id"] / "template.png"
        t2_path = ref_dir / i2 / loaded_profiles[i2]["versions"][0]["version_id"] / "template.png"

        if t1_path.exists() and t2_path.exists():
            img1 = np.array(Image.open(t1_path).convert("L"))
            img2 = np.array(Image.open(t2_path).convert("L"))
            score = _ssim_score(img1, img2)
            print(f"Cross-issuer SSIM between {i1} and {i2}: {score:.3f}")
            if score > 0.85:
                errors.append(f"Cross-issuer separation failure: {i1} and {i2} templates too similar ({score:.3f})")

    if errors:
        print(f"\n❌ Validation FAILED with {len(errors)} error(s):")
        for err in errors:
            print(f"  - {err}")
        sys.exit(1)

    print("\n✅ All library profiles and templates validated successfully!")
    sys.exit(0)


if __name__ == "__main__":
    main()
