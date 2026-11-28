# Project Audit: Certificate Verification System

**Date:** 2026-11-28  
**Scope:** Architecture, module gap analysis, security vulnerabilities, forensic & verification logic flaws, and execution plan.

---

## 1. Executive Summary
The Certificate Verification System is a local, privacy-preserving Python prototype designed to verify academic and professional certificates through multi-stage orchestrated verification (QR/Link route, Registry/Cryptographic route, and Forensic route).

Current automated test pass rate is 58/58 tests across phases 1–4. However, deep code audit against the reference requirements revealed several critical architectural and security gaps:
1. **Critical Security Bug in QR Redirects (`core/qr_verify.py`):**
   `fetch_verification_page()` was using `allow_redirects=True` inside `requests.get()`, bypassing `_follow_redirects_safe()` and exposing the verification system to SSRF and untrusted domain escapes.
2. **Incorrect Verdict Logic & Basis Absence (`core/models.py`, `core/routes/registry_route.py`, `core/orchestrator.py`):**
   - VerificationResult lacked the required `basis` field (`CRYPTOGRAPHIC_SIGNATURE`, `QR_VERIFIED`, `NO_FORGERY_EVIDENCE`, `FORGERY_EVIDENCE`, `INSUFFICIENT_EVIDENCE`).
   - Local database match in `registry_route.py` returned `conclusive=True, verdict="GENUINE"`, falsely equating an unverified local DB record to cryptographic or live issuer proof.
   - Unknown issuers were not strictly capped at `SUSPICIOUS` with `INSUFFICIENT_EVIDENCE`.
3. **Pasted Logo False Negative (Sample 07):**
   `checks/logo_seal_verification.py` scanned full-page image without verifying normalized placement coordinates or local boundary consistency against expected layout regions.
4. **Missing Phases 5, 6, 8 Components:**
   - **Phase 5:** Multi-version template library (`profile.yaml`, `vYYYY/` directories, specimens), `tools/build_template.py`, and `tools/validate_library.py` were missing.
   - **Phase 6:** `checks/content_consistency.py` was missing entirely.
   - **Phase 8:** Calibration directory (`calibration/genuine`, `calibration/tampered`), `tools/make_tampered.py`, and `tools/calibrate.py` were missing.

---

## 2. Module-by-Module Audit & Status

| Phase | Component | Status | Identified Issues & Action Plan |
|---|---|---|---|
| **Phase 1** | Logic Bug Fixes | **Mostly Complete** | `pikepdf` Root fix applied. `db.store_verified_hash` correctly decoupled. Need strict status normalisation without substring leaks (`inactive` vs `active`). |
| **Phase 2** | Forensics (PDF & Image) | **Substantially Complete** | ELA, noise residual, ORB copy-move, hidden text, text over image, font typography, and text layer consistency implemented. Need regional logo copy-paste & layout check to catch Sample 07. |
| **Phase 3** | AI-generated Detection | **Complete (Supporting)** | Implemented with `predict()` interface, frequency FFT, noise residual, OCR garble, capped at WARN unless 2+ tampering checks corroborate. |
| **Phase 4** | Secure QR Verification | **In Progress (Needs Security Fix)** | Multi-QR implemented. Fix `fetch_verification_page` to use manual hops only (`allow_redirects=False`) and strictly re-check allowlist + IP ranges. |
| **Phase 5** | Versioned Template Library | **Missing** | Need `reference/<issuer>/profile.yaml`, `v2019/`, `v2023/`, `tools/build_template.py`, `tools/validate_library.py`, version-aware `template_matching.py`. Add synthetic 2nd issuer. |
| **Phase 6** | Content Consistency Engine | **Missing** | Implement `checks/content_consistency.py` (cert_id regex, issue date vs existence, signatory dates, fixed phrases, placeholder names, multi-page consistency). Register in `config.yaml`. |
| **Phase 7** | Decision Logic & Basis | **Partially Complete** | Add `basis` to `VerificationResult`, `escalations` to `ScoringResult`. Treat local registry match as supporting evidence, never issuer-verified. Cap unknown issuers at `SUSPICIOUS`. Update output wording. |
| **Phase 8** | Calibration & Adversarial Testing | **Missing** | Create `calibration/`, `tools/make_tampered.py`, `tools/calibrate.py`, grid search, confusion matrix, and acceptance tests in `tests/test_samples_table.py`. |

---

## 3. Implementation Sequence
1. **Stage 1 (Security & Logic Fixes):**
   - Fix `core/qr_verify.py` manual redirect following (`allow_redirects=False`) and strict status checking.
   - Add `basis` to `core/models.py`.
   - Update `core/routes/registry_route.py` so registry match is supporting evidence, not standalone `GENUINE`.
   - Fix `core/orchestrator.py` routing, unknown issuer capping, and `basis` assignment.
2. **Stage 2 (Forensics & Sample 07 Fix):**
   - Upgrade `checks/logo_seal_verification.py` to validate expected bounding boxes and detect pasted logos.
3. **Stage 3 (Template Library - Phase 5):**
   - Create versioned structure for `demo_university` (`v2019`, `v2023`) and a 2nd demo issuer `techcert_institute` / `apex_academy`.
   - Implement `tools/build_template.py` and `tools/validate_library.py`.
   - Upgrade `checks/template_matching.py` for multi-version matching.
4. **Stage 4 (Content Consistency & Scoring Escalation - Phase 6 & 7):**
   - Implement `checks/content_consistency.py`.
   - Implement configurable escalation rules in `config.yaml` and `core/scoring.py`.
   - Update `app.py` for basis, JSON report download, and regions of concern visualization.
5. **Stage 5 (Calibration & Validation - Phase 8):**
   - Implement `tools/make_tampered.py` and `tools/calibrate.py`.
   - Run full calibration, generate reports, update tests across all phases (1–8).
