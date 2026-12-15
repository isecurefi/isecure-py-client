# Changelog

## 2.3.0 — Unreleased

- Add explicit Finnish Peppol B2B invoice submission and sent-status lookup for Maventa Data clients. Generic uploads remain disabled for Maventa. Requires the matching File Exchange service.

## 2.2.0 — 2026-12-14

- Accept a caller-owned Requests session for both APIs.
- Add opt-in encrypted file transfers and Processing XML references. Server support is required and automatic retries remain disabled.

## 2.1.0 — 2026-12-14

- Add production Processing sessions for Data users, profile selection, draft validation, finalization and integrity-checked XML downloads. No automatic bank submission.

## 2.0.0 — 2026-12-13

- Separate manual Admin and unattended Data operations. Data login never prompts.
  Use `ensure_data_session()` before work. Login returns an explicit `AuthState`.
- Add explicit MFA selection, authenticator setup, action MFA, expiration and logout.
- Add certificate operations, single-bank signer policies, revision checks, accounts, usage,
  paginated audit events and provider connection APIs. Some operations require server enablement.
- Support signed byte uploads, multiple signatures, protected keys and explicit file deletion.
- Share HTTPS, role guards and safe exception handling. No automatic replay or redirects.
- Support Python 3.10–3.14, include typing metadata and remove the unused python-gnupg dependency.
- Add `download_file` for the bank response and `download_file_bytes` for strict Base64 decoding.
- Export `DownloadError` for bank refusals from the bytes helper. HTTP errors retain their response.
- Add an opt-in Bank Simulator download check.

## 1.0.0 — 2026-11-09

- Make the stronger password profile the default for password operations; preserve explicit legacy selection for grandfathered tenants and refuse automatic fallback.
- Update production V2 availability and migration guidance.
- Keep password-reset discovery bound to its operation and identity.

## 0.1.1 — 2026-10-23

- Return the bank response dictionary from `upload_file`, preserving optional inline Base64 `Content`.
- Keep HTTP refusal handling and exact upload bytes/signatures unchanged.
- Add inline-response regression tests and qualify a separately installed wheel against gpgtest.

Calls that ignore the return value continue working; code
explicitly expecting `None` should use the returned dictionary instead.
