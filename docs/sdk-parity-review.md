# File Exchange SDK review — 13 December 2026

Scope is the Python source checkout. Reference points were the published File Exchange
v2 contract, the Rust bank implementation's role checks and TypeScript SDK v6.
This work covers ordinary File Exchange calls. It does not implement a separate
Processing API client, application-specific accounting behavior or experimental transfer protocols.

## 1. Contract, roles and integration

The Rust bank handler rejects file list, download, upload and delete in Admin.
The SDK now rejects these locally. Admin is a manual control surface for an operator,
including approval policies, provider changes and certificate enrollment. The native
workspace assertion also requires Admin. Authenticated Data clients reject Admin
mutations before HTTP. Server-authorized reads such as audit remain available.
The examples run each role independently.

A Data job explicitly checks its session before a batch. It can reuse a valid
session or obtain a new one. It stops for human attention on an unexpected challenge.
No automatic prompt, account registration, role change or bank request replay is
part of this check. Tests cover both authenticated roles and pending login states.

The client preserves the raw bank response and the historical listing wrapper.
Byte helpers avoid character conversion. Detached signatures can be supplied by
external approvers. The host owns transaction boundaries, deduplication and the
mapping to accounting records. There is no ERP-specific runtime or persistence layer.

## 2. Failure handling and confidential information

Reviewed expiry, endpoint and tenant changes, incomplete challenges, stale policy
revisions, repeated audit cursors, authorization failures and ambiguous upload outcomes.
Malformed lifetimes fail closed. Changing accounts during iteration stops the iterator
even with events still buffered. The HTTP boundary disables redirects and automatic
retries. Timeout tests assert one submission. Log messages and exception summaries
omit file content, provider credentials and verification codes. Attached responses
and AuthState.response are still confidential.

The v1.0.0 regression tests initially caught four failures after aligning with main.
Explicit None now retains the stronger default for login, registration, reset and
configuration changes. The default password profile requires matching discovery. Legacy use is explicit.
Tests exercise encrypted signing keys, wrong passphrases, changed binary content and
key purpose. PGPy emits dependency deprecation and incomplete key-validation warnings.
Treat local verification as a signature check only. Service-side policy determines
whether a signer is eligible. Keep the compatibility tests in CI as dependencies change.

## 3. Distribution and hosted behavior

99 tests passed independently on Python 3.10, 3.11, 3.12, 3.13 and 3.14.
The same 99 passed outside the repository against a fresh Python 3.12 wheel install.
Ruff, mypy, dependency checks and strict Twine checks passed. Inspected both archives
for unintended fixture material, compared the wheel modules to source and verified
the typing marker. Version 2.0.0 makes the Data login and role changes explicit.

The earlier wheel, before the explicit None correction, ran against `https://ws-api.test.isecure.fi/v2` mapped to gpgtest
with a disposable tenant, two synthetic users and bank `simulator`.

| Exercise | Observed result |
| --- | --- |
| Sessions | Admin TOTP and Data authentication, expiry metadata and logout succeeded. |
| Certificates | Enrolled, listed and shared with the synthetic peer. Retirement using action MFA succeeded. Inventory was empty afterwards. |
| Files | The 926-byte opening statement matched on repeat, including the raw and decoded forms. DLD and ALL included it. A nonexistent reference returned 24. |
| Public keys | Registered two authorization keys and one export key. Removal of a mandatory signer was refused. Removing the unused export key succeeded. |
| Approval policy | Required signer enforced. Bank block accepted, stale revision rejected, then a two-signature policy accepted. A single signature failed. Two distinct signatures succeeded. |
| Synthetic payments | Uploaded pain.001.001.09. Retrieved pain.002.001.10, camt.054.001.02 and camt.053.001.02. The payment report referenced the submitted message. Deleted the disposable outputs and verified empty listings. |
| Reporting | Account and usage queries succeeded. The audit iterator returned 108 records with a page size of two during the run. |
| Cleanup | Suspended access. After cache expiry, Python and TypeScript both observed 01 Unauthorized without files. Verified removal of both synthetic users, sign-in identities, gateway key, plan and test authentication policy. Removed temporary local secrets. Suspended entitlement and audit history remain. |

### Boundaries

- The service reported certificate export unsupported. Unsharing and certificate
  configuration returned HTTP 400 with code 01. An invalid import was refused.
  This run establishes no successful export, import, unshare or configuration.
- Maventa and MobilePay checks were refused without entitlement. Holvi metadata
  was readable and its unconfigured connection check returned 01. Positive provider
  enrollment and consent flows require separate onboarding.
- This run did not exercise external SMS or email delivery, a successful password
  reset, an irreversible policy lock, customer account deletion or native workspace
  verification. Request-shape tests do not establish end-to-end availability.
- The simulator tests involved no production bank operations.
