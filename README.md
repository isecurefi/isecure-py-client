# ISECure Python SDK

Synchronous Python 3.10–3.14 client for File Exchange v2 and the Processing API.
Install the release in a virtual environment. Processing requires 2.1 or later.

```sh
python -m pip install https://github.com/isecurefi/isecure-py-client/releases/download/v2.2.0/isecure_client-2.2.0-py3-none-any.whl
```

When upgrading from 1.x, move file operations to a Data client and use
`ensure_data_session()` before work. Keep manual setup on an Admin client.
`login()` now returns an `AuthState`. See the migration notes below.
API reference at `https://www.isecure.fi/wsapi_v2/`.

## Optional session and large files in 2.2

Default HTTPS behaviour is unchanged. Supply a separate `requests.Session` per worker to control both API clients. The caller closes the session after logout. Keep automatic retries disabled for bank operations.

```python
import requests
from isecure_client import ISECureClient

with requests.Session() as session:
    client = ISECureClient(**data_settings, http_session=session, encrypted_transfers=True)
    client.ensure_data_session()
    try:
        processing = client.processing()
        # Use the normal byte-oriented upload and download methods.
    finally:
        client.logout()
```

Use `encrypted_transfers=True` only with an enabled production bank. All byte downloads and byte uploads above 3 MiB use negotiated delivery. Small uploads stay inline. Processing can return an encrypted reference for a large XML export. Standalone `ProcessingClient` accepts `http_session` and `reference_delivery=True`. Temporary object requests use a separate session without API tokens or cookies.

For explicit recovery, retain the identifiers from `client.file_transfer(request_id=...)` and use `status(transfer_id)` or `refresh_delivery(transfer_id)` after an interrupted delivery. Reconcile uncertain bank results before resubmission. Never log response bodies, keys or object URLs.

## Choose a role

| Role | Intended use | Sign-in |
| --- | --- | --- |
| Admin | A person manages certificates, provider connections, public keys, approval policies and accounts. | Interactive by default. A UI can request individual steps with `login(interactive=False)`. |
| Data | A job lists, downloads, uploads and explicitly deletes files. | `ensure_data_session()` starts or renews a session before work. It never prompts. |

Use separate clients and credentials per account and role. Keep Admin credentials out of
workers. Each client owns one session. Create a separate client for each concurrent worker.
The server decides which accounts, reports and products the caller can access.

Register the Admin first. Only the initial tenant registration uses API key `"0"`.
`register()` adopts the returned key. Store it securely and use the same tenant key
when registering Data. Complete any human verification during onboarding.
Registration and paid product activation are separate steps. Enroll the bank certificate
and configure upload authorization as Admin before running Data jobs.

## Data job

Supply `settings` from your application's secret store. It contains `company`, `name`,
`email`, `phone`, the Data `password` and the tenant `api_key`. This example uses the
test endpoint and requires an enabled simulator account.

```python
from isecure_client import ISECureClient, Mode, ResponseError

client = ISECureClient(
    **settings,
    mode=Mode.DATA,
    base_url="https://ws-api.test.isecure.fi/v2",
    bank="simulator",
    public_key="",  # Used only with the legacy encryption profile.
)
client.ensure_data_session()
try:
    listing = client.list_files("camt.053.001.02", "NEW")["data"]
    if listing.get("ResponseCode") != "00":
        raise ResponseError("ListFiles", listing)
    for file in listing.get("FileDescriptors") or []:
        kind, ref = file["FileType"], file["FileReference"]
        client.ensure_data_session()
        content = client.download_file_bytes(kind, ref)
        store_once(client.email, client.bank, kind, ref, content)
finally:
    client.logout()
```

Implement `store_once` in the host application. Scope the unique key to the tenant,
account, bank, file type and reference. Save the original bytes durably before posting
entries. The application owns scheduling, mapping, approvals, checkpoints and transactions.
A download can change file status even if local storage fails. Reconcile interrupted
imports against `ALL` and `DLD` using the reference. Polling only `NEW` can miss them.
Omit the file type to request an unfiltered list where supported. Pass descriptor values
unchanged. The SDK encodes each URL segment once.

- `list_files()` keeps the historical `status`, `status_text` and `data` wrapper.
  Other raw File Exchange calls return the original JSON object.
- `download_file()` returns the complete response, including bank refusals.
  `download_file_bytes()` checks for code `00`, raises `DownloadError` on refusal
  and strictly decodes Base64. Choose one method per request.
- `upload_file_bytes(payload, name, kind, signatures)` encodes bytes once.
  `upload_file()` takes an already Base64-encoded string. Both preserve inline
  `Content` when present. Check `ResponseCode` and subsequent bank feedback.
  Acceptance of a file alone does not establish settlement.
- `delete_file(kind, ref)` explicitly requests bank-side deletion. No import removes a file automatically.

Sign the original bytes with `create_pgp_signature(payload, private_key, passphrase=...)`
or use detached ASCII-armored signatures collected outside the SDK. Pass one string
or an ordered sequence of signatures. Keep independent signers separate.
`verify_pgp_signature` checks the cryptographic signature locally. The service enforces
key eligibility, required signers and the signature count.

## Manual administration

Construct another client with `mode=Mode.ADMIN` and its own Admin settings.
`admin.login()` prompts the operator when needed. For a graphical UI, start with
`state = admin.login(interactive=False)` and display only the requested step.

| AuthState.status | Operator action |
| --- | --- |
| needs_mfa_selection | Choose from `state.methods` and call `select_mfa(method)`. |
| needs_mfa | Enter the code for `state.method` with `submit_mfa_code(code)`. |
| needs_phone_verification | Call `verify_phone(code)`, then sign in again. |
| needs_email_verification | Call `verify_email(code)`, then sign in again. |
| authenticated | Perform the reviewed action and call `logout()` in a finally block. |

For optional authenticator setup, pass `setup_totp=True` when submitting the initial
Admin SMS code. Show the returned setup information only to that operator. Use
`verify_totp(access_token, code)` to confirm enrollment. For sensitive actions
supply a fresh `method` and `code`. Call `request_action_mfa()` only when the
operator explicitly requests an SMS.

- **Certificates** — `list_certs`, `enroll_cert`, `share_certs` and `retire_cert`.
  The server can refuse reserved operations including `unshare_certs`, `config_certs`,
  `import_cert` and `export_cert`. Check the returned code.
- **Approval** — inspect `list_keys()` and the account's `PgpAuthorization` in
  `list_accounts()`. Register public keys with `upload_pgp_key`. Use the reviewed
  revision for `delete_pgp_key`, `configure_bank_pgp_policy` and `block_bank_pgp_policy`.
  Work on one bank at a time. Omit required signers to preserve them, or send an
  empty list to clear them. Review initialization before setting
  `confirm_policy_initialization=True`. A stale revision requires another review.
  `lock_pgp_policy` is irreversible via the API.
- **Visibility** — `list_accounts`, `list_account_usage`, `list_audit_events` and
  `iter_audit_events` read authorized data. Usage reflects observed accounts.
  `delete_account` requires the exact email for confirmation and a fresh factor.
  `read_workspace_authority` requires separate native verification of the signed assertion.
- **Providers** — Maventa and Vipps MobilePay use `get_provider_connection`,
  `update_provider_connection`, `disable_provider_connection` and `check_provider_connection`.
  Use the reviewed version or `ABSENT_PROVIDER_VERSION` for creation, plus one UUID
  per logical change. Holvi uses separate `get_holvi_connection`, `enroll_holvi_connection`
  (SFTP), `start_holvi_authorization` (operator consent), `disable_holvi_connection`
  and `check_holvi_connection`. First creation uses `ABSENT_HOLVI_VERSION`.
  Availability depends on service onboarding and entitlements.

## Failure handling and migration

- Data login never reads a terminal. `ensure_data_session()` raises `SessionError`
  if a person must intervene. Stop the job. The SDK never elevates a role or
  automatically repeats an operation. Check `is_authenticated()` or `session_expires_at`
  for session state. Changing identity or endpoint invalidates the session.
- HTTP errors raise `ApiError`, a `requests.HTTPError`. A bank refusal can also arrive
  as HTTP success. Inspect the raw `ResponseCode` before using a result. Treat
  attached responses, auth states, credentials, codes, authorization URLs, file
  references and payloads as sensitive. Log only safe operation and status codes.
- A timeout has an unknown outcome. Reconcile it before any repeat submission.
  Even a failed logout clears local tokens.
- The default remains `password-rsa-oaep-sha256-v1` with server key discovery.
  An unsupported profile fails without downgrade. Only environments explicitly
  requiring the old profile should use `encryption_profile="legacy"` with the correct
  environment RSA public key. An explicit `None` keeps the stronger default.
  For password recovery call `init_password_reset()`, then `reset_password(code, new_password)`
  once. Update the stored password and sign in again.

## Verification

Run `python -m pip install -e ".[dev]"` and `python -m pytest` for the offline suite.
It creates disposable signing keys in memory. See `docs/sdk-parity-review.md` for live
coverage and remaining limits.

Opt-in scripts in `examples` target the test simulator only. Supply `ISECURE_COMPANY`,
`ISECURE_NAME`, `ISECURE_EMAIL`, `ISECURE_PHONE` and `ISECURE_API_KEY`.

- `python examples/admin.py` prompts for the Admin password and lists certificate counts.
- Data scripts also require `ISECURE_PASSWORD` for Data. `python examples/full_workflow.py`
  lists payment reports. Supply `--synthetic-payment` and one or more
  `--test-signing-key` file arguments only for a deliberate synthetic upload.
- `python examples/simulator_download.py` needs a dedicated fixture with one opening
  statement. It deliberately downloads twice, checks the resulting status and requests
  a missing file. It can mark the statement downloaded.

MIT license.


## Generate a payment file with Processing

Use a production Data account with the Processing entitlement. The session exchange uses
`https://processing-api.isecure.fi` and verifies the production audience. File Exchange test
credentials and Admin logins cannot start this workflow through `client.processing()`.

```python
api = client.processing()
profile = api.get_profile(profile_id)
if profile["profile_revision"] != expected_revision:
    raise ValueError("Confirm the updated payment profile first")
document = api.prepare_file(profile, order, idempotency_key=stable_batch_key)
# Keep document.content as bytes. Retain the artifact, profile and order IDs for audit.
```

Use `profile_catalog()` for available formats, `list_profiles()` for saved profiles and
`configure_profile(settings, idempotency_key=...)` for explicit setup. Store the returned
`payment_export_profile_id` and `profile_revision` together. Use a distinct key for each
new batch. Retry only with the same key, profile and unchanged input after an uncertain result.

Supply `external_id`, `requested_execution_date`, `options` and `transfers` as specified in
`https://www.isecure.fi/apis/processing/openapi.json`. The client adds the profile capability,
validates and finalizes that draft and checks the downloaded XML digest. Processing receives
payment details. Keep signing keys and signatures out of this request. Review the XML
independently before signing. Signing, approval and bank upload are separate operations.

### Maventa invoices in the 2.3 candidate

Use a signed-in Maventa Data client with `invoice.send` permission. Persist a version-four UUID with the approved document before calling `send_maventa_invoice(invoice_id, company_uuid=company_uuid, recipient=peppol_id, xml=xml_bytes)`. Supply the enrolled Maventa company UUID and a Finnish Peppol address with scheme 0216. The maximum XML size including any embedded PDF is 2 MiB.

A pending result confirms submission only. Use `maventa_invoice_status(invoice_id)` to check for delivery or failure. After a timeout, look up the original ID. Never retry a submission automatically. Custom HTTP sessions must disable automatic retries.

To retrieve received XML, use the reference from a received JSON listing and call `download_file_bytes("MAVENTA_PEPPOL_BIS30", reference)`. This requires the updated server and read permission.
