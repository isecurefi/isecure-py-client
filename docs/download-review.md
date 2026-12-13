# File downloads — 13 December 2026

## Contract and compatibility

The v2 DownloadFile route takes Bank, FileType and FileReference as separate path
segments. The client preserves bank metadata and refusal codes without interpreting
file formats. The byte helper checks the response code before decoding. Both use a
single GET. The existing list and upload method signatures and return values are unchanged.

## Failure handling and data exposure

29 new regression cases failed before implementation. They cover reserved characters,
Unicode, path validation, response preservation, binary and empty content, malformed
responses, timeouts, redirects, HTTP errors and bank refusals. The client does not log
the downloaded payload or include response bodies in its new exception messages.
Callers must handle attached responses as sensitive data. A timeout does not establish
whether the bank marked the file downloaded.

## Packaging and hosted verification

All 55 tests passed on Python 3.10, 3.11 and 3.12. Ruff and mypy passed. A clean
Python 3.12 environment installed the locally built wheel and passed dependency checks.
The wheel ran against the branded gpgtest endpoint with a fresh synthetic customer
and the simulator bank. The fixture used the existing test operator for enrollment.
Python used the data login and the stronger password profile.

- The opening CAMT.053.001.02 statement was NEW. The original XML matched the
  expected account, opening and closing balances and zero entries.
- Decoding the raw result and repeating via the bytes helper returned identical
  926-byte files. An independent TypeScript download matched by SHA-256.
- The statement disappeared from NEW and remained in DLD and ALL.
- A missing reference returned simulator code 24 and CONTENT NOT FOUND.
- The standalone smoke example passed on repeat with the installed wheel.
- The temporary simulator entitlement was suspended and its state verified.
  After cache expiry, listing returned code 01, Unauthorized, and no files.
  The synthetic user, test login identities, API key, usage plan and fixture
  authentication policy were removed and their absence verified. The suspended
  entitlement and audit history were retained.

This qualifies the tested simulator flow only. No real bank or production account
was used and no package was published.
