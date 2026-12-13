"""Bank, certificate and account administration. Mutations require explicit calls."""

import re
from collections.abc import Iterator, Sequence
from typing import Literal

from ._transport import Channel, Json, ResponseError, SessionError
from .auth import factor_name, verified_code


def _revision(value: int, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= 9007199254740991:
        raise ValueError("Invalid reviewed revision")
    return value


def _fingerprint(value: str) -> str:
    if not re.fullmatch(r"(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):
        raise ValueError("Provide the full primary fingerprint")
    return value


def _policy(bank: str, revision: int, confirm: bool) -> Json:
    if not re.fullmatch("[a-z_]{1,64}", bank):
        raise ValueError("A bank identifier is required")
    result: Json = {"ExpectedRevision": _revision(revision)}
    if type(confirm) is not bool:
        raise ValueError("Explicit confirmation must be boolean")
    if confirm:
        result["ConfirmPolicyInitialization"] = True
    return result


class Administration(Channel):
    def list_certs(self) -> Json:
        return self._call("ListCerts", "GET", "certs")

    def config_certs(self, export: str) -> Json:
        """Reserved API. Check the returned code before assuming an export restriction."""
        return self._admin("ConfigCerts", "POST", "certs", body={"Export": export})

    def enroll_cert(self, company: str, ws_user_id: str, code: str) -> Json:
        return self._admin(
            "EnrollCert", "POST", "certs", self.bank, body={"Company": company, "WsUserId": ws_user_id, "Code": code}
        )

    def import_cert(
        self,
        *,
        company: str,
        ws_user_id: str,
        certificate: str,
        private_key: str,
        enc_certificate: str | None = None,
        enc_private_key: str | None = None,
    ) -> Json:
        body = {"Company": company, "WsUserId": ws_user_id, "Certificate": certificate, "PrivateKey": private_key}
        if enc_certificate is not None or enc_private_key is not None:
            if not enc_certificate or not enc_private_key:
                raise ValueError("The encryption certificate and private key must be supplied together")
            body.update(EncCertificate=enc_certificate, EncPrivatekey=enc_private_key)
        return self._admin("ImportCert", "PUT", "certs", self.bank, body=body)

    def export_cert(self, pgp_key_id: str) -> Json:
        return self._admin("ExportCert", "GET", "certs", self.bank, query={"PgpKeyId": pgp_key_id})

    def share_certs(self, email: str) -> Json:
        return self._admin("ShareCerts", "PUT", "certs", "shared", email)

    def unshare_certs(self, email: str) -> Json:
        return self._admin("UnshareCerts", "DELETE", "certs", "shared", email)

    def _action_token(self) -> str:
        self._require_admin()
        if not self._access_token:
            raise SessionError("Sign in as Admin to obtain an action credential")
        return self._access_token

    def request_action_mfa(self) -> Json:
        """Explicitly request an SMS for one administrative action."""
        return self._admin(
            "RequestActionMfa",
            "POST",
            "session",
            "action-mfa",
            body={"AccessToken": self._action_token(), "MfaType": "SMS_MFA"},
        )

    def _factor(self, method: str, code: str) -> Json:
        return {"AccessToken": self._action_token(), "MfaType": factor_name(method), "Code": verified_code(code)}

    def retire_cert(self, *, method: str, code: str, account: str | None = None) -> Json:
        if account is not None and not account.strip():
            raise ValueError("Account must not be blank")
        return self._admin(
            "RetireCert", "DELETE", "certs", self.bank, query={"Account": account}, body=self._factor(method, code)
        )

    def list_keys(self) -> Json:
        return self._call("ListKeys", "GET", "pgp")

    def upload_pgp_key(
        self, armored_key: str, purpose: Literal["authorize", "export"], *, expected_revision: int | None = None
    ) -> Json:
        if purpose not in ("authorize", "export") or "PRIVATE KEY" in armored_key:
            raise ValueError("A public key and valid key purpose are required")
        body: Json = {"PgpKey": armored_key, "PgpKeyPurpose": purpose}
        if expected_revision is not None:
            body["ExpectedRevision"] = _revision(expected_revision)
        return self._admin("UploadKey", "PUT", "pgp", body=body)

    def delete_key(self, pgp_key_id: str) -> Json:
        """Legacy key-ID deletion. Prefer revision-checked delete_pgp_key."""
        return self._admin("DeleteKey", "DELETE", "pgp", body={"PgpKeyId": pgp_key_id})

    def delete_pgp_key(self, fingerprint: str, *, expected_revision: int) -> Json:
        return self._admin(
            "DeletePgpKey",
            "DELETE",
            "pgp",
            "keys",
            body={"Fingerprint": _fingerprint(fingerprint), "ExpectedRevision": _revision(expected_revision)},
        )

    def configure_bank_pgp_policy(
        self,
        bank: str,
        required_signature_count: int,
        *,
        expected_revision: int,
        required_signer_fingerprints: Sequence[str] | None = None,
        confirm_policy_initialization: bool = False,
    ) -> Json:
        """Change one bank. Omit required signers to preserve them. Pass [] to clear."""
        body = _policy(bank, expected_revision, confirm_policy_initialization)
        if type(required_signature_count) is not int or not 1 <= required_signature_count <= 64:
            raise ValueError("Signature count must be between 1 and 64")
        body["RequiredSignatureCount"] = required_signature_count
        if required_signer_fingerprints is not None:
            if isinstance(required_signer_fingerprints, (str, bytes)):
                raise ValueError("Pass a list of fingerprints")
            keys = [_fingerprint(f) for f in required_signer_fingerprints]
            if len(keys) > required_signature_count or len({key.upper() for key in keys}) != len(keys):
                raise ValueError("Required signers must be distinct and fit within the signature count")
            body["RequiredSignerFingerprints"] = keys
        return self._admin("ConfigureBankPgpPolicy", "PUT", "pgp", "policy", "banks", bank, body=body)

    def block_bank_pgp_policy(
        self, bank: str, *, expected_revision: int, confirm_policy_initialization: bool = False
    ) -> Json:
        """Block uploads for one bank, leaving other banks unchanged."""
        return self._admin(
            "BlockBankPgpPolicy",
            "DELETE",
            "pgp",
            "policy",
            "banks",
            bank,
            body=_policy(bank, expected_revision, confirm_policy_initialization),
        )

    def lock_pgp_policy(self, *, expected_revision: int, method: str, code: str) -> Json:
        """Irreversible through this API. A fresh action factor is required."""
        return self._admin(
            "LockPgpPolicy",
            "POST",
            "pgp",
            "policy",
            "lock",
            body={"ExpectedRevision": _revision(expected_revision, 1), **self._factor(method, code)},
        )

    def list_accounts(self) -> Json:
        return self._call("ListAccounts", "GET", "integrator", "accounts")

    def delete_account(self, email: str, *, confirm: str, method: str, code: str) -> Json:
        """Soft-delete one customer only after exact email confirmation."""
        if not email or email != confirm:
            raise ValueError("Confirmation must exactly match the account email")
        return self._admin(
            "DeleteAccount",
            "DELETE",
            "account",
            email,
            body={"ConfirmSoftDelete": confirm, **self._factor(method, code)},
        )

    def list_account_usage(
        self, *, month: str | None = None, tenant: str | None = None, account: str | None = None
    ) -> Json:
        return self._call(
            "ListAccountUsage", "GET", "usage", "accounts", query={"Month": month, "Tenant": tenant, "Account": account}
        )

    def list_audit_events(
        self,
        *,
        tenant: str | None = None,
        account: str | None = None,
        from_time: str | None = None,
        to_time: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        limit: int | None = None,
        next_token: str | None = None,
    ) -> Json:
        return self._call(
            "ListAuditEvents",
            "GET",
            "audit",
            query={
                "Tenant": tenant,
                "Account": account,
                "From": from_time,
                "To": to_time,
                "Action": action,
                "Outcome": outcome,
                "Limit": limit,
                "NextToken": next_token,
            },
        )

    def iter_audit_events(self, **filters: str | int) -> Iterator[Json]:
        """Continue across empty pages. Fail on refusals and repeated cursors."""
        initial = filters.get("next_token")
        seen = {initial} if initial else set()
        identity = self._identity()
        while True:
            if self._identity() != identity:
                raise SessionError("Account changed during audit pagination")
            page = self.list_audit_events(**filters)  # type: ignore[arg-type]
            if page.get("ResponseCode") != "00":
                raise ResponseError("ListAuditEvents", page)
            events = page.get("Events", [])
            if not isinstance(events, list) or not all(isinstance(e, dict) for e in events):
                raise ValueError("Invalid audit events")
            for event in events:
                if self._identity() != identity:
                    raise SessionError("Account changed during audit pagination")
                yield event
            token = page.get("NextToken")
            if not token:
                return
            if not isinstance(token, str) or token in seen:
                raise ValueError("Invalid or repeated audit cursor")
            seen.add(token)
            filters["next_token"] = token

    def read_workspace_authority(self, challenge: str) -> Json:
        """Relay a native challenge. The trusted native host must verify the assertion."""
        if not re.fullmatch(r"[a-zA-Z0-9_-]{42}[AEIMQUYcgkosw048]", challenge):
            raise ValueError("Invalid workspace challenge")
        return self._admin(
            "ReadWorkspaceAuthority", "POST", "desktop", "workspace-authority", body={"Challenge": challenge}
        )
