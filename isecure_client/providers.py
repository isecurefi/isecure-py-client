"""External service connections. Enrollment is separate from ordinary file operations."""

import json
import re
from typing import Literal
from urllib.parse import urlsplit

from ._transport import Channel, Json

Provider = Literal["maventa", "mobilepay"]
ABSENT_PROVIDER_VERSION = "00000000-0000-0000-0000-000000000000"
ABSENT_HOLVI_VERSION = "absent"
_UUID = re.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _provider(provider: Provider) -> str:
    if provider not in ("maventa", "mobilepay"):
        raise ValueError("Unsupported credential provider")
    return provider


def _change(version: str, change: str) -> dict[str, str]:
    if not _UUID.fullmatch(version) or not _UUID.fullmatch(change) or change == ABSENT_PROVIDER_VERSION:
        raise ValueError("Use lowercase UUIDs and a nonzero idempotency key")
    return {"If-Match": f'"{version}"', "Idempotency-Key": change}


def _holvi_version(version: str) -> dict[str, str]:
    if not re.fullmatch("absent|[0-9a-f]{32}", version):
        raise ValueError("Invalid Holvi version")
    return {"If-Match": f'"{version}"'}


def _credentials(provider: Provider, values: Json) -> Json:
    _provider(provider)
    required = {"Environment"}
    optional = set()
    if provider == "maventa":
        required.update(("CompanyUuid", "UserApiKey", "VendorApiKey"))
    else:
        required.update(("ClientId", "ClientSecret", "LedgerTimezone", "LedgerCutoff"))
        optional.add("DefaultLookbackDays")
        if "LedgerScope" in values:
            if values["LedgerScope"] != "AllAccessible":
                raise ValueError("Unsupported ledger scope")
            required.add("LedgerScope")
        else:
            required.update(("LedgerId", "RecipientHandle"))
    if values.keys() - required - optional or any(
        not isinstance(values.get(k), str) or not values[k].strip() for k in required
    ):
        raise ValueError("Provider fields are missing, ambiguous or unsupported")
    return dict(values)


def create_provider_enrollment(
    provider: Provider, credentials: Json, *, company: str, expected_version: str, idempotency_key: str
) -> Json:
    """Optional legacy enrollment envelope. The returned Code contains secrets."""
    _change(expected_version, idempotency_key)
    payload = _credentials(provider, credentials)
    identity = payload.pop("CompanyUuid" if provider == "maventa" else "ClientId")
    payload.update(SchemaVersion=1, ExpectedVersion=expected_version, ChangeId=idempotency_key)
    return {"Company": company, "WsUserId": identity, "Code": json.dumps(payload, separators=(",", ":"))}


class Providers(Channel):
    def get_provider_connection(self, provider: Provider) -> Json:
        return self._admin("GetProviderConnection", "GET", "providers", _provider(provider), "connection")

    def check_provider_connection(self, provider: Provider) -> Json:
        return self._call("CheckProviderConnection", "GET", "providers", _provider(provider), "check")

    def update_provider_connection(
        self, provider: Provider, credentials: Json, *, expected_version: str, idempotency_key: str
    ) -> Json:
        return self._admin(
            "UpdateProviderConnection",
            "PUT",
            "providers",
            _provider(provider),
            "connection",
            headers=_change(expected_version, idempotency_key),
            body=_credentials(provider, credentials),
        )

    def disable_provider_connection(self, provider: Provider, *, expected_version: str, idempotency_key: str) -> Json:
        return self._admin(
            "DisableProviderConnection",
            "DELETE",
            "providers",
            _provider(provider),
            "connection",
            headers=_change(expected_version, idempotency_key),
        )

    def get_holvi_connection(self) -> Json:
        return self._admin("GetHolviConnection", "GET", "providers", "holvi", "connection")

    def check_holvi_connection(self) -> Json:
        return self._call("CheckHolviConnection", "GET", "providers", "holvi", "check")

    def enroll_holvi_connection(self, sftp_user: str, *, expected_version: str) -> Json:
        if not re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]{0,63}", sftp_user):
            raise ValueError("Invalid Holvi SFTP login")
        return self._admin(
            "EnrollHolviConnection",
            "PUT",
            "providers",
            "holvi",
            "connection",
            headers=_holvi_version(expected_version),
            body={"SftpUser": sftp_user},
        )

    def start_holvi_authorization(self, *, expected_version: str) -> Json:
        data = self._admin(
            "StartHolviAuthorization",
            "PUT",
            "providers",
            "holvi",
            "connection",
            headers=_holvi_version(expected_version),
            body={"Channel": "api"},
        )
        if data.get("ResponseCode") == "00":
            url = urlsplit(data.get("AuthorizationUrl") or "")
            if url.scheme != "https" or not url.hostname or url.username is not None:
                raise ValueError("Missing or invalid Holvi authorization URL")
        return data

    def disable_holvi_connection(self, *, expected_version: str) -> Json:
        return self._admin(
            "DisableHolviConnection",
            "DELETE",
            "providers",
            "holvi",
            "connection",
            headers=_holvi_version(expected_version),
        )
