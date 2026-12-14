"""Production Processing API. No signing, approval, release or bank submission."""

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from uuid import UUID

import requests

from ._storage import payment_xml
from ._transport import Json

_REFERENCE = "application/vnd.isecure.payment-reference+json"

ORIGIN = "https://processing-api.isecure.fi"
AUDIENCE = "isecure-processing-production-v1"
_XML_LIMIT = 16 * 1024 * 1024
_JSON_LIMIT = 1024 * 1024


class ProcessingError(Exception):
    """Sanitized failure. A transport failure may have an unknown mutation outcome."""

    def __init__(self, operation: str, status: int | None = None):
        self.operation = operation
        self.status = status
        super().__init__(f"Processing {operation} failed" + (f" (HTTP {status})" if status else ""))


@dataclass(frozen=True)
class PaymentFile:
    content: bytes = field(repr=False)
    artifact_id: str
    digest: str
    order_id: str
    order_revision_id: str
    profile_id: str
    profile_revision: str


def _uuid(value: str) -> str:
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("Expected a canonical UUID")
    return value


def _revision(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", value):
        raise ValueError("Expected a positive decimal revision string")
    return value


def _json_body(value: Json) -> bytes:
    def check(item: object) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str) or re.sub("[^a-z]", "", key.lower()) in {
                    "password",
                    "passphrase",
                    "secretkey",
                    "privatekey",
                    "pgpprivatekey",
                    "armoredprivatekey",
                    "detachedsignature",
                    "signaturebytes",
                    "privatekeybytes",
                    "keypassword",
                    "apikey",
                    "idtoken",
                }:
                    raise ValueError("Invalid Processing request field")
                check(child)
        elif isinstance(item, (list, tuple)):
            for child in item:
                check(child)

    check(value)
    data = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    if len(data) > _JSON_LIMIT:
        raise ValueError("Processing request exceeds 1 MiB")
    return data


def _request(
    operation: str,
    path: str,
    headers: dict[str, str],
    body: bytes | None = None,
    *,
    http_session: requests.Session | None = None,
    post: bool = False,
    binary: bool = False,
    references: bool = False,
    query: Json | None = None,
) -> tuple[bytes, dict[str, str]]:
    limit = _XML_LIMIT if binary else _JSON_LIMIT
    expected = "application/xml" if binary else "application/json"
    headers["Accept"] = expected + (", " + _REFERENCE if binary and references else "")
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        send = http_session.request if http_session is not None else requests.request
        with send(
            "POST" if post or body is not None else "GET",
            ORIGIN + path,
            headers=headers,
            params=query,
            data=body,
            timeout=(10, 60),
            allow_redirects=False,
            stream=True,
        ) as response:
            if response.status_code != 200:
                raise ProcessingError(operation, response.status_code)
            meta = {k.lower(): v for k, v in response.headers.items()}
            media = meta.get("content-type", "").split(";")[0].strip().lower()
            reference = binary and references and media == _REFERENCE
            if reference:
                limit = 32768
            elif media != expected:
                raise ProcessingError(operation)
            data = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                if len(data) + len(chunk) > limit:
                    raise ProcessingError(operation)
                data.extend(chunk)
            if reference:
                try:
                    if meta["content-length"] != str(len(data)) or meta["cache-control"] != "no-store":
                        raise ProcessingError(operation)
                    raw = payment_xml(
                        _object(bytes(data), operation),
                        _uuid(meta["isecure-artifact-id"]),
                        meta["isecure-artifact-sha256"],
                        _XML_LIMIT,
                    )
                    meta["content-length"] = str(len(raw))
                    return raw, meta
                except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
                    raise ProcessingError(operation) from None
            return bytes(data), meta
    except requests.RequestException:
        raise ProcessingError(operation) from None


def _object(data: bytes, operation: str) -> Json:
    try:
        result = json.loads(data)
    except (ValueError, RecursionError):
        raise ProcessingError(operation) from None
    if not isinstance(result, dict):
        raise ProcessingError(operation)
    return result


class ProcessingClient:
    """Exchange one Data identity for a short-lived production session. No implicit retries."""

    def __init__(
        self,
        *,
        api_key: str,
        id_token: str,
        http_session: requests.Session | None = None,
        reference_delivery: bool = False,
    ):
        self._references = reference_delivery
        self._http_session = http_session
        if not all(isinstance(s, str) and re.fullmatch(r"[!-~]{1,16384}", s) for s in (api_key, id_token)):
            raise ValueError("Invalid Processing identity")
        raw, _ = _request(
            "session",
            "/session",
            {"Authorization": id_token, "x-api-key": api_key},
            post=True,
            http_session=http_session,
        )
        session = _object(raw, "session")
        expiry = session.get("expiresAtEpochSeconds")
        token = session.get("processingSession")
        now = time.time()
        if (
            session.get("audience") != AUDIENCE
            or session.get("tokenType") != "Processing"
            or session.get("schemaVersion") != 1
            or isinstance(session.get("schemaVersion"), bool)
            or not isinstance(expiry, int)
            or not now < expiry <= now + 900
            or not isinstance(token, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
        ):
            raise ProcessingError("session")
        self._api_key = api_key
        self._token = token
        self._expiry = expiry

    def _headers(self, version: int = 1) -> dict[str, str]:
        if time.time() >= self._expiry:
            raise ProcessingError("session expired")
        return {
            "Authorization": "Processing " + self._token,
            "x-api-key": self._api_key,
            "ISECure-Contract-Version": str(version),
        }

    def _json(
        self,
        path: str,
        body: Json | None = None,
        *,
        key: str | None = None,
        expected: str | None = None,
        version: int = 1,
        query: Json | None = None,
    ) -> Json:
        headers = self._headers(version)
        if key is not None:
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", key):
                raise ValueError("Invalid idempotency key")
            headers["Idempotency-Key"] = key
        if expected is not None:
            headers["If-Match"] = json.dumps(_revision(expected))
        operation = path.split("/")[0]
        data, _ = _request(
            operation,
            "/v1/" + path,
            headers,
            _json_body(body) if body is not None else None,
            query=query,
            http_session=self._http_session,
        )
        return _object(data, operation)

    def profile_catalog(self) -> Json:
        return self._json("payment-export-profile-catalog")

    def list_profiles(self, *, page_size: int = 50, after_profile_id: str | None = None) -> Json:
        query: Json = {"page_size": page_size}
        if after_profile_id is not None:
            query["after_profile_id"] = _uuid(after_profile_id)
        return self._json("payment-export-profiles", query=query)

    def configure_profile(self, settings: Json, *, idempotency_key: str) -> Json:
        return self._json("payment-export-profiles:configure", settings, version=2, key=idempotency_key)

    def get_profile(self, profile_id: str) -> Json:
        result = self._json("payment-export-profiles/" + _uuid(profile_id), version=2)
        profile = result.get("payment_export_profile")
        if not isinstance(profile, dict) or profile.get("payment_export_profile_id") != profile_id:
            raise ProcessingError("profile identity")
        return profile

    def create_draft(self, order: Json, *, idempotency_key: str) -> Json:
        return self._json("payment-orders:create-draft", order, key=idempotency_key)

    def validate_draft(self, order_id: str, revision_id: str) -> Json:
        return self._json(
            "payment-orders:validate", {"payment_order_id": _uuid(order_id), "revision_id": _uuid(revision_id)}
        )

    def finalize_draft(self, order_id: str, *, resource_version: str, idempotency_key: str) -> Json:
        return self._json(
            "payment-orders:finalize-draft",
            {"payment_order_id": _uuid(order_id)},
            key=idempotency_key,
            expected=resource_version,
        )

    def generate_file(
        self, *, order_id: str, order_revision_id: str, profile_id: str, profile_revision: str
    ) -> PaymentFile:
        query = {
            "payment_order_id": _uuid(order_id),
            "order_revision_id": _uuid(order_revision_id),
            "payment_export_profile_id": _uuid(profile_id),
            "profile_revision": _revision(profile_revision),
        }
        data, meta = _request(
            "generate file",
            "/v1/payment-orders:generate-file",
            self._headers(),
            _json_body(query),
            binary=True,
            references=self._references,
            http_session=self._http_session,
        )
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        try:
            artifact = _uuid(meta.get("isecure-artifact-id", ""))
        except ValueError:
            raise ProcessingError("artifact identity") from None
        if (
            not data
            or meta.get("isecure-artifact-sha256") != digest
            or meta.get("content-length") != str(len(data))
            or "no-store" not in [v.strip().lower() for v in meta.get("cache-control", "").split(",")]
        ):
            raise ProcessingError("file integrity")
        return PaymentFile(data, artifact, digest, order_id, order_revision_id, profile_id, profile_revision)

    def prepare_file(self, profile: Json, order: Json, *, idempotency_key: str) -> PaymentFile:
        """Create, validate, finalize and download. Reuse the key only for the exact same order."""
        if (
            profile.get("state") != "active"
            or not isinstance(profile.get("capability"), dict)
            or "capability" in order
            or not order.get("transfers")
        ):
            raise ValueError("Expected an active profile and a non-empty order without a capability")
        profile_id = _uuid(profile["payment_export_profile_id"])
        revision = _revision(profile["profile_revision"])
        draft = self.create_draft(
            {**order, "capability": profile["capability"]}, idempotency_key=idempotency_key + "-draft"
        )
        try:
            order_id = _uuid(draft["payment_order_reference"]["resource_id"])
            validation = self.validate_draft(order_id, draft["revision_id"])
            if validation["validation"]["outcome"] != "valid":
                raise ProcessingError("draft validation")
            final = self.finalize_draft(
                order_id, resource_version=draft["resource_version"], idempotency_key=idempotency_key + "-final"
            )["mutation"]
            if final["workflow_state"] != "finalized" or final["payment_order_reference"]["resource_id"] != order_id:
                raise ProcessingError("finalized identity")
            return self.generate_file(
                order_id=order_id,
                order_revision_id=final["revision_id"],
                profile_id=profile_id,
                profile_revision=revision,
            )
        except (TypeError, KeyError, ValueError):
            raise ProcessingError("payment response") from None
