"""One HTTPS boundary for v2. Never retry a bank operation or follow a redirect."""

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field, fields
from enum import Enum
from typing import Any, Protocol
from urllib.parse import quote, urlencode, urlsplit

import requests

from .password_profile import PASSWORD_ENCRYPTION_PROFILE

Json = dict[str, Any]


class Mode(str, Enum):
    ADMIN = "admin"
    DATA = "data"


class LogLevel(str, Enum):
    ERROR = "error"
    WARN = "warn"
    INFO = "info"
    DEBUG = "debug"


class UserInteractionHandler(Protocol):
    def prompt_for_input(self, message: str) -> str: ...


class TerminalInteractionHandler:
    def prompt_for_input(self, message: str) -> str:
        from getpass import getpass

        return getpass(message)


def segment(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value in {".", ".."}
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ValueError("Invalid API path segment")
    return quote(value, safe="")


def safe_code(value: Any) -> str:
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 3:
        return value
    return "unknown"


class ResponseError(ValueError):
    """Logical refusal. Treat the response attribute as sensitive."""

    def __init__(self, operation: str, response: Json):
        self.response = response
        self.response_code = safe_code(response.get("ResponseCode"))
        super().__init__(f"{operation} refused (ResponseCode {self.response_code})")


class ApiError(requests.HTTPError):
    """An HTTP failure with the original response and a log-safe message."""

    def __init__(self, operation: str, response: requests.Response):
        try:
            body = response.json()
        except ValueError:
            body = None
        self.response_code = safe_code(body.get("ResponseCode") if isinstance(body, dict) else None)
        super().__init__(
            f"{operation} returned HTTP {response.status_code} (ResponseCode {self.response_code})", response=response
        )


class SessionError(RuntimeError):
    """An explicit login is required before this operation."""


@dataclass(repr=False, eq=False)
class Channel:
    company: str
    name: str
    password: str
    email: str
    mode: Mode | str
    phone: str
    public_key: str
    base_url: str
    bank: str
    api_key: str | None = None
    log_level: LogLevel | str = LogLevel.INFO
    interaction_handler: UserInteractionHandler | None = None
    max_code_retries: int = 3
    encryption_profile: str | None = PASSWORD_ENCRYPTION_PROFILE

    http_session: requests.Session | None = field(default=None, kw_only=True, repr=False)
    encrypted_transfers: bool = field(default=False, kw_only=True)

    _reset_discovery: tuple[tuple[Any, ...], dict[str, str]] | None = field(default=None, init=False)
    _access_token: str | None = field(default=None, init=False)
    _id_token: str | None = field(default=None, init=False)
    _session: str | None = field(default=None, init=False)
    _bound: tuple[Any, ...] | None = field(default=None, init=False)
    _expires: float | None = field(default=None, init=False)
    _challenge_name: str | None = field(default=None, init=False)
    _methods: tuple[str, ...] = field(default=(), init=False)

    def __post_init__(self) -> None:
        self.mode = Mode(self.mode)
        self.log_level = LogLevel(self.log_level)
        self._validate()

    def _validate(self) -> None:
        endpoint = urlsplit(self.base_url)
        if (
            endpoint.scheme != "https"
            or not endpoint.hostname
            or endpoint.username is not None
            or endpoint.query
            or endpoint.fragment
            or "\\" in self.base_url
            or any(c.isspace() for c in self.base_url)
        ):
            raise ValueError("A plain HTTPS API base URL is required")
        if self.encryption_profile is None:
            self.encryption_profile = PASSWORD_ENCRYPTION_PROFILE
        if self.encryption_profile not in ("legacy", PASSWORD_ENCRYPTION_PROFILE):
            raise ValueError("Unsupported password encryption profile")
        if not 0 <= self.max_code_retries <= 10:
            raise ValueError("Invalid verification retry limit")

    def _identity(self) -> tuple[Any, ...]:
        return (
            self.base_url,
            self.http_session,
            self.encrypted_transfers,
            self.email,
            self.mode,
            self.api_key,
            self.encryption_profile,
            self.password,
            self.public_key,
            self.phone,
            self.company,
            self.name,
        )

    def _clear_authentication(self) -> None:
        self._access_token = self._id_token = self._session = self._challenge_name = None
        self._methods = ()
        self._bound = None
        self._expires = None

    def _check_binding(self) -> None:
        if self._bound is not None and self._bound != self._identity():
            self._clear_authentication()
            self._reset_discovery = None
            raise SessionError("Client identity changed. Sign in again.")

    def update_props(self, **kwargs: Any) -> None:
        """Invalidate a session when changing identity, role or endpoint."""
        from dataclasses import replace

        allowed = {item.name for item in fields(self) if item.init}
        if kwargs.keys() - allowed:
            raise ValueError("Unknown client setting")
        candidate = replace(self, **kwargs)
        if candidate._identity() != self._identity():
            self._clear_authentication()
            self._reset_discovery = None
        for key in kwargs:
            setattr(self, key, getattr(candidate, key))

    @property
    def session_expires_at(self) -> float | None:
        """Unix timestamp, or None if the server provided no expiry."""
        return self._expires

    def is_session_expired(self) -> bool:
        return self._expires is not None and time.time() + 30 >= self._expires

    def is_authenticated(self) -> bool:
        return bool(
            self._id_token and self.api_key and self._bound == self._identity() and not self.is_session_expired()
        )

    def _send(
        self,
        operation: str,
        method: str,
        *parts: str,
        body: Json | None = None,
        query: Json | None = None,
        headers: dict[str, str] | None = None,
        auth: bool = True,
        allow_expired: bool = False,
    ) -> tuple[requests.Response, Json]:
        self._check_binding()
        self._validate()
        url = self.base_url.rstrip("/") + "/" + "/".join(segment(part) for part in parts)
        params = {k: v for k, v in (query or {}).items() if v is not None}
        if params:
            url += "?" + urlencode(params)
        outgoing = {"Content-Type": "application/json", **(headers or {})}
        if auth:
            if not self._id_token or not self.api_key or (not allow_expired and self.is_session_expired()):
                raise SessionError("Sign in before making this request")
            outgoing["Authorization"] = self._id_token
        if self.api_key and self.api_key != "0":
            outgoing["x-api-key"] = self.api_key
        options: Json = {"url": url, "headers": outgoing, "timeout": 30, "allow_redirects": False}
        if body is not None:
            options["data"] = json.dumps(body)
        if self.log_level == LogLevel.DEBUG:
            logging.getLogger("isecure_client").debug("Sending %s", operation)
        verbs: dict[str, Callable[..., requests.Response]] = {
            "GET": requests.get,
            "POST": requests.post,
            "PUT": requests.put,
            "DELETE": requests.delete,
        }
        try:
            response = (
                self.http_session.request(method, **options)
                if self.http_session is not None
                else verbs[method](**options)
            )
        except requests.Timeout:
            raise requests.Timeout(f"{operation} timed out. Check the outcome before retrying.") from None
        except requests.RequestException:
            raise requests.ConnectionError(
                f"{operation} transport failed. Check the outcome before retrying."
            ) from None
        if not 200 <= response.status_code < 300:
            raise ApiError(operation, response)
        try:
            result = response.json()
        except ValueError:
            raise ValueError(f"{operation} returned invalid JSON") from None
        if not isinstance(result, dict):
            raise ValueError(f"{operation} response must be a JSON object")
        return response, result

    def _call(self, operation: str, method: str, *parts: str, **options: Any) -> Json:
        return self._send(operation, method, *parts, **options)[1]

    def _require_data(self) -> None:
        if self.mode != Mode.DATA:
            raise SessionError("This operation requires a Data client")

    def _require_admin(self) -> None:
        if self.mode != Mode.ADMIN:
            raise SessionError("This operation requires an Admin client")

    def _admin(self, operation: str, method: str, *parts: str, **options: Any) -> Json:
        self._require_admin()
        return self._call(operation, method, *parts, **options)
