"""Explicit sign-in steps. Data jobs never read a terminal."""

import math
import time
from dataclasses import dataclass, field
from typing import Literal

from ._transport import (
    ApiError,
    Channel,
    Json,
    Mode,
    ResponseError,
    SessionError,
    TerminalInteractionHandler,
)
from .error_strings import is_retryable_verification_error
from .password_profile import PASSWORD_ENCRYPTION_PROFILE, encrypt_password, validate_discovery

_FACTORS = {"sms": "SMS_MFA", "totp": "SOFTWARE_TOKEN_MFA"}


def factor_name(method: str) -> str:
    name = _FACTORS.get(method, method)
    if name not in _FACTORS.values():
        raise ValueError("Choose sms or totp")
    return name


def verified_code(code: str) -> str:
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        raise ValueError("A six-digit verification code is required")
    return code


@dataclass(frozen=True)
class AuthState:
    status: Literal[
        "authenticated", "needs_mfa", "needs_mfa_selection", "needs_phone_verification", "needs_email_verification"
    ]
    response: Json = field(repr=False)
    method: str | None = None
    methods: tuple[str, ...] = ()


def _accepted(operation: str, data: Json) -> Json:
    if data.get("ResponseCode") != "00":
        raise ResponseError(operation, data)
    return data


class Authentication(Channel):
    def _session_path(self) -> tuple[str, ...]:
        return ("session", self.email, Mode(self.mode).value)

    def _account_path(self) -> tuple[str, ...]:
        return ("account", self.email, Mode(self.mode).value)

    def _discover(self, operation: str) -> dict[str, str]:
        paths = {
            "login": self._session_path(),
            "register": self._account_path(),
            "reset": (*self._account_path(), "password"),
        }
        strong = self.encryption_profile != "legacy"
        query: Json = {}
        if strong:
            query["EncryptionProfile"] = PASSWORD_ENCRYPTION_PROFILE
            if operation == "register":
                query["ApiKey"] = self.api_key or "0"
        identity = self._identity()
        data = self._call("Discovery", "GET", *paths[operation], auth=False, query=query)
        if self._identity() != identity:
            raise SessionError("Client configuration changed during discovery")
        if strong:
            return validate_discovery(data)
        if operation == "reset":
            return {}
        if not isinstance(data.get("Challenge"), str):
            raise ValueError("Missing legacy challenge")
        return {"Challenge": data["Challenge"]}

    def _protect(self, discovery: dict[str, str], password: str) -> Json:
        challenge = discovery["Challenge"]
        if self.encryption_profile != "legacy":
            return {
                "ChResp": challenge,
                "EncryptionProfile": discovery["EncryptionProfile"],
                "KeyId": discovery["KeyId"],
                "Encrypted": encrypt_password(discovery, password),
            }
        from .password_profile import encrypt_legacy

        return {"ChResp": challenge, "Encrypted": encrypt_legacy(self.public_key, challenge, password)}

    def _password_request(self, operation: str, password: str) -> Json:
        return self._protect(self._discover(operation), password)

    def register(self) -> Json:
        self._clear_authentication()
        body = {
            "ApiKey": self.api_key or "0",
            "Company": self.company,
            "Name": self.name,
            "Phone": self.phone,
            **self._password_request("register", self.password),
        }
        data = _accepted("Register", self._call("Register", "PUT", *self._account_path(), body=body, auth=False))
        tenant = data.get("ApiKey")
        if not isinstance(tenant, str) or not tenant or tenant == "0" or self.api_key not in (None, "0", tenant):
            raise ValueError("Invalid registration tenant")
        self.api_key = tenant
        return data

    def init_password_reset(self) -> None:
        self._reset_discovery = None
        discovery = self._discover("reset")
        self._reset_discovery = (self._identity(), discovery)

    def reset_password(self, code: str, new_password: str) -> Json:
        verified_code(code)
        pending, self._reset_discovery = self._reset_discovery, None
        if not pending or pending[0] != self._identity():
            raise ValueError("Start password reset for the current client configuration")
        body = self._protect(pending[1] or self._discover("login"), new_password)
        result = _accepted(
            "PasswordReset",
            self._call(
                "PasswordReset", "POST", *self._account_path(), "password", auth=False, body={**body, "Code": code}
            ),
        )
        self._clear_authentication()
        return result

    def _apply_login(self, data: Json) -> AuthState:
        _accepted("Login", data)
        tenant = data.get("ApiKey") or self.api_key
        if tenant is not None and not isinstance(tenant, str):
            raise SessionError("Invalid login tenant")
        if tenant and self.api_key not in (tenant, None, "0"):
            raise SessionError("Login tenant mismatch")
        if tenant:
            self.api_key = tenant
        self._bound = self._identity()
        self._access_token = data.get("AccessToken")
        self._session = data.get("Session")
        self._challenge_name = data.get("ChallengeName")
        token = data.get("IdToken")
        if isinstance(token, str) and token and tenant and tenant != "0":
            if data.get("ExpiresIn") is not None:
                lifetime = data["ExpiresIn"]
                try:
                    seconds = float(lifetime)
                except (TypeError, ValueError, OverflowError):
                    seconds = 0
                if isinstance(lifetime, bool) or not math.isfinite(seconds) or seconds <= 0:
                    self._clear_authentication()
                    raise SessionError("Invalid session lifetime")
                self._expires = time.time() + seconds
            self._id_token = token
            self._session = self._challenge_name = None
            self._methods = ()
            return AuthState("authenticated", data)
        text = str(data.get("ResponseText", "")).lower()
        if "verify phone" in text:
            return AuthState("needs_phone_verification", data)
        if self._access_token and ("verify email" in text or not self._session):
            return AuthState("needs_email_verification", data)
        if self._session and self._challenge_name == "SELECT_MFA_TYPE":
            self._methods = tuple(k for k, v in _FACTORS.items() if v in (data.get("MfaOptions") or []))
            if not self._methods:
                raise SessionError("No supported MFA method offered")
            return AuthState("needs_mfa_selection", data, methods=self._methods)
        if self._session and self._challenge_name in (None, *_FACTORS.values()):
            totp = self._challenge_name == "SOFTWARE_TOKEN_MFA" or "authenticator code" in text
            return AuthState("needs_mfa", data, method="totp" if totp else "sms")
        raise SessionError("Incomplete or unsupported login challenge")

    def login(self, *, interactive: bool | None = None) -> AuthState:
        """Start a new session. Data login is always non-interactive."""
        if interactive and self.mode != Mode.ADMIN:
            raise ValueError("Interactive login is only available in Admin mode")
        self._clear_authentication()
        result = self._call(
            "Login", "POST", *self._session_path(), auth=False, body=self._password_request("login", self.password)
        )
        state = self._apply_login(result)
        if self.mode == Mode.ADMIN and interactive is not False:
            return self._prompt(state)
        return state

    def ensure_data_session(self) -> None:
        """Sign in only when needed, before a batch. Never replay a file operation."""
        self._require_data()
        self._check_binding()
        if self.is_authenticated():
            return
        if self._bound is not None and not self._id_token:
            raise SessionError("Sign-in requires human attention. Complete the pending step first.")
        state = self.login(interactive=False)
        if state.status != "authenticated":
            raise SessionError(f"Data sign-in needs human attention ({state.status})")
        if not self.is_authenticated():
            raise SessionError("Data session expires too soon")

    def _input(self, message: str) -> str:
        self._require_admin()
        return (self.interaction_handler or TerminalInteractionHandler()).prompt_for_input(message)

    def _prompt(self, state: AuthState) -> AuthState:
        errors = 0
        for _ in range(8 + self.max_code_retries):
            try:
                if state.status == "authenticated":
                    return state
                if state.status == "needs_mfa_selection":
                    state = self.select_mfa(self._input("Choose " + "/".join(state.methods) + ": "))
                elif state.status == "needs_mfa":
                    state = self.submit_mfa_code(self._input(f"Enter {state.method} code: "))
                else:
                    if state.status == "needs_phone_verification":
                        self.verify_phone(self._input("Phone verification code: "))
                    else:
                        self.verify_email(self._input("Email verification code: "))
                    state = self.login(interactive=False)
            except ApiError as exc:
                try:
                    error = exc.response.json()
                except ValueError:
                    raise exc from None
                if (
                    errors >= self.max_code_retries
                    or not isinstance(error, dict)
                    or not is_retryable_verification_error(str(error.get("ResponseText", "")))
                ):
                    raise
                errors += 1
        raise SessionError("Sign-in did not finish")

    def select_mfa(self, method: str) -> AuthState:
        name = factor_name(method)
        if (
            not self._session
            or self._challenge_name != "SELECT_MFA_TYPE"
            or name not in {_FACTORS[m] for m in self._methods}
        ):
            raise ValueError("MFA method was not offered")
        return self._apply_login(
            self._call(
                "SelectMFA",
                "PUT",
                *self._session_path(),
                "selectmfa",
                auth=False,
                body={"MfaType": name, "Session": self._session},
            )
        )

    def submit_mfa_code(self, code: str, *, setup_totp: bool = False) -> AuthState:
        if not self._session or self._challenge_name == "SELECT_MFA_TYPE":
            raise SessionError("A pending MFA challenge is required")
        body: Json = {"Code": verified_code(code), "Session": self._session}
        if self._challenge_name:
            body["ChallengeName"] = self._challenge_name
        if setup_totp:
            self._require_admin()
            body["SetupTOTP"] = True
        return self._apply_login(self._call("LoginMFA", "PUT", *self._session_path(), "mfacode", body=body, auth=False))

    def login_mfa(self, code: str | None = None) -> AuthState:
        return self.submit_mfa_code(self._input("Login code: ") if code is None else code)

    def verify_totp(self, access_token: str, code: str) -> Json:
        self._require_admin()
        return _accepted(
            "VerifyTOTP",
            self._call(
                "VerifyTOTP",
                "PUT",
                *self._session_path(),
                "verifytotp",
                body={"AccessToken": access_token, "Code": verified_code(code)},
                auth=False,
            ),
        )

    def verify_email(self, code: str | None = None) -> Json:
        if not self._access_token:
            raise SessionError("Email verification requires a pending login")
        value = self._input("Email verification code: ") if code is None else code
        return _accepted(
            "VerifyEmail",
            self._call(
                "VerifyEmail",
                "POST",
                *self._account_path(),
                auth=False,
                body={"AccessToken": self._access_token, "Code": verified_code(value)},
            ),
        )

    def verify_phone(self, code: str | None = None) -> Json:
        value = self._input("Phone verification code: ") if code is None else code
        return _accepted(
            "VerifyPhone",
            self._call(
                "VerifyPhone",
                "POST",
                *self._account_path(),
                self.phone,
                auth=False,
                body={"Code": verified_code(value)},
            ),
        )

    def logout(self) -> Json:
        """Always forget local tokens, including on an uncertain remote outcome."""
        try:
            return self._call("Logout", "DELETE", *self._session_path(), allow_expired=True)
        finally:
            self._clear_authentication()
