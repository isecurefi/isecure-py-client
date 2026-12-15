"""Public workflows with synthetic responses at the HTTP boundary."""

# ruff: noqa: S101
import json
from typing import Any, TypedDict
from unittest.mock import patch

import pytest
import requests

from isecure_client import PASSWORD_ENCRYPTION_PROFILE, ISECureClient, SessionError

BASE = "https://example.invalid/v2"
OK = {"ResponseCode": "00", "ResponseText": "OK"}
AUTH = dict(OK, IdToken="private-id", AccessToken="private-access", ApiKey="private-key", ExpiresIn="3600")


def response(body: Any = OK, status: int = 200) -> requests.Response:
    r = requests.Response()
    r.status_code = status
    r._content = json.dumps(body).encode()
    return r


@pytest.fixture
def sdk() -> ISECureClient:
    return ISECureClient(
        company="Test",
        name="A",
        password="private-password",
        email="a+b@example.invalid",
        mode="admin",
        phone="+358000000000",
        public_key="unused",
        base_url=BASE,
        bank="simulator",
        api_key="private-key",
    )


@pytest.fixture
def signed(sdk: ISECureClient) -> ISECureClient:
    with patch.object(sdk, "_password_request", return_value={}), patch("requests.post", return_value=response(AUTH)):
        assert sdk.login(interactive=False).status == "authenticated"
    return sdk


@pytest.fixture
def data_client(sdk: ISECureClient) -> ISECureClient:
    sdk.update_props(mode="data")
    with patch.object(sdk, "_password_request", return_value={}), patch("requests.post", return_value=response(AUTH)):
        sdk.ensure_data_session()
    return sdk


def test_secure_defaults(sdk: ISECureClient) -> None:
    assert sdk.encryption_profile == PASSWORD_ENCRYPTION_PROFILE
    assert "private" not in repr(sdk)
    with patch("requests.get", return_value=response({"Challenge": "legacy"})) as get, patch("requests.post") as post:
        with pytest.raises(ValueError):
            sdk.login(interactive=False)
        get.assert_called_once()
        post.assert_not_called()


def test_job_and_expiry(data_client: ISECureClient) -> None:
    assert data_client.is_authenticated() and data_client.session_expires_at
    with patch("time.time", return_value=data_client.session_expires_at + 1), patch("requests.get") as get:
        assert data_client.is_session_expired()
        with pytest.raises(RuntimeError):
            data_client.list_files()
        get.assert_not_called()
        with patch("requests.delete", return_value=response()):
            data_client.logout()
    assert not data_client.is_authenticated()


def test_credentials_never_printed(signed: ISECureClient, caplog: pytest.LogCaptureFixture) -> None:
    assert "private" not in repr(signed)
    with patch(
        "requests.get", return_value=response({"ResponseCode": "01", "ResponseText": "private-details"}, 403)
    ) as get:
        with pytest.raises(requests.HTTPError) as err:
            signed.list_accounts()
    assert "private" not in caplog.text + str(err.value)
    assert err.value.response.status_code == 403
    assert get.call_args.kwargs["allow_redirects"] is False


def test_noninteractive_mfa(sdk: ISECureClient) -> None:
    challenge = dict(OK, Session="private-session", ChallengeName="SELECT_MFA_TYPE", MfaOptions=["SOFTWARE_TOKEN_MFA"])
    with (
        patch("builtins.input", side_effect=AssertionError),
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(challenge)),
    ):
        state = sdk.login(interactive=False)
        assert state.status == "needs_mfa_selection" and state.methods == ("totp",)
        assert "private" not in repr(state)
        with pytest.raises(ValueError):
            sdk.select_mfa("sms")
        with patch(
            "requests.put",
            side_effect=[response(dict(OK, Session="next", ChallengeName="SOFTWARE_TOKEN_MFA")), response(AUTH)],
        ) as put:
            assert sdk.select_mfa("totp").status == "needs_mfa"
            assert sdk.submit_mfa_code("001234").status == "authenticated"
            assert json.loads(put.call_args.kwargs["data"]) == {
                "Code": "001234",
                "Session": "next",
                "ChallengeName": "SOFTWARE_TOKEN_MFA",
            }


def test_pgp_policy(signed: ISECureClient) -> None:
    with patch("requests.put", return_value=response()) as put:
        signed.configure_bank_pgp_policy(
            "simulator",
            2,
            expected_revision=0,
            required_signer_fingerprints=["A" * 40],
            confirm_policy_initialization=True,
        )
        assert put.call_args.kwargs["url"] == BASE + "/pgp/policy/banks/simulator"
        assert json.loads(put.call_args.kwargs["data"]) == {
            "RequiredSignatureCount": 2,
            "ExpectedRevision": 0,
            "RequiredSignerFingerprints": ["A" * 40],
            "ConfirmPolicyInitialization": True,
        }


def test_audit_cursor(signed: ISECureClient) -> None:
    with patch(
        "requests.get", side_effect=[response(dict(OK, NextToken="a+b/=")), response(dict(OK, Events=[{"event": 1}]))]
    ) as get:
        assert list(signed.iter_audit_events(account="a@example.invalid")) == [{"event": 1}]
        assert "NextToken=a%2Bb%2F%3D" in get.call_args.kwargs["url"]


def test_data_never_prompts_or_administers(sdk: ISECureClient) -> None:
    sdk.update_props(mode="data")
    with (
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(dict(OK, Session="pending", ChallengeName="SMS_MFA"))) as post,
        patch("requests.put") as put,
        patch("getpass.getpass", side_effect=AssertionError),
    ):
        assert sdk.login().status == "needs_mfa"
        with pytest.raises(ValueError):
            sdk.login(interactive=True)
        for action in (
            sdk.login_mfa,
            sdk.request_action_mfa,
            lambda: sdk.enroll_cert("test", "id", "code"),
            lambda: sdk.upload_pgp_key("key", "authorize"),
            lambda: sdk.configure_bank_pgp_policy("simulator", 1, expected_revision=0),
        ):
            with pytest.raises(RuntimeError):
                action()
        post.assert_called_once()
        put.assert_not_called()


def test_authentication_context_is_bound(signed: ISECureClient) -> None:
    with patch("requests.get") as get:
        signed.update_props(bank="another")
        assert signed.is_authenticated()
        signed.update_props(mode="data")
        assert not signed.is_authenticated()
        with pytest.raises(RuntimeError):
            signed.list_files()
        get.assert_not_called()


def test_reject_mutated_endpoint(signed: ISECureClient) -> None:
    signed.base_url = "https://other.invalid"
    with patch("requests.get") as get, pytest.raises(RuntimeError):
        signed.list_accounts()
    get.assert_not_called()


def test_logout_network_failure(signed: ISECureClient) -> None:
    with patch("requests.delete", side_effect=requests.Timeout("private-body")) as delete:
        with pytest.raises(requests.Timeout) as exc:
            signed.logout()
        assert "private" not in str(exc.value)
        assert not signed.is_authenticated()
        delete.assert_called_once()


def test_login_rejects_mismatched_tenant(sdk: ISECureClient) -> None:
    with (
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(dict(AUTH, ApiKey="other"))),
    ):
        with pytest.raises(RuntimeError):
            sdk.login(interactive=False)
        assert not sdk.is_authenticated()


def test_pgp_omit_clear_and_invalid(signed: ISECureClient) -> None:
    with patch("requests.put", return_value=response()) as put:
        signed.configure_bank_pgp_policy("simulator", 1, expected_revision=1)
        assert "RequiredSignerFingerprints" not in json.loads(put.call_args.kwargs["data"])
        signed.configure_bank_pgp_policy("simulator", 1, expected_revision=2, required_signer_fingerprints=[])
        assert json.loads(put.call_args.kwargs["data"])["RequiredSignerFingerprints"] == []
        for keys in (["bad"], ["a" * 40, "A" * 40], ["a" * 40, "b" * 40], ""):
            with pytest.raises(ValueError):
                signed.configure_bank_pgp_policy("simulator", 1, expected_revision=3, required_signer_fingerprints=keys)
        for count in (True, 0, 65):
            with pytest.raises(ValueError):
                signed.configure_bank_pgp_policy("simulator", count, expected_revision=3)
        assert put.call_count == 2


def test_audit_cycle(signed: ISECureClient) -> None:
    with patch("requests.get", return_value=response(dict(OK, Events=[], NextToken="same"))) as get:
        with pytest.raises(ValueError, match="cursor"):
            list(signed.iter_audit_events(limit=1))
        assert get.call_count == 2


def test_file_filters_and_bytes(data_client: ISECureClient) -> None:
    with patch("requests.get", return_value=response()) as get:
        assert data_client.list_files("A & B+", "ALL")["data"] == OK
        assert get.call_args.kwargs["url"] == BASE + "/files/simulator?FileType=A+%26+B%2B&Status=ALL"
    with patch("requests.put", return_value=response()) as put:
        data_client.upload_file_bytes(b"\x00\xff\r\n", "name", "type", "signed")
        assert json.loads(put.call_args.kwargs["data"]) == {
            "FileName": "name",
            "FileType": "type",
            "FileContents": "AP8NCg==",
            "Signature": "signed",
        }
    with patch("requests.delete", return_value=response()) as delete:
        data_client.delete_file("TI file", "r/1")
        assert delete.call_args.kwargs["url"] == BASE + "/files/simulator/TI%20file/r%2F1"


def test_action_confirmation(signed: ISECureClient) -> None:
    with patch("requests.delete", return_value=response()) as delete:
        with pytest.raises(ValueError):
            signed.delete_account("a", confirm="b", method="totp", code="123456")
        with pytest.raises(ValueError):
            signed.retire_cert(method="sms", code="１２３４５６")
        delete.assert_not_called()
        signed.retire_cert(method="totp", code="012345", account="a+b@example.invalid")
        assert delete.call_args.kwargs["url"].endswith("/certs/simulator?Account=a%2Bb%40example.invalid")
        assert json.loads(delete.call_args.kwargs["data"]) == {
            "AccessToken": "private-access",
            "Code": "012345",
            "MfaType": "SOFTWARE_TOKEN_MFA",
        }
        signed.delete_account("a+b@example.invalid", confirm="a+b@example.invalid", method="sms", code="001122")
        assert json.loads(delete.call_args.kwargs["data"])["ConfirmSoftDelete"] == "a+b@example.invalid"
        assert delete.call_args.kwargs["url"].endswith("/account/a%2Bb%40example.invalid")
    with patch("requests.post", return_value=response()) as post:
        signed.request_action_mfa()
        assert json.loads(post.call_args.kwargs["data"]) == {"AccessToken": "private-access", "MfaType": "SMS_MFA"}
        signed.lock_pgp_policy(method="totp", code="000001", expected_revision=1)
        assert json.loads(post.call_args.kwargs["data"])["ExpectedRevision"] == 1


def test_totp_setup(sdk: ISECureClient) -> None:
    challenge = dict(OK, Session="pending", ChallengeName="SMS_MFA")
    with (
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(challenge)),
    ):
        sdk.login(interactive=False)
    with patch(
        "requests.put",
        side_effect=[response(dict(AUTH, SecretCode="private-setup", OtpauthUri="private-uri")), response()],
    ) as put:
        result = sdk.submit_mfa_code("001234", setup_totp=True)
        assert result.status == "authenticated" and "private" not in repr(result)
        assert json.loads(put.call_args.kwargs["data"])["SetupTOTP"] is True
        sdk.verify_totp(result.response["AccessToken"], "000001")
        assert put.call_args.kwargs["url"].endswith("/admin/verifytotp")
        assert json.loads(put.call_args.kwargs["data"]) == {"AccessToken": "private-access", "Code": "000001"}


def test_cert_requests(signed: ISECureClient) -> None:
    with patch("requests.put", return_value=response()) as put:
        with pytest.raises(ValueError):
            signed.import_cert(
                company="Example",
                ws_user_id="001",
                certificate="cert",
                private_key="key",
                enc_private_key="missing-cert",
            )
        signed.import_cert(
            company="Example",
            ws_user_id="001",
            certificate="cert",
            private_key="key",
            enc_private_key="enckey",
            enc_certificate="enccert",
        )
        assert json.loads(put.call_args.kwargs["data"]) == {
            "Company": "Example",
            "WsUserId": "001",
            "Certificate": "cert",
            "PrivateKey": "key",
            "EncPrivatekey": "enckey",
            "EncCertificate": "enccert",
        }
        signed.share_certs("f+1@example.invalid")
        assert put.call_args.kwargs["url"] == BASE + "/certs/shared/f%2B1%40example.invalid"
    with patch("requests.delete", return_value=response()) as delete:
        signed.unshare_certs("f+1@example.invalid")
        assert delete.call_args.kwargs["url"] == BASE + "/certs/shared/f%2B1%40example.invalid"
        signed.block_bank_pgp_policy("simulator", expected_revision=3)
        assert json.loads(delete.call_args.kwargs["data"]) == {"ExpectedRevision": 3}
        signed.delete_pgp_key("f" * 40, expected_revision=4)
        assert json.loads(delete.call_args.kwargs["data"]) == {"ExpectedRevision": 4, "Fingerprint": "f" * 40}
        signed.delete_key("short-id")
        assert json.loads(delete.call_args.kwargs["data"]) == {"PgpKeyId": "short-id"}
    with patch("requests.post", return_value=response()) as post:
        signed.config_certs("disabled")
        assert json.loads(post.call_args.kwargs["data"]) == {"Export": "disabled"}
        signed.enroll_cert("Example", "0001", "activation")
        assert json.loads(post.call_args.kwargs["data"]) == {
            "Company": "Example",
            "WsUserId": "0001",
            "Code": "activation",
        }
        signed.read_workspace_authority("a" * 42 + "A")
        assert post.call_args.kwargs["url"] == BASE + "/desktop/workspace-authority"


def test_provider_concurrency_and_scope(signed: ISECureClient) -> None:
    from isecure_client import ABSENT_PROVIDER_VERSION, create_provider_enrollment

    change = "11111111-2222-4333-a444-555555555555"
    values = {"Environment": "stage", "CompanyUuid": "org", "UserApiKey": "user", "VendorApiKey": "vendor"}
    mobile = {
        "Environment": "production",
        "ClientId": "id",
        "ClientSecret": "secret",
        "LedgerTimezone": "UTC",
        "LedgerCutoff": "00:00",
    }
    with patch("requests.put", return_value=response()) as put:
        for bad in (mobile, {**mobile, "LedgerScope": "AllAccessible", "LedgerId": "1"}, values):
            with pytest.raises(ValueError):
                signed.update_provider_connection(
                    "mobilepay", bad, expected_version=ABSENT_PROVIDER_VERSION, idempotency_key=change
                )
        with pytest.raises(ValueError):
            signed.update_provider_connection("maventa", values, expected_version="wrong", idempotency_key=change)
        put.assert_not_called()
        signed.update_provider_connection(
            "maventa", values, expected_version=ABSENT_PROVIDER_VERSION, idempotency_key=change
        )
        req = put.call_args.kwargs
        assert req["headers"]["If-Match"] == '"' + ABSENT_PROVIDER_VERSION + '"'
        assert req["headers"]["Idempotency-Key"] == change and json.loads(req["data"]) == values
        assert req["url"] == BASE + "/providers/maventa/connection"
        signed.update_provider_connection(
            "mobilepay",
            dict(mobile, LedgerId="a", RecipientHandle="b"),
            expected_version=ABSENT_PROVIDER_VERSION,
            idempotency_key=change,
        )
        assert "LedgerScope" not in json.loads(put.call_args.kwargs["data"])
    with patch("requests.delete", return_value=response()) as delete:
        signed.disable_provider_connection("mobilepay", expected_version=change, idempotency_key=change)
        assert "data" not in delete.call_args.kwargs
    body = create_provider_enrollment(
        "maventa", values, company="Example", expected_version=ABSENT_PROVIDER_VERSION, idempotency_key=change
    )
    assert body["WsUserId"] == "org" and "CompanyUuid" not in json.loads(body["Code"])


def test_holvi(signed: ISECureClient) -> None:
    with patch("requests.put", return_value=response(dict(OK, AuthorizationUrl="http://example.invalid"))) as put:
        with pytest.raises(ValueError):
            signed.start_holvi_authorization(expected_version="absent")
        signed.enroll_holvi_connection("demo", expected_version="0" * 32)
        assert put.call_args.kwargs["headers"]["If-Match"] == '"' + "0" * 32 + '"'
        assert json.loads(put.call_args.kwargs["data"]) == {"SftpUser": "demo"}
    with patch("requests.delete", return_value=response()) as delete:
        signed.disable_holvi_connection(expected_version="0" * 32)
        assert delete.call_args.kwargs["url"] == BASE + "/providers/holvi/connection"


def test_data_job_refresh_is_explicit(sdk: ISECureClient) -> None:
    sdk.update_props(mode="data")
    with (
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(AUTH)) as post,
        patch("requests.put") as upload,
    ):
        sdk.ensure_data_session()
        sdk.ensure_data_session()
        post.assert_called_once()
        with patch("time.time", return_value=(sdk.session_expires_at or 0) + 1):
            sdk.ensure_data_session()
            assert sdk.is_authenticated()
        assert post.call_count == 2
        upload.assert_not_called()


def test_job_pauses_for_human(sdk: ISECureClient) -> None:
    with pytest.raises(SessionError):
        sdk.ensure_data_session()
    sdk.update_props(mode="data")
    with (
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(dict(OK, Session="pending", ChallengeName="SMS_MFA"))) as post,
    ):
        with pytest.raises(SessionError, match="needs_mfa"):
            sdk.ensure_data_session()
        with pytest.raises(SessionError):
            sdk.ensure_data_session()
        post.assert_called_once()


def test_disallowed_profile_and_context(sdk: ISECureClient) -> None:
    with pytest.raises(ValueError):
        sdk.update_props(base_url="http://example.invalid")
    with pytest.raises(ValueError):
        sdk.update_props(encryption_profile="unsupported")
    assert sdk.base_url == BASE and sdk.encryption_profile == PASSWORD_ENCRYPTION_PROFILE


def test_signature_list_is_explicit(data_client: ISECureClient) -> None:
    with patch("requests.put", return_value=response()) as put:
        data_client.upload_file_bytes(b"payload", "name", "type", ["first", "second"])
        assert json.loads(put.call_args.kwargs["data"])["Signature"] == "first\nsecond"
        with pytest.raises(ValueError):
            data_client.upload_file_bytes(b"payload", "name", "type", [])
        put.assert_called_once()


def test_admin_cannot_run_data_job(signed: ISECureClient) -> None:
    with patch("requests.sessions.Session.request") as network:
        for action in (
            signed.ensure_data_session,
            signed.list_files,
            lambda: signed.upload_file_bytes(b"bytes", "name", "type"),
            lambda: signed.download_file_bytes("type", "ref"),
            lambda: signed.delete_file("type", "ref"),
        ):
            with pytest.raises(SessionError, match="Data client"):
                action()
        network.assert_not_called()


def test_authenticated_data_cannot_administer(data_client: ISECureClient) -> None:
    with patch("requests.sessions.Session.request") as network:
        for action in (
            data_client.request_action_mfa,
            lambda: data_client.retire_cert(method="sms", code="123456"),
            lambda: data_client.enroll_cert("test", "id", "code"),
            lambda: data_client.share_certs("peer@example.invalid"),
            lambda: data_client.upload_pgp_key("armored", "authorize"),
            lambda: data_client.configure_bank_pgp_policy("simulator", 1, expected_revision=0),
            lambda: data_client.get_provider_connection("mobilepay"),
            lambda: data_client.start_holvi_authorization(expected_version="absent"),
            lambda: data_client.read_workspace_authority("a" * 42 + "A"),
        ):
            with pytest.raises(SessionError, match="Admin client"):
                action()
        network.assert_not_called()


@pytest.mark.parametrize("seconds", [False, {}, -1, "NaN", "inf", "private-value"])
def test_invalid_expiry_clears_state(sdk: ISECureClient, seconds: Any) -> None:
    with (
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(dict(AUTH, ExpiresIn=seconds))),
        pytest.raises(SessionError, match="Invalid session lifetime") as err,
    ):
        sdk.login(interactive=False)
    assert "private" not in str(err.value)
    assert not sdk.is_authenticated()


def test_audit_cannot_mix_accounts(signed: ISECureClient) -> None:
    with patch("requests.get", return_value=response(dict(OK, Events=[{"a": 1}, {"a": 2}]))):
        events = signed.iter_audit_events()
        assert next(events) == {"a": 1}
        signed.update_props(email="other@example.invalid")
        with pytest.raises(SessionError):
            next(events)


def test_manual_admin_selection_and_verification(sdk: ISECureClient) -> None:
    challenge = dict(OK, Session="first", ChallengeName="SELECT_MFA_TYPE", MfaOptions=["SMS_MFA", "SOFTWARE_TOKEN_MFA"])
    with (
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(challenge)),
        patch("getpass.getpass", side_effect=["sms", "000456"]) as prompts,
        patch(
            "requests.put", side_effect=[response(dict(OK, Session="second", ChallengeName="SMS_MFA")), response(AUTH)]
        ) as put,
    ):
        assert sdk.login().status == "authenticated"
        assert prompts.call_count == 2
        assert json.loads(put.call_args_list[0].kwargs["data"]) == {"MfaType": "SMS_MFA", "Session": "first"}
        assert json.loads(put.call_args_list[1].kwargs["data"])["Code"] == "000456"


def test_registration_and_reset_are_separate_from_login(sdk: ISECureClient) -> None:
    sdk.update_props(api_key=None)
    with (
        patch.object(sdk, "_password_request", return_value={"Encrypted": "ciphertext"}),
        patch("requests.put", return_value=response(dict(OK, ApiKey="new-tenant"))) as put,
    ):
        sdk.register()
        assert sdk.api_key == "new-tenant" and not sdk.is_authenticated()
        assert json.loads(put.call_args.kwargs["data"])["ApiKey"] == "0"
        assert sdk.password not in put.call_args.kwargs["data"]
    with (
        patch.object(sdk, "_discover", return_value={"Challenge": "reset-only"}) as discovery,
        patch.object(sdk, "_protect", return_value={"Encrypted": "new-ciphertext"}) as protect,
        patch("requests.post", return_value=response()) as post,
    ):
        sdk.init_password_reset()
        sdk.reset_password("000001", "new-secret")
        discovery.assert_called_once_with("reset")
        protect.assert_called_once_with({"Challenge": "reset-only"}, "new-secret")
        assert json.loads(post.call_args.kwargs["data"]) == {"Encrypted": "new-ciphertext", "Code": "000001"}
        with pytest.raises(ValueError, match="Start password reset"):
            sdk.reset_password("000001", "new-secret")
        post.assert_called_once()


def test_timeout_never_replays_upload(data_client: ISECureClient) -> None:
    with patch("requests.put", side_effect=requests.Timeout("sensitive")) as put:
        with pytest.raises(requests.Timeout, match="Check the outcome") as err:
            data_client.upload_file_bytes(b"sensitive", "file", "type", "signature")
        put.assert_called_once()
        assert "sensitive" not in str(err.value)


def test_processing_requires_production_data(data_client: ISECureClient) -> None:
    with patch("isecure_client.client.ProcessingClient") as processing:
        with pytest.raises(SessionError):
            data_client.processing()
        processing.assert_not_called()


def test_processing_rejects_admin(signed: ISECureClient) -> None:
    with patch("isecure_client.client.ProcessingClient") as processing:
        with pytest.raises((SessionError, ValueError)):
            signed.processing()
        processing.assert_not_called()


def test_processing_uses_current_data_identity(sdk: ISECureClient) -> None:
    sdk.update_props(mode="data", base_url="https://ws-api.isecure.fi/v2")
    with (
        patch.object(sdk, "_password_request", return_value={}),
        patch("requests.post", return_value=response(AUTH)),
        patch("isecure_client.client.ProcessingClient") as processing,
    ):
        assert sdk.processing() is processing.return_value
        processing.assert_called_once_with(api_key="private-key", id_token="private-id")


class InvoiceOrder(TypedDict):
    recipient: str
    company_uuid: str
    xml: bytes


INVOICE = "123e4567-e89b-42d3-a456-426614174000"
ORDER: InvoiceOrder = {
    "recipient": "0216:003712345678",
    "company_uuid": "123e4567-e89b-12d3-a456-426614174999",
    "xml": b"<Invoice/>",
}


def test_maventa_invoice_lifecycle(data_client: ISECureClient) -> None:
    data_client.bank = "maventa"
    with patch("requests.put", return_value=response(dict(OK, InvoiceId=INVOICE, Status="PENDING"))) as send:
        assert data_client.send_maventa_invoice(INVOICE, **ORDER) == "PENDING"
        assert send.call_count == 1
        assert send.call_args.kwargs["url"] == BASE + "/files/maventa"
        assert json.loads(send.call_args.kwargs["data"])["Content"] == "PEludm9pY2UvPg=="
        with patch("requests.get", return_value=response(dict(OK, InvoiceId=INVOICE, Status="DELIVERED"))) as lookup:
            assert data_client.maventa_invoice_status(INVOICE) == "DELIVERED"
            assert lookup.call_args.kwargs["url"].endswith("/files/maventa/MAVENTA_SENT_STATUS_V1/" + INVOICE)
        assert send.call_count == 1


def test_maventa_lost_response_and_mismatch(data_client: ISECureClient) -> None:
    data_client.bank = "maventa"
    with patch("requests.put", side_effect=requests.Timeout) as send:
        with pytest.raises(requests.Timeout):
            data_client.send_maventa_invoice(INVOICE, **ORDER)
        assert send.call_count == 1
    for identity, status in [(INVOICE, "OK"), ("other", "DELIVERED")]:
        with (
            patch("requests.get", return_value=response(dict(OK, InvoiceId=identity, Status=status))),
            pytest.raises(ValueError),
        ):
            data_client.maventa_invoice_status(INVOICE)


def test_maventa_reject_unsafe_input(data_client: ISECureClient) -> None:
    with patch("requests.put") as send:
        with pytest.raises(ValueError):
            data_client.send_maventa_invoice(INVOICE, **ORDER)
        data_client.bank = "maventa"
        invalid: list[InvoiceOrder] = [
            {**ORDER, "recipient": "test@example.invalid"},
            {**ORDER, "xml": b"<" * 2097153},
            {**ORDER, "company_uuid": "invalid"},
        ]
        for order in invalid:
            with pytest.raises(ValueError):
                data_client.send_maventa_invoice(INVOICE, **order)
        send.assert_not_called()
