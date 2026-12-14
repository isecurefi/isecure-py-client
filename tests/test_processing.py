"""Production wire contract tested without any network connections."""

# ruff: noqa: S101
import json
import time
from hashlib import sha256
from io import BytesIO
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import pytest
import requests
from urllib3 import HTTPResponse

from isecure_client import ProcessingClient, ProcessingError
from isecure_client.processing import AUDIENCE, ORIGIN

PID, OID, RID, FINAL, ARTIFACT = [str(uuid4()) for _ in range(5)]
PROFILE = {
    "payment_export_profile_id": PID,
    "state": "active",
    "profile_revision": "3",
    "capability": {"connected_account_id": str(uuid4())},
}
PAYLOAD = b'<?xml version="1.0"?><Document/>\r\n'
SESSION = {
    "schemaVersion": 1,
    "tokenType": "Processing",
    "processingSession": "X" * 43,
    "expiresAtEpochSeconds": int(time.time()) + 600,
    "audience": AUDIENCE,
}


def response(body: Any, status: int = 200) -> requests.Response:
    r = requests.Response()
    r.status_code = status
    if isinstance(body, bytes):
        payload = body
        r.headers.update(
            {
                "Content-Type": "application/xml",
                "Cache-Control": "no-store",
                "Content-Length": str(len(body)),
                "ISECure-Artifact-Id": ARTIFACT,
                "ISECure-Artifact-Sha256": "sha256:" + sha256(body).hexdigest(),
            }
        )
    else:
        payload = json.dumps(body).encode()
        r.headers["Content-Type"] = "application/json"
    r.raw = HTTPResponse(body=BytesIO(payload), preload_content=False)
    return r


def open_session() -> ProcessingClient:
    return ProcessingClient(api_key="synthetic-key", id_token="synthetic-identity")


def mutation() -> dict[str, Any]:
    return {"payment_order_reference": {"resource_id": OID}, "resource_version": "2", "revision_id": RID}


def test_payment_generation() -> None:
    with patch(
        "requests.request",
        side_effect=[
            response(SESSION),
            response({"payment_export_profile": PROFILE}),
            response(mutation()),
            response({"validation": {"outcome": "valid"}}),
            response({"mutation": dict(mutation(), revision_id=FINAL, workflow_state="finalized")}),
            response(PAYLOAD),
        ],
    ) as send:
        client = open_session()
        doc = client.prepare_file(client.get_profile(PID), {"transfers": [{}]}, idempotency_key="run")
        assert doc.content == PAYLOAD and doc.order_id == OID and doc.profile_id == PID and doc.artifact_id == ARTIFACT
        login, read, create, validate, final, generate = send.call_args_list
        assert (
            login.args == ("POST", ORIGIN + "/session")
            and login.kwargs["headers"]["Authorization"] == "synthetic-identity"
        )
        assert read.kwargs["headers"]["ISECure-Contract-Version"] == "2"
        assert json.loads(create.kwargs["data"])["capability"] == PROFILE["capability"]
        assert create.kwargs["headers"]["Idempotency-Key"] == "run-draft"
        assert json.loads(validate.kwargs["data"])["revision_id"] == RID
        assert final.kwargs["headers"]["If-Match"] == '"2"'
        assert final.kwargs["headers"]["Idempotency-Key"] == "run-final"
        assert json.loads(generate.kwargs["data"]) == {
            "payment_order_id": OID,
            "order_revision_id": FINAL,
            "payment_export_profile_id": PID,
            "profile_revision": "3",
        }
        for call in send.call_args_list[1:]:
            assert call.kwargs["allow_redirects"] is False
            assert call.kwargs["headers"]["Authorization"] == "Processing " + "X" * 43


@pytest.mark.parametrize(
    "change", [{"audience": "test"}, {"expiresAtEpochSeconds": 1}, {"processingSession": ""}, {"schemaVersion": True}]
)
def test_bad_session(change: dict[str, Any]) -> None:
    with patch("requests.request", return_value=response(SESSION | change)), pytest.raises(ProcessingError):
        open_session()


@pytest.mark.parametrize(
    "field", ["Content-Length", "Content-Type", "Cache-Control", "ISECure-Artifact-Id", "ISECure-Artifact-Sha256"]
)
def test_corrupt_file(field: str) -> None:
    data = response(PAYLOAD)
    data.headers[field] = "incorrect"
    with patch("requests.request", side_effect=[response(SESSION), data]), pytest.raises(ProcessingError):
        open_session().generate_file(order_id=OID, order_revision_id=RID, profile_id=PID, profile_revision="3")


def test_validation_failure_never_finalizes() -> None:
    with patch(
        "requests.request",
        side_effect=[response(SESSION), response(mutation()), response({"validation": {"outcome": "invalid"}})],
    ) as send:
        with pytest.raises(ProcessingError, match="validation"):
            open_session().prepare_file(PROFILE, {"transfers": [{}]}, idempotency_key="batch")
        assert send.call_count == 3


@pytest.mark.parametrize(
    "outcome", [requests.Timeout("sensitive"), response({"error": "sensitive"}, 412), response({}, 302)]
)
def test_mutations_never_retry(outcome: Any) -> None:
    with patch("requests.request", side_effect=[response(SESSION), outcome]) as send:
        with pytest.raises(ProcessingError) as error:
            open_session().create_draft({}, idempotency_key="batch")
        assert send.call_count == 2 and "sensitive" not in str(error.value)


def test_profile_substitution_and_secret_refusal() -> None:
    with patch(
        "requests.request", side_effect=[response(SESSION), response({"payment_export_profile": PROFILE})]
    ) as send:
        client = open_session()
        with pytest.raises(ProcessingError):
            client.get_profile(str(uuid4()))
        with pytest.raises(ValueError):
            client.create_draft({"transfers": [{"private_key": "refuse"}]}, idempotency_key="batch")
        assert send.call_count == 2


def test_encrypted_payment_reference_through_injected_session() -> None:
    import base64

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    payload = b"<Document>" + b" " * (9 * 1024 * 1024) + b"</Document>"
    key, nonce = bytes(range(32)), bytes(range(12))
    digest = "sha256:" + sha256(payload).hexdigest()
    context = f"ISECure.payment.v1:{ARTIFACT}:{digest}:{len(payload)}".encode()
    encrypted = AESGCM(key).encrypt(nonce, payload, context)
    reference = {
        "format": "payment-aead-v1",
        "url": (
            "https://isecure-processing-production-payment-exports-000000000000.s3.eu-west-1.amazonaws.com/"
            "payment-delivery/" + "a" * 32 + "?versionId=object1&X-Amz-Expires=180&X-Amz-Algorithm=AWS4-HMAC-SHA256"
            "&X-Amz-SignedHeaders=host&X-Amz-Signature=" + "b" * 64
        ),
        "version": "object1",
        "bytes": len(payload),
        "key": base64.b64encode(key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "expires": int(time.time()) + 120,
    }
    for tamper in [False, True]:
        reply = response(json.dumps(reference).encode())
        reply.headers.update(
            {"Content-Type": "application/vnd.isecure.payment-reference+json", "ISECure-Artifact-Sha256": digest}
        )
        obj = response(encrypted if not tamper else encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
        obj.headers.update({"x-amz-version-id": "object1", "Content-Type": "application/octet-stream"})
        with (
            requests.Session() as session,
            patch.object(session, "request", side_effect=[response(SESSION), reply]) as send,
            patch("requests.Session.get", return_value=obj) as storage,
        ):
            client = ProcessingClient(
                api_key="synthetic-key", id_token="synthetic-identity", http_session=session, reference_delivery=True
            )
            args = dict(order_id=OID, order_revision_id=RID, profile_id=PID, profile_revision="3")
            if tamper:
                with pytest.raises(ProcessingError):
                    client.generate_file(**args)
            else:
                assert client.generate_file(**args).content == payload
            assert send.call_count == 2
            assert "payment-reference" in send.call_args.kwargs["headers"]["Accept"]
            assert "headers" not in storage.call_args.kwargs
            assert not storage.call_args.kwargs["allow_redirects"]
