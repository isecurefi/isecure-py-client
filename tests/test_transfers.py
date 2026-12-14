"""Offline cross-language vectors and grant boundaries."""

# ruff: noqa: S101
import base64
import hashlib
import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from isecure_client import ISECureClient, SessionError
from isecure_client._artifact import MAX, aad, crypt, digest, original
from isecure_client.transfers import LIMITS

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "transfer-v1.json").read_text())["artifactVectors"]
SCOPE = "a" * 64
TID = "b" * 64
ORIGIN = "https://synthetic.s3.eu-west-1.amazonaws.com"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@pytest.mark.parametrize("case", VECTORS, ids=[i["id"] for i in VECTORS])
def test_shared_vectors(case: dict[str, Any]) -> None:
    c = case["context"]
    encoded = bytes.fromhex(case["encoded"])
    nonce = bytes.fromhex(case["nonce"])
    assert aad(c, nonce).hex() == case["aad"]
    a = {
        "Context": c,
        "Format": "s3-aead-v1",
        "Key": b64(bytes.fromhex(case["key"])),
        "Nonce": b64(nonce),
        "EncodedSha256": digest(encoded),
        "CiphertextSha256": case["objectSha256"],
    }
    if c["Purpose"] == "upload":
        assert crypt(a, encoded, upload=True).hex() == case["object"]
    else:
        obj = bytes.fromhex(case["object"])
        assert crypt(a, obj, upload=False).hex() == case["original"]
        with pytest.raises(ValueError):
            crypt({**a, "Context": {**c, "AccountScope": "d" * 64}}, obj, upload=False)


def test_large_object_and_limits() -> None:
    raw = b"x" * MAX
    c = {
        "Environment": "production",
        "AccountScope": SCOPE,
        "TransferId": TID,
        "ArtifactId": "c" * 64,
        "Purpose": "download",
        "Encoding": "identity",
        "OriginalBytes": len(raw),
        "EncodedBytes": len(raw),
        "OriginalSha256": digest(raw),
    }
    nonce = bytes(12)
    obj = b"ISECAED1" + nonce + AESGCM(bytes(32)).encrypt(nonce, raw, aad(c, nonce))
    grant = {
        "Context": c,
        "Nonce": b64(nonce),
        "Key": b64(bytes(32)),
        "Format": "s3-aead-v1",
        "EncodedSha256": digest(raw),
        "CiphertextSha256": digest(obj),
    }
    assert crypt(grant, obj, upload=False) == raw
    with pytest.raises(ValueError):
        aad({**c, "OriginalBytes": MAX + 1, "EncodedBytes": MAX + 1}, nonce)
    with pytest.raises(ValueError):
        original(b"a", "identity", 3, digest(raw))


def response(body: dict[str, Any]) -> requests.Response:
    r = requests.Response()
    r.status_code = 200
    r._content = json.dumps(body).encode()
    return r


def test_injected_transfer_no_replay() -> None:
    caps = dict(
        LIMITS,
        ResponseCode="00",
        ResponseText="OK",
        Environment="production",
        Bank="nordea",
        AccountScope=SCOPE,
        ContractVersion=2,
        Protocol="transfer-v1",
        ArtifactFormat="s3-aead-v1",
        Encodings=["identity"],
        Delivery=["inline", "s3"],
        S3Origin=ORIGIN,
    )
    now = int(time.time())
    status = dict(
        TransferId=TID,
        ResponseCode="00",
        ResponseText="OK",
        ExecuteUntil=now + 600,
        State="prepared",
        RetentionUntil=now + 900,
    )
    raw = b"payment" * 800000
    sha = hashlib.sha256(raw).hexdigest()
    a = {
        "Format": "s3-aead-v1",
        "Nonce": b64(bytes(12)),
        "Key": b64(bytes(32)),
        "EncodedSha256": sha,
        "Context": {
            "Environment": "production",
            "AccountScope": SCOPE,
            "TransferId": TID,
            "ArtifactId": "c" * 64,
            "Purpose": "upload",
            "Encoding": "identity",
            "OriginalBytes": len(raw),
            "EncodedBytes": len(raw),
            "OriginalSha256": sha,
        },
    }
    with requests.Session() as session:
        client = ISECureClient(
            company="C",
            name="A",
            password="dummy",
            email="x@example.invalid",
            mode="data",
            phone="",
            public_key="",
            base_url="https://ws-api.isecure.fi/v2",
            bank="nordea",
            api_key="fake",
            http_session=session,
            encrypted_transfers=True,
        )
        client._id_token = "dummy"  # noqa: S105
        client._expires = now + 600
        client._bound = client._identity()
        with (
            patch.object(
                session,
                "request",
                side_effect=[
                    response(
                        dict(
                            ResponseCode="00",
                            Certs=[],
                            FileTransferCapabilities=[
                                dict(Bank="nordea", ContractVersion=1, Protocols=["transfer-v1"])
                            ],
                        )
                    ),
                    response(caps),
                    response(status),
                    response(dict(status, Artifact=a)),
                    response(dict(status, Upload={})),
                    response(dict(status, State="completed", DeliveryUntil=now + 700)),
                ],
            ) as send,
            patch("isecure_client._storage.upload", return_value="version1") as store,
        ):
            transfer = client.file_transfer()
            assert transfer.execute("pain", name="a.xml", content=raw, signature="detached")["ResponseCode"] == "00"
            assert store.call_args.args[3].startswith(b"ISECAED1")
            assert json.loads(send.call_args.kwargs["data"]) == {
                "Signature": "detached",
                "Payload": {"Kind": "s3", "Version": "version1"},
            }
            with pytest.raises(ValueError):
                transfer.execute("pain", name="a.xml", content=raw)
            client.bank = "osuuspankki"
            with pytest.raises(SessionError):
                transfer.status(TID)
            assert send.call_count == 6


def test_storage_grants_are_not_api_sessions() -> None:
    from io import BytesIO
    from urllib.parse import urlencode

    from urllib3 import HTTPResponse

    from isecure_client import _storage

    data = b"ciphertext" * 7
    key = "c" * 64
    now = int(time.time())
    credential = "SYNTHETICEXAMPLE/20261214/eu-west-1/s3/aws4_request"
    fields = {
        "Content-Type": "application/octet-stream",
        "success_action_status": "201",
        "x-amz-server-side-encryption": "AES256",
        "x-amz-checksum-algorithm": "SHA256",
        "x-amz-checksum-sha256": b64(hashlib.sha256(data).digest()),
        "x-amz-algorithm": "AWS4-HMAC-SHA256",
        "x-amz-credential": credential,
        "x-amz-date": "20261214T000000Z",
        "policy": b64(b"{}"),
        "x-amz-signature": "b" * 64,
        "key": f"transfers/{TID}/{key}/upload",
    }
    grant = {"Url": ORIGIN + "/", "Fields": fields, "ExpiresAt": now + 120}
    uploaded = requests.Response()
    uploaded.status_code = 201
    uploaded.headers["x-amz-version-id"] = "version"
    uploaded.raw = HTTPResponse(body=BytesIO(b"ok"), preload_content=False)
    with patch("requests.Session.post", return_value=uploaded) as post:
        assert _storage.upload(ORIGIN, TID, grant, data, 300, now + 600) == "version"
        assert not post.call_args.kwargs["allow_redirects"]
        assert post.call_args.kwargs["files"]["file"][1] == data
        for bad in [
            dict(grant, Url="https://invalid.invalid/"),
            dict(grant, ExpiresAt=now - 1),
            dict(grant, Fields={**fields, "key": "unrelated"}),
        ]:
            with pytest.raises(ValueError):
                _storage.upload(ORIGIN, TID, bad, data, 300, now + 600)
        post.assert_called_once()
    params = {
        "versionId": "version",
        "response-cache-control": "no-store",
        "response-content-disposition": 'attachment; filename="encrypted.bin"',
        "response-content-type": "application/octet-stream",
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": credential,
        "X-Amz-Date": "20261214T000000Z",
        "X-Amz-Expires": "120",
        "X-Amz-Signature": "f" * 64,
        "X-Amz-SignedHeaders": "host",
    }
    url = f"{ORIGIN}/transfers/{TID}/{key}/download?" + urlencode(params)
    fetched = requests.Response()
    fetched.status_code = 200
    fetched.headers.update({"x-amz-version-id": "version", "Content-Length": str(len(data))})
    fetched.raw = HTTPResponse(body=BytesIO(data), preload_content=False)
    with patch("requests.Session.get", return_value=fetched) as get:
        assert _storage.download(ORIGIN, TID, dict(Url=url, ExpiresAt=now + 120), len(data), 300, now + 600) == data
        assert not get.call_args.kwargs["allow_redirects"]
        for bad_url in [url.replace(TID, "f" * 64), url + "&versionId=another", url + "#fragment"]:
            with pytest.raises(ValueError):
                _storage.download(ORIGIN, TID, dict(Url=bad_url, ExpiresAt=now + 120), len(data), 300, now + 600)
        get.assert_called_once()
