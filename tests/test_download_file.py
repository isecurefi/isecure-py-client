"""Contract checks for the file download GET and optional Base64 decoding."""

# ruff: noqa: S101
import json
from typing import Any
from unittest.mock import patch

import pytest
import requests

from isecure_client import ISECureClient


@pytest.fixture
def client() -> ISECureClient:
    instance = ISECureClient(
        company="Synthetic",
        name="Test",
        password="synthetic",
        email="test@example.invalid",
        mode="data",
        phone="+358000000000",
        public_key="unused",
        base_url="https://example.invalid/v2",
        bank="simulator",
        api_key="synthetic-key",
        log_level="debug",
    )
    instance._id_token = "synthetic-token"  # noqa: S105
    return instance


def response(body: Any, status: int = 200) -> requests.Response:
    result = requests.Response()
    result.status_code = status
    result._content = json.dumps(body).encode()
    result.url = "https://example.invalid/v2/files/simulator/type/ref"
    return result


def test_download_exact_segments_and_headers(client: ISECureClient, caplog: pytest.LogCaptureFixture) -> None:
    body = {"ResponseCode": "00", "ResponseText": "OK", "Content": "not base64", "Extra": "kept"}
    with patch("requests.get", return_value=response(body)) as get:
        assert client.download_file("camt.053.001.02 TI", "a/b+ä?#%20") == body
    get.assert_called_once_with(
        url="https://example.invalid/v2/files/simulator/camt.053.001.02%20TI/a%2Fb%2B%C3%A4%3F%23%2520",
        headers={"Authorization": "synthetic-token", "x-api-key": "synthetic-key", "Content-Type": "application/json"},
        timeout=30,
        allow_redirects=False,
    )
    assert "not base64" not in caplog.text


@pytest.mark.parametrize(("encoded", "expected"), [("AP8NCg==", b"\x00\xff\r\n"), ("", b"")])
def test_exact_bytes(client: ISECureClient, encoded: str, expected: bytes) -> None:
    body = {"ResponseCode": "00", "ResponseText": "OK", "Content": encoded}
    with patch("requests.get", return_value=response(body)) as get:
        assert client.download_file_bytes("type", "ref") == expected
    get.assert_called_once()


def test_refusal_precedes_decoding(client: ISECureClient) -> None:
    body = {"ResponseCode": "24", "ResponseText": "CONTENT NOT FOUND", "Content": "ignored!"}
    with patch("requests.get", return_value=response(body)) as get:
        assert client.download_file("type", "ref") == body
        with pytest.raises(ValueError, match="24") as failure:
            client.download_file_bytes("type", "ref")
    assert "ignored!" not in str(failure.value)
    assert getattr(failure.value, "response", None) == body
    assert get.call_count == 2


@pytest.mark.parametrize("value", ["", " ", ".", "..", "abc\r\n", None, 123])
def test_invalid_segments_rejected_before_io(client: ISECureClient, value: Any) -> None:
    with patch("requests.get") as get:
        for kind, ref in [(value, "ok"), ("ok", value)]:
            with pytest.raises(ValueError):
                client.download_file(kind, ref)
        client.bank = value
        with pytest.raises(ValueError):
            client.download_file("type", "ref")
    get.assert_not_called()


@pytest.mark.parametrize("status", [302, 401, 403, 404, 429, 500])
def test_no_redirect_or_retry_or_body_logging(
    client: ISECureClient, caplog: pytest.LogCaptureFixture, status: int
) -> None:
    result = response({"Content": "sensitive body"}, status)
    with patch("requests.get", return_value=result) as get:
        with pytest.raises(requests.HTTPError) as failure:
            client.download_file("type", "private-ref")
    assert failure.value.response is result
    assert "sensitive body" not in caplog.text + str(failure.value)
    assert "private-ref" not in caplog.text + str(failure.value)
    get.assert_called_once()


def test_timeout_not_retried(client: ISECureClient) -> None:
    with patch("requests.get", side_effect=requests.Timeout) as get:
        with pytest.raises(requests.Timeout):
            client.download_file_bytes("type", "ref")
    get.assert_called_once()


@pytest.mark.parametrize("body", [None, [], "string", {}, {"ResponseCode": 0, "Content": "eA=="}])
def test_bad_envelope(client: ISECureClient, body: Any) -> None:
    with patch("requests.get", return_value=response(body)):
        with pytest.raises(ValueError, match="DownloadFile"):
            client.download_file("type", "ref")


@pytest.mark.parametrize("content", [None, 42, "not!base64", "é", "Zg=", "Zg==x"])
def test_missing_or_malformed_content(client: ISECureClient, content: Any) -> None:
    body = {"ResponseCode": "00", "ResponseText": "OK"}
    if content is not None:
        body["Content"] = content
    with patch("requests.get", return_value=response(body)):
        with pytest.raises(ValueError, match="Content"):
            client.download_file_bytes("type", "ref")
