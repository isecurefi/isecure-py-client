"""One-use S3 grants. Never send API headers or session cookies to object storage."""

import base64
import re
import time
from urllib.parse import parse_qsl, urlsplit

import requests

from ._artifact import HEX, MAX, check, digest
from ._transport import Json

ORIGIN = re.compile(r"https://[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\.s3\.eu-west-1\.amazonaws\.com")
CREDENTIAL = re.compile(r"[A-Za-z0-9]{16,128}/[0-9]{8}/eu-west-1/s3/aws4_request")


def version(value: str) -> str:
    check(isinstance(value, str) and value != "null" and 0 < len(value.encode()) <= 1024)
    check(value.isprintable() and not any(c.isspace() for c in value))
    return value


def expiry(expires: int, deadline: int, maximum: int) -> int:
    left = expires - int(time.time())
    check(type(expires) is int and expires <= deadline and 0 < left <= maximum <= 300)
    return left


def upload(origin: str, tid: str, grant: Json, data: bytes, ttl: int, deadline: int) -> str:
    check(ORIGIN.fullmatch(origin) and grant["Url"] == origin + "/")
    fields = grant["Fields"]
    expected = {
        "Content-Type": "application/octet-stream",
        "success_action_status": "201",
        "x-amz-server-side-encryption": "AES256",
        "x-amz-checksum-algorithm": "SHA256",
        "x-amz-checksum-sha256": base64.b64encode(bytes.fromhex(digest(data))).decode(),
        "x-amz-algorithm": "AWS4-HMAC-SHA256",
    }
    check(
        set(fields) - {"x-amz-security-token"}
        == set(expected) | {"key", "policy", "x-amz-signature", "x-amz-credential", "x-amz-date"}
    )
    check(all(fields[k] == v for k, v in expected.items()))
    check(all(isinstance(f, str) and f and f.isascii() and f.isprintable() for f in fields.values()))
    check(sum(map(len, fields.values())) <= 20480 and base64.b64decode(fields["policy"], validate=True))
    check(re.fullmatch(rf"transfers/{tid}/[a-f0-9]{{64}}/upload", fields["key"]))
    check(HEX.fullmatch(fields["x-amz-signature"]) and CREDENTIAL.fullmatch(fields["x-amz-credential"]))
    check(re.fullmatch(r"\d{8}T\d{6}Z", fields["x-amz-date"]))
    left = expiry(grant["ExpiresAt"], deadline, ttl)
    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.post(
                origin + "/",
                data=fields,
                files={"file": ("artifact", data, "application/octet-stream")},
                timeout=(10, min(60, left)),
                stream=True,
                allow_redirects=False,
            ) as response:
                check(response.status_code == 201)
                return version(response.headers["x-amz-version-id"])
    except requests.RequestException:
        raise requests.ConnectionError("Storage outcome unknown. Check transfer status.") from None


def download(origin: str, tid: str, grant: Json, size: int, ttl: int, deadline: int) -> bytes:
    url = grant["Url"]
    check(ORIGIN.fullmatch(origin) and len(url) <= 16384 and url.startswith(origin + "/") and url.isascii())
    check(url.isprintable() and "#" not in url and 36 <= size <= MAX + 36)
    parsed = urlsplit(url)
    check(re.fullmatch(rf"/transfers/{tid}/[a-f0-9]{{64}}/download", parsed.path))
    pairs = parse_qsl(parsed.query, strict_parsing=True, keep_blank_values=True)
    params = dict(pairs)
    check(len(params) == len(pairs) and all(v and v.isprintable() for v in params.values()))
    check(
        set(params) - {"X-Amz-Security-Token"}
        == set(
            "versionId response-content-type response-cache-control response-content-disposition "
            "X-Amz-Algorithm X-Amz-Credential X-Amz-Date X-Amz-Expires "
            "X-Amz-SignedHeaders X-Amz-Signature".split()
        )
    )
    check(params["X-Amz-Algorithm"] == "AWS4-HMAC-SHA256" and params["X-Amz-SignedHeaders"] == "host")
    check(HEX.fullmatch(params["X-Amz-Signature"]) and CREDENTIAL.fullmatch(params["X-Amz-Credential"]))
    check(re.fullmatch(r"\d{8}T\d{6}Z", params["X-Amz-Date"]) and 0 < int(params["X-Amz-Expires"]) <= ttl)
    check(
        params["response-content-type"] == "application/octet-stream" and params["response-cache-control"] == "no-store"
    )
    check(
        re.fullmatch(
            r'attachment; filename="[A-Za-z0-9_-][A-Za-z0-9_.-]{0,119}"', params["response-content-disposition"]
        )
    )
    expected = version(params["versionId"])
    left = expiry(grant["ExpiresAt"], deadline, ttl)
    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.get(url, timeout=(10, min(60, left)), stream=True, allow_redirects=False) as response:
                check(response.status_code == 200 and response.headers["x-amz-version-id"] == expected)
                check(
                    response.headers.get("Content-Length") == str(size) and not response.headers.get("Content-Encoding")
                )
                data = bytearray()
                for part in response.iter_content(65536):
                    check(len(part) + len(data) <= size)
                    data.extend(part)
                check(len(data) == size)
                return bytes(data)
    except requests.RequestException:
        raise requests.ConnectionError("Storage delivery failed. Refresh the delivery grant.") from None


def payment_xml(ref: Json, artifact: str, sha: str, limit: int) -> bytes:
    """Redeem an expiring version-bound payment reference without sending client credentials."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from ._artifact import decode

    check(set(ref) == set("format url expires version key nonce bytes".split()) and ref["format"] == "payment-aead-v1")
    size = ref["bytes"]
    check(type(size) is int and 0 < size <= limit)
    url = ref["url"]
    check(isinstance(url, str) and url.isascii() and 0 < len(url) <= 16384 and url.isprintable() and "#" not in url)
    parsed = urlsplit(url)
    check(
        parsed.scheme == "https"
        and re.fullmatch(
            r"isecure-processing-production-payment-exports-\d{12}\.s3\.eu-west-1\.amazonaws\.com", parsed.netloc
        )
    )
    check(re.fullmatch(r"/payment-delivery/[a-f0-9]{32}", parsed.path))
    pairs = parse_qsl(parsed.query, strict_parsing=True)
    params = dict(pairs)
    check(len(params) == len(pairs) and params["versionId"] == version(ref["version"]))
    check(params["X-Amz-Algorithm"] == "AWS4-HMAC-SHA256" and params["X-Amz-SignedHeaders"] == "host")
    check(HEX.fullmatch(params["X-Amz-Signature"]) and 0 < int(params["X-Amz-Expires"]) <= 180)
    left = expiry(ref["expires"], ref["expires"], 180)
    with requests.Session() as session:
        session.trust_env = False
        with session.get(url, timeout=(10, min(60, left)), stream=True, allow_redirects=False) as response:
            check(response.status_code == 200 and response.headers["x-amz-version-id"] == ref["version"])
            check(
                response.headers.get("Content-Length") == str(size + 16)
                and not response.headers.get("Content-Encoding")
            )
            data = bytearray()
            for chunk in response.iter_content(65536):
                check(len(data) + len(chunk) <= size + 16)
                data.extend(chunk)
            check(len(data) == size + 16)
    try:
        return AESGCM(decode(ref["key"], 32)).decrypt(
            decode(ref["nonce"], 12), bytes(data), f"ISECure.payment.v1:{artifact}:{sha}:{size}".encode()
        )
    except InvalidTag:
        raise ValueError("Invalid payment artifact") from None
