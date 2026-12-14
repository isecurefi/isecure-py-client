"""Interoperable s3-aead-v1 objects. Only authenticated, bounded bytes leave this module."""

import base64
import hashlib
import re
import struct
import zlib
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX = 32 * 1024 * 1024
HEX = re.compile(r"[a-f0-9]{64}")


def check(valid: object) -> None:
    if not valid:
        raise ValueError("Invalid encrypted transfer")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode(value: str, size: int) -> bytes:
    check(isinstance(value, str) and len(value) == 4 * ((size + 2) // 3))
    raw = base64.b64decode(value, validate=True)
    check(len(raw) == size and base64.b64encode(raw).decode() == value)
    return raw


def original(encoded: bytes, encoding: str, size: int, sha: str) -> bytes:
    check(type(size) is int and 0 <= size <= MAX)
    if encoding == "gzip":
        check(0 < len(encoded) < size)
        stream = zlib.decompressobj(31)
        try:
            raw = stream.decompress(encoded, size + 1)
        except zlib.error:
            raise ValueError("Invalid compressed transfer") from None
        check(stream.eof and not stream.unused_data and not stream.unconsumed_tail)
    else:
        check(encoding == "identity")
        raw = encoded
    check(len(raw) == size and digest(raw) == sha)
    return raw


def aad(c: dict[str, Any], nonce: bytes) -> bytes:
    check(
        set(c)
        == set(
            "Environment AccountScope TransferId ArtifactId Purpose Encoding OriginalBytes "
            "EncodedBytes OriginalSha256".split()
        )
    )
    check(len(nonce) == 12 and c["Environment"] in ("test", "production"))
    check(c["Purpose"] in ("upload", "download") and c["Encoding"] in ("identity", "gzip"))
    fields = [c[k] for k in ("AccountScope", "TransferId", "ArtifactId", "OriginalSha256")]
    check(all(isinstance(f, str) and HEX.fullmatch(f) for f in fields))
    raw, encoded = c["OriginalBytes"], c["EncodedBytes"]
    check(type(raw) is int and type(encoded) is int and 0 <= raw <= MAX)
    check(raw == encoded if c["Encoding"] == "identity" else 0 < encoded < raw)
    return (
        b"ISECure.S3.AEAD.v1\0ISECAED1"
        + nonce
        + bytes([c["Environment"] == "production"])
        + bytes.fromhex("".join(fields[:3]))
        + struct.pack(">BBQQ", c["Purpose"] == "download", c["Encoding"] == "gzip", raw, encoded)
        + bytes.fromhex(fields[3])
    )


def crypt(grant: dict[str, Any], data: bytes, *, upload: bool) -> bytes:
    check(grant["Format"] == "s3-aead-v1")
    c = grant["Context"]
    nonce = decode(grant["Nonce"], 12)
    header = b"ISECAED1" + nonce
    context = aad(c, nonce)
    cipher = AESGCM(decode(grant["Key"], 32))
    if upload:
        check(c["Purpose"] == "upload" and len(data) == c["EncodedBytes"] and digest(data) == grant["EncodedSha256"])
        return header + cipher.encrypt(nonce, data, context)
    check(c["Purpose"] == "download" and len(data) == c["EncodedBytes"] + 36 and data[:20] == header)
    check(digest(data) == grant["CiphertextSha256"])
    try:
        encoded = cipher.decrypt(nonce, data[20:], context)
    except InvalidTag:
        raise ValueError("Invalid encrypted transfer") from None
    check(digest(encoded) == grant["EncodedSha256"])
    return original(encoded, c["Encoding"], c["OriginalBytes"], c["OriginalSha256"])
