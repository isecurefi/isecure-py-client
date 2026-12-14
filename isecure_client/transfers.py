"""Authenticated encrypted File Exchange. No fallback or implicit retry after dispatch."""

import base64
import gzip
import json
import secrets
import time
from typing import TYPE_CHECKING

from . import _storage
from ._artifact import HEX, MAX, check, crypt, digest, original
from ._transport import Json, ResponseError, SessionError

if TYPE_CHECKING:
    from .client import ISECureClient

LIMITS = {
    "MaxRawUploadBytes": MAX,
    "MaxRawDownloadBytes": MAX,
    "MaxInlineRequestBytes": 6225920,
    "MaxControlBytes": 2097152,
    "GrantMaxSeconds": 300,
    "ExecuteWindowSeconds": 3600,
    "DeliveryWindowSeconds": 86400,
    "RetentionSeconds": 604800,
}


def discover(client: "ISECureClient") -> Json:
    client._require_data()
    check(client.base_url.rstrip("/") == "https://ws-api.isecure.fi/v2")
    certs = client.list_certs()
    check(certs.get("ResponseCode") == "00" and isinstance(certs.get("Certs"), list))
    entries = certs.get("FileTransferCapabilities", [])
    check(isinstance(entries, list) and len(entries) <= 32)
    matches = [e for e in entries if e["Bank"] == client.bank]
    if not matches or not isinstance(matches[0]["Protocols"], list) or "transfer-v1" not in matches[0]["Protocols"]:
        raise SessionError("Encrypted transfers unavailable for this bank")
    check(len(matches) == 1 and matches[0]["ContractVersion"] == 1)
    c = client._call("TransferCapabilities", "GET", "file-transfers", "capabilities", client.bank)
    check(c["ContractVersion"] == 2 and c["Protocol"] == "transfer-v1" and c["ArtifactFormat"] == "s3-aead-v1")
    check(c["Bank"] == client.bank and c["Environment"] == "production" and c["ResponseCode"] == "00")
    check(HEX.fullmatch(c["AccountScope"]) and _storage.ORIGIN.fullmatch(c["S3Origin"]))
    for key, allowed, required in (
        ("Delivery", {"inline", "s3"}, "s3"),
        ("Encodings", {"identity", "gzip"}, "identity"),
    ):
        values = c[key]
        check(
            isinstance(values, list)
            and required in values
            and len(set(values)) == len(values)
            and set(values) <= allowed
        )
    check(all(type(c[k]) is int and 0 < c[k] <= v for k, v in LIMITS.items()))
    return c


class FileTransfer:
    """One bank action. Retain the identifiers for status checks after uncertain outcomes."""

    def __init__(self, client: "ISECureClient", *, request_id: str | None = None):
        self.client = client
        self.request_id = request_id if request_id is not None else secrets.token_hex(32)
        check(HEX.fullmatch(self.request_id))
        self.transfer_id = ""
        self._bank = client.bank
        self._identity = client._identity()
        self._token = client._id_token
        self._started = False
        try:
            self._caps = discover(client)
        except (KeyError, AttributeError, TypeError):
            raise ValueError("Invalid transfer discovery") from None

    def _bound(self) -> None:
        if (
            self._identity != self.client._identity()
            or self._bank != self.client.bank
            or self._token != self.client._id_token
        ):
            raise SessionError("Transfer session changed")

    def _call(self, *parts: str, body: Json | None = None, method: str = "POST") -> Json:
        self._bound()
        if body is not None:
            check(len(json.dumps(body).encode()) <= self._caps["MaxControlBytes"])
        path = ["file-transfers"] + ([self.transfer_id] if self.transfer_id else [])
        r = self.client._call("Transfer", method, *path, *parts, body=body)
        self._bound()
        if r.get("ResponseCode") != "00" and "State" not in r:
            raise ResponseError("Transfer", r)
        tid = r.get("TransferId", "")
        check(isinstance(tid, str) and HEX.fullmatch(tid) and (not self.transfer_id or self.transfer_id == tid))
        check(r.get("State") in {"prepared", "executing", "uncertain", "completed", "cancelled", "failed"})
        check(isinstance(r.get("ResponseCode"), str) and r["ResponseCode"] and isinstance(r.get("ResponseText"), str))
        check(type(r.get("ExecuteUntil")) is int and type(r.get("RetentionUntil")) is int)
        check(0 < r["ExecuteUntil"] < r["RetentionUntil"])
        self.transfer_id = tid
        return r

    def status(self, transfer_id: str) -> Json:
        check(HEX.fullmatch(transfer_id) and self.transfer_id in ("", transfer_id))
        self._started = True
        self.transfer_id = transfer_id
        return self._call(method="GET")

    def refresh_delivery(self, transfer_id: str) -> Json:
        self.status(transfer_id)
        return self._delivery(self._call("download-url", body={}))

    def retire(self) -> Json:
        check(self.transfer_id)
        return self._call(method="DELETE")

    def _prepared(self, r: Json) -> None:
        check(r["State"] == "prepared" and r["ResponseCode"] == "00" and r["ExecuteUntil"] > time.time())

    def _artifact(self, r: Json, purpose: str, size: int, sha: str, encoding: str) -> Json:
        a = r["Artifact"]
        c = a["Context"]
        check(c["Environment"] == self._caps["Environment"] and c["AccountScope"] == self._caps["AccountScope"])
        check(c["TransferId"] == self.transfer_id and c["Purpose"] == purpose)
        check(c["OriginalBytes"] == size and c["OriginalSha256"] == sha and c["Encoding"] == encoding)
        return a

    def _store(self, raw: bytes) -> str:
        encoded = gzip.compress(raw, mtime=0) if "gzip" in self._caps["Encodings"] else raw
        if len(encoded) >= len(raw):
            encoded = raw
        encoding = "identity" if encoded is raw else "gzip"
        r = self._call(
            "upload",
            "prepare",
            body={"EncodedBytes": len(encoded), "Encoding": encoding, "EncodedSha256": digest(encoded)},
        )
        self._prepared(r)
        grant = self._artifact(r, "upload", len(raw), digest(raw), encoding)
        data = crypt(grant, encoded, upload=True)
        sha = digest(data)
        r = self._call("upload", "grant", body={"CiphertextSha256": sha})
        self._prepared(r)
        check(("Uploaded" in r) != ("Upload" in r))
        if "Uploaded" in r:
            receipt = r["Uploaded"]
            check(receipt["CiphertextSha256"] == sha and receipt["ObjectBytes"] == len(data))
            return _storage.version(receipt["VersionId"])
        return _storage.upload(
            self._caps["S3Origin"],
            self.transfer_id,
            r["Upload"],
            data,
            self._caps["GrantMaxSeconds"],
            r["ExecuteUntil"],
        )

    def _delivery(self, r: Json) -> Json:
        check(r["State"] == "completed" and not r.get("BankVerification") and "DeliveryRevokedAt" not in r)
        check(type(r["DeliveryUntil"]) is int and time.time() < r["DeliveryUntil"] <= r["RetentionUntil"])
        out = {k: r[k] for k in ("ResponseCode", "ResponseText", "TransferId")}
        if "FilePayload" not in r:
            check("Artifact" not in r)
            return out
        p = r["FilePayload"]
        size, sha, encoding = p["RawBytes"], p["Sha256"], p["Encoding"]
        check(type(size) is int and 0 <= size <= self._caps["MaxRawDownloadBytes"] and HEX.fullmatch(sha))
        check(encoding in self._caps["Encodings"] and p["Kind"] in self._caps["Delivery"])
        if p["Kind"] == "inline":
            check("Artifact" not in r and len(p["Data"]) <= self._caps["MaxInlineRequestBytes"])
            raw = original(base64.b64decode(p["Data"], validate=True), encoding, size, sha)
        else:
            check(p["Kind"] == "s3" and p["TransferId"] == self.transfer_id)
            a = self._artifact(r, "download", size, sha, encoding)
            data = _storage.download(
                self._caps["S3Origin"],
                self.transfer_id,
                p,
                a["Context"]["EncodedBytes"] + 36,
                self._caps["GrantMaxSeconds"],
                r["DeliveryUntil"],
            )
            raw = crypt(a, data, upload=False)
        self._bound()
        out["Content"] = base64.b64encode(raw).decode()
        return out

    def execute(
        self,
        file_type: str,
        *,
        reference: str | None = None,
        content: bytes | None = None,
        name: str | None = None,
        signature: str | None = None,
    ) -> Json:
        check(not self._started and (reference is None) != (content is None))
        self._started = True
        intent: Json = {"Bank": self._bank, "FileType": file_type, "AcceptGzip": "gzip" in self._caps["Encodings"]}
        if content is None:
            check(reference and not name and not signature)
            intent.update(Operation="download", FileReference=reference)
        else:
            check(isinstance(content, bytes) and 0 < len(content) <= self._caps["MaxRawUploadBytes"] and name)
            intent.update(
                Operation="upload",
                Storage="s3",
                FileName=name,
                Integrity={"RawBytes": len(content), "Sha256": digest(content)},
            )
        try:
            r = self._call(body={"ClientRequestId": self.request_id, "Intent": intent})
            self._prepared(r)
            body: Json = {}
            if content is not None:
                body["Payload"] = {"Kind": "s3", "Version": self._store(content)}
                if signature:
                    body["Signature"] = signature
            return self._delivery(self._call("execute", body=body))
        except (KeyError, TypeError, AttributeError, OverflowError):
            raise ValueError("Invalid transfer response. Check transfer status.") from None
