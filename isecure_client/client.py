"""Public synchronous File Exchange client."""

import base64
import binascii
from collections.abc import Sequence

from ._transport import Json, ResponseError, SessionError
from ._transport import LogLevel as LogLevel
from ._transport import Mode as Mode
from ._transport import TerminalInteractionHandler as TerminalInteractionHandler
from ._transport import UserInteractionHandler as UserInteractionHandler
from .administration import Administration
from .auth import Authentication
from .processing import ProcessingClient
from .providers import Providers
from .transfers import FileTransfer


class DownloadError(ResponseError):
    """The bank refused the download. Inspect the sensitive response attribute if needed."""

    def __init__(self, response: Json) -> None:
        super().__init__("DownloadFile", response)


class ISECureClient(Authentication, Administration, Providers):
    """One user, role and session. Use separate clients for concurrent workers."""

    def processing(self) -> ProcessingClient:
        """Open a production Processing session using the current Data identity."""
        self._require_data()
        if self.base_url.rstrip("/") != "https://ws-api.isecure.fi/v2":
            raise SessionError("Processing requires a production Data account")
        self.ensure_data_session()
        if not self.api_key or not self._id_token:
            raise SessionError("A Data login is required")
        if self.http_session is None and not self.encrypted_transfers:
            return ProcessingClient(api_key=self.api_key, id_token=self._id_token)
        return ProcessingClient(
            api_key=self.api_key,
            id_token=self._id_token,
            http_session=self.http_session,
            reference_delivery=self.encrypted_transfers,
        )

    def file_transfer(self, *, request_id: str | None = None) -> FileTransfer:
        return FileTransfer(self, request_id=request_id)

    def upload_file(
        self, file_contents: str, file_name: str, file_type: str, signature: str | Sequence[str] | None = None
    ) -> Json:
        """Submit an already encoded file once. Preserve any inline bank report."""
        self._require_data()
        body = {"FileContents": file_contents, "FileName": file_name, "FileType": file_type}
        if signature is not None and not isinstance(signature, str):
            if not 1 <= len(signature) <= 64 or not all(isinstance(s, str) and s.strip() for s in signature):
                raise ValueError("Provide between one and 64 detached signatures")
            signature = "\n".join(s.strip() for s in signature)
        if signature:
            body["Signature"] = signature
        return self._call("UploadFile", "PUT", "files", self.bank, body=body)

    def upload_file_bytes(
        self, content: bytes, file_name: str, file_type: str, signature: str | Sequence[str] | None = None
    ) -> Json:
        """Encode the original signed bytes without text conversion."""
        # Leave space for the Base64 expansion, detached signatures and the enclosing event.
        if self.encrypted_transfers and len(content) > 3 * 1024 * 1024:
            if signature is not None and not isinstance(signature, str):
                if not 1 <= len(signature) <= 64 or not all(isinstance(s, str) and s.strip() for s in signature):
                    raise ValueError("Invalid signatures")
                signature = "\n".join(s.strip() for s in signature)
            return self.file_transfer().execute(file_type, content=content, name=file_name, signature=signature)
        return self.upload_file(base64.b64encode(content).decode("ascii"), file_name, file_type, signature)

    def list_files(self, file_type: str = "", file_status: str = "") -> Json:
        """Keep the original Python status, status_text and data wrapper."""
        self._require_data()
        response, data = self._send(
            "ListFiles", "GET", "files", self.bank, query={"FileType": file_type or None, "Status": file_status or None}
        )
        return {"status": response.status_code, "status_text": response.reason, "data": data}

    def download_file(self, file_type: str, file_reference: str) -> Json:
        """Use exact unescaped descriptor values. Download can change file status."""
        self._require_data()
        data = self._call("DownloadFile", "GET", "files", self.bank, file_type, file_reference)
        if not isinstance(data.get("ResponseCode"), str) or not data["ResponseCode"]:
            raise ValueError("DownloadFile requires a JSON object with a ResponseCode")
        return data

    def download_file_bytes(self, file_type: str, file_reference: str) -> bytes:
        """Return the bytes from a successful Base64 download."""
        data = (
            self.file_transfer().execute(file_type, reference=file_reference)
            if self.encrypted_transfers
            else self.download_file(file_type, file_reference)
        )
        if data["ResponseCode"] != "00":
            raise DownloadError(data)
        content = data.get("Content")
        if not isinstance(content, str):
            raise ValueError("DownloadFile requires a string Content field")
        try:
            return base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("DownloadFile Content is not valid Base64") from None

    def delete_file(self, file_type: str, file_reference: str) -> Json:
        """Request bank-side deletion. No automatic retry."""
        self._require_data()
        return self._call("DeleteFile", "DELETE", "files", self.bank, file_type, file_reference)
