"""Opt-in smoke test for a dedicated Bank Simulator account with one opening statement."""

import base64
import logging
import uuid
from typing import Any

import requests
from full_workflow import data_client

from isecure_client import DownloadError, ISECureClient

STATEMENT = "camt.053.001.02"


def statements(client: ISECureClient, status: str) -> list[dict[str, Any]]:
    result = client.list_files(file_type=STATEMENT, file_status=status)["data"]
    if result.get("ResponseCode") != "00":
        raise RuntimeError("Simulator file listing failed")
    return result.get("FileDescriptors") or []


def verify(client: ISECureClient) -> None:
    if client.bank != "simulator" or client.base_url != "https://ws-api.test.isecure.fi/v2":
        raise RuntimeError("This example only accepts the test Bank Simulator")
    files = statements(client, "ALL")
    if len(files) != 1 or files[0]["FileType"] != STATEMENT:
        raise RuntimeError("Expected one synthetic statement in a dedicated simulator fixture")
    ref = files[0]["FileReference"]
    was_new = any(f["FileReference"] == ref for f in statements(client, "NEW"))
    response = client.download_file(STATEMENT, ref)
    if response["ResponseCode"] != "00":
        raise RuntimeError("Simulator refused the statement")
    original = base64.b64decode(response["Content"], validate=True)
    # A deliberate replay to check the second API. Normal applications choose just one method.
    if STATEMENT.encode() not in original or client.download_file_bytes(STATEMENT, ref) != original:
        raise RuntimeError("Statement was missing or changed on replay")
    for status in ("NEW", "DLD", "ALL"):
        found = any(f["FileReference"] == ref for f in statements(client, status))
        if found != (status != "NEW"):
            raise RuntimeError(f"Unexpected {status} listing after download")
    try:
        client.download_file_bytes(STATEMENT, str(uuid.uuid4()))
    except DownloadError as refusal:
        error = refusal.response
    except requests.HTTPError as failure:
        error = failure.response.json()
    else:
        raise RuntimeError("Simulator accepted a missing file reference")
    if error.get("ResponseCode") != "24" or error.get("ResponseText") != "CONTENT NOT FOUND":
        raise RuntimeError("Unexpected missing-file response")
    print(f"PASS: {len(original)} bytes, previously NEW={was_new}, replay, DLD, ALL and missing file")


def main() -> None:
    logging.disable(logging.CRITICAL)
    client = data_client()
    client.ensure_data_session()
    try:
        verify(client)
    finally:
        client.logout()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit(f"Simulator check failed ({type(exc).__name__})") from None
