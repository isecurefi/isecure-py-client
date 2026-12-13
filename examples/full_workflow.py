"""One Data job against a dedicated test simulator. No prompts or account changes."""

import argparse
import os
from pathlib import Path

from isecure_client import ISECureClient, Mode, ResponseError, create_pgp_signature


def data_client() -> ISECureClient:
    return ISECureClient(
        mode=Mode.DATA,
        bank="simulator",
        base_url="https://ws-api.test.isecure.fi/v2",
        public_key="",  # The default profile obtains its public key during discovery.
        company=os.environ["ISECURE_COMPANY"],
        name=os.environ["ISECURE_NAME"],
        email=os.environ["ISECURE_EMAIL"],
        phone=os.environ["ISECURE_PHONE"],
        password=os.environ["ISECURE_PASSWORD"],
        api_key=os.environ["ISECURE_API_KEY"],
    )


def upload_synthetic_payment(client: ISECureClient, path: Path, keys: list[Path]) -> None:
    """One explicit simulator submission. Real systems can pass externally collected signatures."""
    payload = path.read_bytes()
    signatures = [create_pgp_signature(payload, key.read_text(encoding="ascii")) for key in keys]
    result = client.upload_file_bytes(payload, path.name, "pain.001.001.09", signatures)
    if result.get("ResponseCode") != "00":
        raise ResponseError("UploadFile", result)
    print("Simulator accepted the submission. Check payment feedback separately.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synthetic-payment", type=Path, help="Submit this test pain.001.001.09 once")
    parser.add_argument("--test-signing-key", type=Path, action="append", help="Repeat for each disposable test key")
    args = parser.parse_args()
    if bool(args.synthetic_payment) != bool(args.test_signing_key):
        parser.error("Provide both a synthetic payment and its test signing key(s), or neither")
    client = data_client()
    client.ensure_data_session()
    try:
        if args.synthetic_payment:
            upload_synthetic_payment(client, args.synthetic_payment, args.test_signing_key)
        listing = client.list_files("pain.002.001.10", "ALL")["data"]
        if listing.get("ResponseCode") != "00":
            raise ResponseError("ListFiles", listing)
        print("Available payment reports:", len(listing.get("FileDescriptors") or []))
    finally:
        client.logout()


if __name__ == "__main__":
    main()
