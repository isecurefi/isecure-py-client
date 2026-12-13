"""Manual, read-only inspection of a test account. The operator supplies Admin credentials."""

import os
from getpass import getpass

from isecure_client import ISECureClient, Mode, ResponseError


def main() -> None:
    admin = ISECureClient(
        mode=Mode.ADMIN,
        bank="simulator",
        base_url="https://ws-api.test.isecure.fi/v2",
        public_key="",
        company=os.environ["ISECURE_COMPANY"],
        name=os.environ["ISECURE_NAME"],
        email=os.environ["ISECURE_EMAIL"],
        phone=os.environ["ISECURE_PHONE"],
        api_key=os.environ["ISECURE_API_KEY"],
        password=getpass("Admin password: "),
    )
    admin.login()
    try:
        result = admin.list_certs()
        if result.get("ResponseCode") != "00":
            raise ResponseError("ListCerts", result)
        print("Certificates on this account:", len(result.get("Certs") or []))
    finally:
        admin.logout()


if __name__ == "__main__":
    main()
