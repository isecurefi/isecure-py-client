"""Detached signatures over exact file bytes. Keys are held only in memory."""

from contextlib import nullcontext
from typing import Any

import pgpy
from pgpy.constants import HashAlgorithm


class GPGError(Exception):
    def __init__(self, message: str, details: dict[str, Any] | None = None):
        self.details = details or {}
        super().__init__(message)


def _bytes(content: str | bytes) -> bytes:
    return content.encode("utf-8") if isinstance(content, str) else content


def _read(armored: str, *, public: bool) -> pgpy.PGPKey:
    try:
        key, _ = pgpy.PGPKey.from_blob(armored)
    except Exception:
        raise GPGError("Unable to read OpenPGP key") from None
    if key.is_public != public:
        raise GPGError("Wrong OpenPGP key type")
    return key


class PGPHandler:
    def __init__(self) -> None:
        self.public_keys: dict[str, pgpy.PGPKey] = {}
        self.private_keys: dict[str, pgpy.PGPKey] = {}

    def import_keys(self, public_key: str, private_key: str | None = None) -> tuple[str, str | None]:
        public = _read(public_key, public=True)
        fingerprint = str(public.fingerprint)
        if private_key is not None:
            private = _read(private_key, public=False)
            if str(private.fingerprint) != fingerprint:
                raise GPGError("OpenPGP key pair does not match")
            self.private_keys[fingerprint] = private
        self.public_keys[fingerprint] = public
        return fingerprint, fingerprint if private_key is not None else None

    def sign(self, key_fingerprint: str, content: str | bytes, passphrase: str | None = None) -> str:
        key = self.private_keys.get(key_fingerprint)
        if key is None:
            raise GPGError("Private signing key not found")
        needs_unlock = key.is_protected and not key.is_unlocked
        if needs_unlock and passphrase is None:
            raise GPGError("Passphrase required for protected key")
        try:
            with key.unlock(passphrase) if needs_unlock else nullcontext():
                return str(key.sign(_bytes(content), hash=HashAlgorithm.SHA256))
        except Exception:
            raise GPGError("Unable to sign file with the supplied key") from None

    def verify(self, content: str | bytes, signature: str) -> bool:
        try:
            detached = pgpy.PGPSignature.from_blob(signature)
        except Exception:
            return False
        for key in self.public_keys.values():
            try:
                if key.verify(_bytes(content), detached):
                    return True
            except Exception:  # noqa: S112 - a different public key may match
                continue
        return False


def create_pgp_signature(
    content: str | bytes, private_key: str, public_key: str | None = None, passphrase: str | None = None
) -> str:
    """Sign bytes unchanged or encode text once as UTF-8."""
    handler = PGPHandler()
    private = _read(private_key, public=False)
    fingerprint = str(private.fingerprint)
    if public_key is not None and str(_read(public_key, public=True).fingerprint) != fingerprint:
        raise GPGError("OpenPGP key pair does not match")
    handler.private_keys[fingerprint] = private
    return handler.sign(fingerprint, content, passphrase)


def verify_pgp_signature(content: str | bytes, signature: str, public_key: str) -> bool:
    """Check a detached signature. The service determines signer eligibility and policy."""
    handler = PGPHandler()
    handler.import_keys(public_key)
    return handler.verify(content, signature)
