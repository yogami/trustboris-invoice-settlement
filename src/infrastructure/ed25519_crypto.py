"""Persistent Ed25519 signing keyring implementing CryptoSignerPort."""

from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from src.domain.enums import ValidationStatus

KEY_ROLES = ("pdp", "pep", "sepa_tool")
KEY_FILE_MODE = 0o600


def _generate_role_keys() -> dict[str, Ed25519PrivateKey]:
    return {role: Ed25519PrivateKey.generate() for role in KEY_ROLES}


def _export_role_keys(keys: dict[str, Ed25519PrivateKey]) -> dict[str, str]:
    return {
        role: key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex() for role, key in keys.items()
    }


def _load_role_keys(key_file: Path) -> dict[str, Ed25519PrivateKey]:
    raw_map = json.loads(key_file.read_text(encoding="utf-8"))
    return {role: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(str(raw_map[role]))) for role in KEY_ROLES}


def _save_role_keys(key_file: Path, keys: dict[str, Ed25519PrivateKey]) -> None:
    key_file.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(_export_role_keys(keys), sort_keys=True)
    key_file.write_text(payload, encoding="utf-8")
    os.chmod(key_file, KEY_FILE_MODE)


def _load_or_save_persistent(key_file: Path) -> dict[str, Ed25519PrivateKey]:
    if key_file.is_file():
        return _load_role_keys(key_file)
    fresh = _generate_role_keys()
    _save_role_keys(key_file, fresh)
    return fresh


def _load_or_create_keys(key_file: Path | None) -> dict[str, Ed25519PrivateKey]:
    if key_file is None:
        return _generate_role_keys()
    return _load_or_save_persistent(key_file)


class Ed25519Keyring:
    """Manages persistent isolated Ed25519 keypairs per VERA trust role."""

    def __init__(self, key_file: Path | None = None) -> None:
        self._keys: dict[str, Ed25519PrivateKey] = _load_or_create_keys(key_file)

    def _private_key(self, key_role: str) -> Ed25519PrivateKey:
        if key_role not in self._keys:
            raise KeyError(f"Unknown signer role: {key_role}")
        return self._keys[key_role]

    def sign_hex(self, key_role: str, payload: bytes) -> str:
        """Sign canonical bytes with the role's Ed25519 private key."""
        signature = self._private_key(key_role).sign(payload)
        return signature.hex()

    def verify_hex(self, key_role: str, payload: bytes, signature_hex: str) -> ValidationStatus:
        """Verify an Ed25519 hex signature against the role's public key."""
        pub: Ed25519PublicKey = self._private_key(key_role).public_key()
        try:
            pub.verify(bytes.fromhex(signature_hex), payload)
        except (InvalidSignature, ValueError):
            return ValidationStatus.INVALID
        return ValidationStatus.VALID

    def public_key_hex(self, key_role: str) -> str:
        """Return raw 32-byte Ed25519 public key encoded as lowercase hex."""
        raw = self._private_key(key_role).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return raw.hex()
