"""Isolated Ed25519 signing keyring implementing CryptoSignerPort."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from src.domain.enums import ValidationStatus

KEY_ROLES = ("pdp", "pep", "sepa_tool")


class Ed25519Keyring:
    """Manages isolated Ed25519 keypairs per VERA trust role."""

    def __init__(self) -> None:
        self._keys: dict[str, Ed25519PrivateKey] = {role: Ed25519PrivateKey.generate() for role in KEY_ROLES}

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
