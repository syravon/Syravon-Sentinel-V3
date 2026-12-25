"""Versioned AES-256-GCM field encryption for Sentinel data.

Keys are supplied out-of-band through environment variables; this module never
writes keys to the database or a local key file.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv

_PROJECT_ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=_PROJECT_ROOT / ".env", override=False)

_PREFIX = "syravon:v1:"
_AAD = b"syravon-sentinel-field:v1"


class EncryptionConfigurationError(RuntimeError):
    pass


class DecryptionError(RuntimeError):
    pass


@dataclass(frozen=True)
class KeyRing:
    active_id: str
    keys: dict[str, bytes]


def load_keyring() -> KeyRing | None:
    raw = os.getenv("SYRAVON_DATA_KEYS", "").strip()
    active_id = os.getenv("SYRAVON_ACTIVE_KEY_ID", "").strip()
    if not raw and not active_id:
        return None
    if not raw or not active_id:
        raise EncryptionConfigurationError(
            "Set both SYRAVON_DATA_KEYS and SYRAVON_ACTIVE_KEY_ID"
        )
    try:
        encoded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise EncryptionConfigurationError("SYRAVON_DATA_KEYS must be a JSON object") from exc
    if not isinstance(encoded, dict) or not encoded:
        raise EncryptionConfigurationError("SYRAVON_DATA_KEYS must contain at least one key")
    keys: dict[str, bytes] = {}
    for key_id, value in encoded.items():
        if not isinstance(key_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", key_id):
            raise EncryptionConfigurationError("Key IDs may contain only letters, digits, dot, underscore, and hyphen (max 32 chars)")
        if not isinstance(value, str):
            raise EncryptionConfigurationError("Encryption keys must be base64 strings")
        try:
            key = base64.b64decode(value, validate=True)
        except Exception as exc:
            raise EncryptionConfigurationError(f"Invalid base64 key for {key_id}") from exc
        if len(key) != 32:
            raise EncryptionConfigurationError(f"Key {key_id} must decode to exactly 32 bytes")
        keys[key_id] = key
    if active_id not in keys:
        raise EncryptionConfigurationError("Active key ID is not present in SYRAVON_DATA_KEYS")
    return KeyRing(active_id=active_id, keys=keys)


def generate_key() -> str:
    """Return a cryptographically random 256-bit key as base64."""
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def is_encrypted(value: object) -> bool:
    return isinstance(value, str) and value.startswith(_PREFIX)


def encrypt_text(value: str, *, keyring: KeyRing | None = None) -> str:
    if not isinstance(value, str):
        raise TypeError("Only strings can be encrypted")
    ring = keyring if keyring is not None else load_keyring()
    if ring is None:
        return value
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(ring.keys[ring.active_id]).encrypt(nonce, value.encode("utf-8"), _AAD)
    token = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{_PREFIX}{ring.active_id}:{token}"


def decrypt_text(value: str, *, keyring: KeyRing | None = None) -> str:
    if not is_encrypted(value):
        return value
    ring = keyring if keyring is not None else load_keyring()
    if ring is None:
        raise DecryptionError("Encrypted data exists but no data-encryption keyring is configured")
    try:
        parts = value.split(":", 3)
        if len(parts) != 4 or parts[0] != "syravon":
            raise DecryptionError("Encrypted data has an invalid envelope")
        _, version, key_id, token = parts
        if version != "v1":
            raise DecryptionError("Unsupported encrypted-data version")
        key = ring.keys.get(key_id)
        if key is None:
            raise DecryptionError(f"Required decryption key {key_id!r} is not configured")
        payload = base64.urlsafe_b64decode(token.encode("ascii"))
        if len(payload) < 12 + 16:
            raise DecryptionError("Encrypted data is truncated")
        plaintext = AESGCM(key).decrypt(payload[:12], payload[12:], _AAD)
        return plaintext.decode("utf-8")
    except DecryptionError:
        raise
    except (ValueError, UnicodeDecodeError, InvalidTag) as exc:
        raise DecryptionError("Encrypted data failed integrity or format validation") from exc


def rotate_text(value: str, *, keyring: KeyRing) -> str:
    """Decrypt with any retained key and re-encrypt using the active key."""
    if not is_encrypted(value):
        return encrypt_text(value, keyring=keyring)
    plaintext = decrypt_text(value, keyring=keyring)
    return encrypt_text(plaintext, keyring=keyring)


def main() -> None:
    parser = argparse.ArgumentParser(description="Syravon Sentinel data-key utility")
    parser.add_argument("--generate-key", action="store_true", help="generate a base64 AES-256 key")
    parser.add_argument("--migrate-database", action="store_true", help="encrypt existing plaintext fields")
    parser.add_argument("--rotate-database-keys", action="store_true", help="rotate encrypted fields to the active key")
    parser.add_argument("--i-have-a-backup", action="store_true", help="confirm a verified database backup exists")
    args = parser.parse_args()
    if args.generate_key:
        print(generate_key())
    elif args.migrate_database or args.rotate_database_keys:
        if not args.i_have_a_backup:
            parser.error("Create and verify a database backup first, then pass --i-have-a-backup")
        from . import storage
        storage.init_db()
        result = (storage.migrate_existing_data_to_encrypted() if args.migrate_database
                  else storage.rotate_database_keys())
        print(json.dumps(result, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
