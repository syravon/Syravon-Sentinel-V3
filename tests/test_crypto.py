import base64
import json

import pytest

from sentinel import crypto


def ring(monkeypatch, active='k1', keys=None):
    keys = keys or {'k1': b'a' * 32}
    monkeypatch.setenv('SYRAVON_DATA_KEYS', json.dumps({k: base64.b64encode(v).decode() for k, v in keys.items()}))
    monkeypatch.setenv('SYRAVON_ACTIVE_KEY_ID', active)
    return crypto.load_keyring()


def test_generated_key_is_256_bit_base64():
    assert len(base64.b64decode(crypto.generate_key(), validate=True)) == 32


def test_encrypt_decrypt_roundtrip(monkeypatch):
    keyring = ring(monkeypatch)
    token = crypto.encrypt_text('private evidence', keyring=keyring)
    assert token.startswith('syravon:v1:k1:')
    assert 'private evidence' not in token
    assert crypto.decrypt_text(token, keyring=keyring) == 'private evidence'


def test_random_nonce_produces_different_ciphertexts(monkeypatch):
    keyring = ring(monkeypatch)
    assert crypto.encrypt_text('same', keyring=keyring) != crypto.encrypt_text('same', keyring=keyring)


def test_tampering_fails_authentication(monkeypatch):
    keyring = ring(monkeypatch)
    token = crypto.encrypt_text('private', keyring=keyring)
    parts = token.rsplit(':', 1)
    changed = parts[0] + ':' + ('A' if parts[1][0] != 'A' else 'B') + parts[1][1:]
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_text(changed, keyring=keyring)


def test_missing_key_fails_closed(monkeypatch):
    first = ring(monkeypatch)
    token = crypto.encrypt_text('private', keyring=first)
    second = ring(monkeypatch, active='k2', keys={'k2': b'b' * 32})
    with pytest.raises(crypto.DecryptionError, match='Required decryption key'):
        crypto.decrypt_text(token, keyring=second)


def test_rotation_uses_new_active_key(monkeypatch):
    old = ring(monkeypatch)
    token = crypto.encrypt_text('private', keyring=old)
    new = ring(monkeypatch, active='k2', keys={'k1': b'a' * 32, 'k2': b'b' * 32})
    rotated = crypto.rotate_text(token, keyring=new)
    assert rotated.startswith('syravon:v1:k2:')
    assert crypto.decrypt_text(rotated, keyring=new) == 'private'


def test_keyring_requires_active_key(monkeypatch):
    monkeypatch.setenv('SYRAVON_DATA_KEYS', '{}')
    monkeypatch.setenv('SYRAVON_ACTIVE_KEY_ID', 'missing')
    with pytest.raises(crypto.EncryptionConfigurationError):
        crypto.load_keyring()
