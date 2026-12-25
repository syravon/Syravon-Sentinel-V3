import base64
import secrets
import sqlite3
import os

import pytest

from sentinel import db_engine


def _key():
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def test_missing_database_key_fails_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("SYRAVON_DB_KEY", raising=False)
    with pytest.raises(db_engine.DatabaseEncryptionError):
        db_engine.connect_database(tmp_path / "new.db")


def test_invalid_base64_key_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SYRAVON_DB_KEY", "not-valid-base64!")
    with pytest.raises(db_engine.DatabaseEncryptionError):
        db_engine.connect_database(tmp_path / "new.db")


def test_wrong_length_key_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "SYRAVON_DB_KEY",
        base64.b64encode(b"short").decode("ascii"),
    )
    with pytest.raises(db_engine.DatabaseEncryptionError):
        db_engine.connect_database(tmp_path / "new.db")


def test_plaintext_sqlite_is_rejected_without_modification(tmp_path, monkeypatch):
    path = tmp_path / "plain.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE sample (value TEXT)")
    conn.execute("INSERT INTO sample VALUES ('keep-me')")
    conn.commit()
    conn.close()

    before = path.read_bytes()
    monkeypatch.setenv("SYRAVON_DB_KEY", _key())

    with pytest.raises(
        db_engine.DatabaseEncryptionError,
        match="Plaintext SQLite",
    ):
        db_engine.connect_database(path)

    assert path.read_bytes() == before


def test_new_database_is_sqlcipher_encrypted(tmp_path, monkeypatch):
    path = tmp_path / "encrypted.db"
    monkeypatch.setenv("SYRAVON_DB_KEY", _key())

    conn = db_engine.connect_database(path)
    conn.execute("CREATE TABLE sample (value TEXT)")
    conn.execute("INSERT INTO sample VALUES ('encrypted-value')")
    conn.commit()
    conn.close()

    assert path.read_bytes()[:16] != b"SQLite format 3\\x00"

    conn = db_engine.connect_database(path, readonly=True)
    try:
        assert conn.execute(
            "SELECT value FROM sample"
        ).fetchone()[0] == "encrypted-value"
    finally:
        conn.close()


def test_wrong_key_cannot_open_encrypted_database(tmp_path, monkeypatch):
    path = tmp_path / "encrypted.db"
    monkeypatch.setenv("SYRAVON_DB_KEY", _key())

    conn = db_engine.connect_database(path)
    conn.execute("CREATE TABLE sample (value TEXT)")
    conn.commit()
    conn.close()

    monkeypatch.setenv("SYRAVON_DB_KEY", _key())
    with pytest.raises(db_engine.DatabaseEncryptionError):
        db_engine.connect_database(path, readonly=True)


def test_readonly_missing_database_does_not_create_file(tmp_path, monkeypatch):
    path = tmp_path / "missing.db"
    monkeypatch.setenv("SYRAVON_DB_KEY", _key())

    with pytest.raises(FileNotFoundError):
        db_engine.connect_database(path, readonly=True)

    assert not path.exists()

def _windows_acl_details(path):
    import json
    import shutil
    import subprocess

    powershell = shutil.which("powershell.exe") or shutil.which("powershell")
    if not powershell:
        raise RuntimeError("Windows PowerShell was not found")

    encoded_path = base64.b64encode(
        str(path).encode("utf-16le")
    ).decode("ascii")

    script = r"""
    $p = [System.Text.Encoding]::Unicode.GetString(
        [System.Convert]::FromBase64String($env:ACL_PATH)
    )
    $acl = Get-Acl -LiteralPath $p
    $rules = @($acl.Access | ForEach-Object {
        $sid = $_.IdentityReference.Translate(
            [System.Security.Principal.SecurityIdentifier]
        ).Value
        [pscustomobject]@{
            sid = $sid
            rights = [int]$_.FileSystemRights
            type = [string]$_.AccessControlType
            inherited = [bool]$_.IsInherited
            inheritance = [string]$_.InheritanceFlags
        }
    })
    [pscustomobject]@{
        protected = [bool]$acl.AreAccessRulesProtected
        rules = $rules
    } | ConvertTo-Json -Depth 5 -Compress
    """

    env = os.environ.copy()
    env["ACL_PATH"] = encoded_path

    result = subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
        env=env,
    )
    return json.loads(result.stdout.strip())


def _assert_windows_inheritance(parent, child, child_is_directory):
    parent_acl = _windows_acl_details(parent)
    child_acl = _windows_acl_details(child)

    assert child_acl["protected"] is False, (
        f"ACL inheritance disabled: {child}"
    )

    parent_rules = parent_acl["rules"]
    child_rules = child_acl["rules"]

    assert child_rules, f"No ACL rules found: {child}"
    assert all(rule["inherited"] for rule in child_rules), (
        f"Explicit ACL entry found: {child}"
    )

    expected = set()
    for rule in parent_rules:
        flags = rule["inheritance"]
        applies = (
            "ContainerInherit" in flags or "ObjectInherit" in flags
            if child_is_directory
            else "ObjectInherit" in flags
        )
        if applies:
            expected.add((
                rule["sid"], rule["rights"], rule["type"]
            ))

    actual = {
        (rule["sid"], rule["rights"], rule["type"])
        for rule in child_rules
    }

    assert expected, f"No inheritable parent ACEs found: {parent}"
    assert expected.issubset(actual), (
        f"Child ACL does not contain all expected inherited parent ACEs: {child}"
    )


def test_new_database_and_parent_directories_are_restrictive(
    tmp_path, monkeypatch
):
    path = tmp_path / "private" / "nested" / "sentinel.db"
    monkeypatch.setenv("SYRAVON_DB_KEY", _key())

    conn = db_engine.connect_database(path)
    conn.close()

    assert path.is_file()

    if os.name == "posix":
        import stat

        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0
        for directory in (path.parent, path.parent.parent):
            assert stat.S_IMODE(directory.stat().st_mode) & 0o077 == 0

    elif os.name == "nt":
        _assert_windows_inheritance(
            tmp_path, path.parent.parent, True
        )
        _assert_windows_inheritance(
            path.parent.parent, path.parent, True
        )
        _assert_windows_inheritance(
            path.parent, path, False
        )

    else:
        raise AssertionError(
            f"Unsupported permission platform: {os.name}"
        )


def test_existing_database_permissions_are_not_changed(
    tmp_path, monkeypatch
):
    path = tmp_path / "existing.db"
    monkeypatch.setenv("SYRAVON_DB_KEY", _key())

    conn = db_engine.connect_database(path)
    conn.execute("CREATE TABLE sample (value TEXT)")
    conn.commit()
    conn.close()

    if os.name == "posix":
        import stat

        path.chmod(0o640)
        before = stat.S_IMODE(path.stat().st_mode)

        conn = db_engine.connect_database(path)
        conn.close()

        after = stat.S_IMODE(path.stat().st_mode)
        assert before == 0o640
        assert after == before

    elif os.name == "nt":
        before = _windows_acl_details(path)

        conn = db_engine.connect_database(path)
        conn.close()

        after = _windows_acl_details(path)
        assert after == before, "Existing database ACL was changed"

    else:
        raise AssertionError(
            f"Unsupported permission platform: {os.name}"
        )
