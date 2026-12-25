# Syravon Sentinel V3.0 — Security hardening notes

## Database-at-rest encryption

This release integrates SQLCipher for whole-database encryption at rest.

- SQLCipher 4.12.0 was verified in the Kali Linux build environment.
- The Python dependency is pinned to `sqlcipher3-wheels==0.5.7`.
- The database key is loaded from environment configuration.
- The application must use the SQLCipher-enabled database connection layer.
- AES-256-GCM field-level encryption remains available as an additional protection layer for selected sensitive values.

SQLCipher protects database pages while the database is closed. It does not protect data from a compromised host or an attacker who can access the running application and its unlocked database key.

Do not assume that changing a standard SQLite connection to SQLCipher automatically encrypts an existing database. Existing databases require a controlled migration and verification procedure.

Production database migration is separate from this isolated release validation. Do not migrate a production database without a verified backup, recovery plan, and explicit authorization.

## Key management

- Database keys are supplied through environment configuration.
- Backup encryption uses a separate `SYRAVON_BACKUP_KEY`.
- HMAC audit records use a separate `SYRAVON_AUDIT_HMAC_KEY`; do not reuse database or backup keys.
- Never commit `.env`, database keys, backup keys, API tokens, or other credentials.
- Keep environment files restricted to the application owner.
- Use a deployment secret manager or OS credential vault for production deployments.
- Database key rotation and backup-key rotation must follow a separately tested recovery procedure.

## API authentication and authorization

`SYRAVON_OPERATOR_TOKEN` (or the supported legacy `SYRAVON_API_TOKEN`) grants operator access.

Optional `SYRAVON_VIEWER_TOKEN` grants read-only access to history and reports.

- Tokens must be at least 32 characters.
- Operator and viewer tokens must be distinct.
- Scan, AI-summary, and finding-status mutation require operator authorization.
- Health and dashboard shell remain public; dashboard data APIs require authentication.

## Content Security Policy

- Dashboard inline script/style blocks use a per-response nonce.
- Inline event-handler attributes use delegated event listeners.
- `unsafe-inline` is not present in `script-src` or `style-src`.
- Inline style attributes were removed in favor of stylesheet classes.

## Request body limits

The ASGI body limiter caps request bodies at 1 MiB while reading streamed or chunked bodies, independent of Content-Length.

## Backup and restore validation

The isolated QA suite verifies encrypted backup and restore behavior, including:

- Successful encrypted backup and restore.
- Data comparison after restore.
- Wrong backup-key rejection.
- Tampered backup rejection.
- Truncated backup rejection.
- Existing destination overwrite protection.
- Database integrity and foreign-key checks.

These tests use isolated temporary databases and do not authorize destructive operations against a production database.

## Platform verification

The SQLCipher integration and QA suite were verified in the Kali Linux build environment using Python 3.14.

Windows and Parrot OS end-to-end scripts are provided:

- `scripts/e2e_windows.ps1`
- `scripts/e2e_parrot.sh`

Their presence does not mean those platforms have been independently verified for this release. Run and record platform-specific tests before claiming support as verified.

## Audit log integrity

- New audit records use HMAC-SHA256 v2 with the dedicated `SYRAVON_AUDIT_HMAC_KEY`.
- Legacy SHA-256 records remain verifiable for backward compatibility.
- Audit writes use thread locking and platform-specific inter-process locking: `fcntl.flock` on POSIX and `msvcrt.locking` on Windows.
- On POSIX, audit and lock files are created with owner-only mode `0600`.
- On Windows, the application does not set POSIX-style `0600` permissions. Access depends on inherited Windows filesystem ACLs. Administrators must verify that the audit directory and its files are writable only by the intended application identity and authorized administrators.
- HMAC verification depends on protecting the HMAC key separately from the log.
- A privileged attacker who can access the HMAC key and rewrite the log may recreate a valid chain. The local log is not immutable or WORM storage.
- Keep independent, access-controlled audit evidence backups or checkpoints.

## Deployment limitations

This is a local-first release candidate, not a hardened multi-user internet-facing service.

Before network deployment, configure TLS, reverse-proxy controls, external rate limiting, managed secrets, monitoring, secure backups, and an independent security review.

Rate limiting is process-local. Audit writes use thread locking and platform-specific inter-process locking (`fcntl.flock` on POSIX and `msvcrt.locking` on Windows), but the local audit log is not immutable against a privileged attacker who can access its HMAC key and rewrite it.
- On Windows, directory-entry durability is not equivalent to POSIX directory `fsync`; file contents are flushed before publication, but the application does not claim the same directory-entry durability guarantee.
