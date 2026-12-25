# Syravon Sentinel V3.0 — Release Candidate

## Consolidated implementation

- URL query and response-header redaction.
- Safe report metadata and regression tests.
- Versioned AES-256-GCM field-level encryption.
- SQLCipher whole-database encryption integration.
- Environment-based database key configuration.
- Explicit database connection handling and foreign-key enforcement.
- Bounded pagination and malformed persisted JSON handling.
- Operator and optional viewer bearer-token authorization.
- Strict URL input validation and request body size limits.
- Process-local rate limiting and security response headers.
- AES-GCM encrypted database backup and restore using a separate backup key.
- Restore validation and overwrite protection.
- HMAC-SHA256 v2 hash-chained audit events, legacy SHA-256 verification compatibility, and tamper-detection verification.
- Dashboard Content Security Policy hardening.
- Expanded privacy, backup, audit, API, and security regression tests.

## Platform verification

- Kali Linux: Python 3.14.10.
- Windows: Python 3.11.9.
- SQLCipher 4.12.0.
- `sqlcipher3-wheels==0.5.7`.
- Kali Linux pytest suite: 137 passed, 1 non-fatal warning.
- Windows pytest suite: 137 passed, 1 non-fatal warning.
- Python bytecode compilation: passed.
- Dependency consistency check: passed.
- Kali Linux E2E script: dependency check, pytest, and compile checks passed.
- Windows E2E script: dependency check, pytest, and compile checks passed.
- Database integrity and foreign-key checks: passed.
- Encrypted backup and restore security tests: passed.
- Wrong-key, tampered-backup, truncated-backup, and overwrite-protection tests: passed.

The skipped QA check concerns a previously verified backup SHA256 baseline that was not present. It is not reported as a passing check.

## Explicit remaining limitations

1. SQLCipher integration and the full test suite have been verified in Kali Linux and Windows. Actual Parrot OS verification remains outstanding.
2. Database keys are loaded from environment configuration. Native Windows Credential Manager, Linux Secret Service, and managed KMS integrations are not included.
3. Production database migration is a separate operation and has not been authorized by this release validation.
4. Authentication uses a bearer-token operator/viewer model. There are no user accounts, password reset, or server-side sessions.
5. Rate limiting is process-local. Audit writes use thread locking and platform-specific inter-process locking (`fcntl.flock` on POSIX and `msvcrt.locking` on Windows). Windows audit-file access relies on inherited filesystem ACLs; verify restrictive ACLs before deployment. Windows directory-entry durability does not provide the same guarantee as POSIX directory `fsync`.
6. The local audit log is not immutable against a privileged local attacker who can access the HMAC key and rewrite the log.
7. This is a local-first release candidate. Do not expose it to the public internet or an untrusted LAN without additional deployment controls and independent security review.

See `SECURITY_HARDENING.md` for security architecture and deployment considerations.
