# 🛡️ SYRAVON SENTINEL V3

![Syravon Sentinel Banner](assets/syravon-sentinel-banner.png)

<p align="center">
  **Local-First Passive Web Security Assessment Platform**
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-3.0.0-00c8ff?style=for-the-badge" alt="Version"/>
  <img src="https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python" alt="Python"/>
  <img src="https://img.shields.io/badge/FastAPI-Framework-009688?style=for-the-badge&logo=fastapi" alt="FastAPI"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="MIT License"/>
  <img src="https://img.shields.io/badge/Release-Stable%20Local--First-success?style=for-the-badge" alt="Release"/>
</p>

<p align="center">
  <a href="https://github.com/syravon/Syravon-Sentinel-V3/releases/tag/v3.0.0">Download V3.0.0</a> •
  <a href="https://github.com/syravon/Syravon-Sentinel-V3/issues">Report an Issue</a> •
  <a href="https://github.com/syravon/Syravon-Sentinel-V3/releases">All Releases</a>
</p>

---

## 🔍 About the Project

**Syravon Sentinel** is a Python-based, local-first passive web security assessment dashboard and CLI designed for authorized security assessments.

It performs a single bounded HTTP request to an explicitly authorized target and reports observations about HTTP security headers and cookie attributes.

The platform combines a FastAPI dashboard, controlled scanning scope, encrypted local storage, audit logging, backup and restore capabilities, and optional AI-assisted summaries.

> **Important:** Sentinel is a passive assessment tool, not a full penetration-testing framework. Findings are observations, not proof of exploitability, and require manual validation.

## ✨ Key Features

### 🌐 Passive Web Security Assessment
- Single bounded HTTP request per assessment.
- HTTP security-header observations.
- Cookie security attribute observations.
- HTTPS and transport security checks.
- No crawling, exploit payloads, or active exploitation.

### 🎯 Authorized Scan Scope
- Exact-host allowlist enforcement.
- DNS resolution and resolved-IP validation.
- IP-pinned HTTP transport.
- TLS certificate verification.
- Redirects are not followed.
- Public and internal host authorization controls.

### 🔐 Authentication and API Security
- Operator bearer-token authentication.
- Optional read-only viewer token.
- Minimum 32-character token requirement.
- Request body size limits.
- URL schema validation.
- Security response headers and Content Security Policy.
- Generic server error responses.

### 🗄️ Encrypted Storage
- SQLCipher whole-database encryption integration.
- Parameterized database queries.
- Bounded scan-history pagination.
- Optional AES-256-GCM field-level encryption.
- Explicit database connection cleanup.

*SQLCipher integration was verified in the Kali Linux build environment. Refer to SECURITY_HARDENING.md for platform and deployment limitations.*

### 🧾 Audit Logging
- HMAC-SHA256 v2 audit records.
- Legacy SHA-256 verification support.
- Thread locking.
- Linux inter-process file locking.
- Audit-chain verification.

### 💾 Backup and Restore
- Encrypted database backup.
- AES-256-GCM backup protection.
- Separate backup encryption key.
- Restore validation.
- Existing destination files are not overwritten.

### 🤖 AI-Assisted Analysis
- Optional AI-generated assessment summaries.
- Ollama as the default provider.
- Optional cloud AI provider.
- Sensitive data redaction.
- Bounded AI input with untrusted-data instructions.

---

## 🖥️ Technology Stack

| Component | Technology |
|---|---|
| Language | Python |
| Web framework | FastAPI |
| ASGI server | Uvicorn |
| Database | SQLCipher |
| Encryption | AES-256-GCM |
| Audit integrity | HMAC-SHA256 |
| HTTP client | Requests |
| Testing | Pytest |
| Dashboard | HTML, CSS, JavaScript |
| AI integration | Ollama / optional cloud provider |

## ⚙️ Requirements

- Python 3.11 or newer recommended.
- Windows 10/11, Kali Linux, or Parrot OS.
- pip package manager.
- Network connectivity to explicitly authorized assessment targets.

---

## 🚀 Installation

### Linux — Kali Linux / Parrot OS

Clone the repository:

```bash
git clone https://github.com/syravon/Syravon-Sentinel-V3.git
cd Syravon-Sentinel-V3
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt -r requirements-dev.txt
```

Create your local configuration:

```bash
cp .env.example .env
```

Configure the required secrets and authorized scan scope before starting the application.

### Windows — PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip

pip install -r requirements.txt
pip install -r requirements-dev.txt

Copy-Item .env.example .env
```

---

## 🔑 Security Configuration

### 1. Generate an audit HMAC key

```bash
python -c 'import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())'
```

Add the generated value to `.env`:

```dotenv
SYRAVON_AUDIT_HMAC_KEY=YOUR_GENERATED_KEY
```

### 2. Generate operator and viewer tokens

```bash
python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Configure separate tokens:

```dotenv
SYRAVON_OPERATOR_TOKEN=YOUR_OPERATOR_TOKEN
SYRAVON_VIEWER_TOKEN=YOUR_VIEWER_TOKEN
```

The legacy `SYRAVON_API_TOKEN` is also supported as the operator token.

Keep all keys and tokens private. Never commit `.env` to GitHub.

### 3. Configure authorized hosts

Example:

```dotenv
SYRAVON_PUBLIC_HOSTS=example.org
SYRAVON_INTERNAL_HOSTS=
SYRAVON_INTERNAL_CIDRS=
```

Important:
- Use exact hostnames.
- Wildcard host entries are not supported.
- Missing authorization configuration denies scans.
- Internal hosts require appropriate private CIDR authorization.

Only add assets for which you have explicit permission to conduct security assessments.

---

## ▶️ Start the Dashboard

Start the application locally:

```bash
python -m uvicorn sentinel.api:app --host 127.0.0.1 --port 8001
```

Open:

```text
http://127.0.0.1:8001
```

Enter your configured API token in the dashboard token field and select **Save token for this tab**.

The dashboard stores the token in browser `sessionStorage` for the current tab.

**Do not bind this development deployment to `0.0.0.0` or expose it to an untrusted network.**

---

## 🔐 Optional Field-Level Encryption

Generate a field-encryption key:

```bash
python -m sentinel.crypto --generate-key
```

Configure the returned Base64 key in `.env`:

```dotenv
SYRAVON_DATA_KEYS={"key-2026-01":"BASE64_KEY_HERE"}
SYRAVON_ACTIVE_KEY_ID=key-2026-01
```

Before migrating existing plaintext rows, stop the application and create a verified backup.

```bash
python -m sentinel.crypto --migrate-database --i-have-a-backup
```

Refer to the project documentation before performing key rotation or database migration.

---

## 💾 Backup and Restore

Generate a separate backup key:

```bash
python -m sentinel.backup --generate-key
```

Configure the returned key as:

```dotenv
SYRAVON_BACKUP_KEY=YOUR_BACKUP_KEY
```

Create an encrypted backup:

```bash
python -m sentinel.backup --create ./sentinel.db ./backups/sentinel.backup.enc
```

Restore to a new destination:

```bash
python -m sentinel.backup --restore ./backups/sentinel.backup.enc ./restore-test/sentinel.db
```

Store backup keys separately from backup files and test restoration regularly.

---

## 🧾 Audit Verification

Verify the local audit chain:

```bash
python -m sentinel.audit --verify
```

Audit records are stored in:

```text
sentinel_audit.jsonl
```

The audit HMAC key must be protected separately from the audit log.

---

## 🧪 Run Tests

Install development dependencies:

```bash
pip install -r requirements-dev.txt
```

Run the test suite:

```bash
python -m pytest -q
```

Compile-check the project:

```bash
python -m compileall -q sentinel tests
```

### End-to-End Checks

Parrot / Linux:

```bash
bash scripts/e2e_parrot.sh
```

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/e2e_windows.ps1
```

---

## 📁 Project Structure

```text
Syravon-Sentinel-V3/
│
├── assets/
│   └── syravon-sentinel-banner.png
│
├── sentinel/
│   ├── static/
│   │   └── index.html
│   ├── __init__.py
│   ├── __main__.py
│   ├── ai.py
│   ├── api.py
│   ├── audit.py
│   ├── backup.py
│   ├── cli.py
│   ├── config.py
│   ├── crypto.py
│   ├── db_engine.py
│   ├── findings.py
│   ├── qa.py
│   ├── redaction.py
│   ├── scanner.py
│   ├── storage.py
│   └── transport.py
│
├── tests/
├── scripts/
│   ├── e2e_parrot.sh
│   └── e2e_windows.ps1
│
├── .env.example
├── .gitignore
├── LICENSE
├── README.md
├── RELEASE_NOTES_V3.md
├── SECURITY_HARDENING.md
├── pytest.ini
├── requirements.txt
└── requirements-dev.txt
```

---

## ⚠️ Security Scope and Limitations

Syravon Sentinel V3.0 is a **Stable Local-First Release**, not a hardened internet-facing production service.

Known limitations:

- It does not crawl websites or perform active exploit testing.
- It does not provide authenticated target sessions.
- Rate limiting is process-local and in-memory.
- Authentication uses bearer tokens, not multi-user accounts or granular RBAC.
- There is no native OS key-vault integration.
- Local audit logs are not immutable against a privileged attacker with access to the HMAC key.
- SQLCipher does not protect a compromised running host or an unlocked database key.
- Cloud AI providers receive sanitized report content when configured.

Before any network deployment, use appropriate TLS, reverse-proxy controls, external rate limiting, secure secret management, monitoring, tested backups, and an independent security review.

See [SECURITY_HARDENING.md](SECURITY_HARDENING.md) for additional details.

---

## 📦 Official Release

**Current Version:** `v3.0.0`

**Release:** Stable Local-First Release

[Download Syravon Sentinel V3.0.0](https://github.com/syravon/Syravon-Sentinel-V3/releases/tag/v3.0.0)

---

## 📜 License

Syravon Sentinel V3.0 is released under the **MIT License**.

You are permitted to:

- Use the software commercially or privately.
- Modify and adapt the source code.
- Distribute original or modified copies.
- Include the software in other projects.

The copyright notice and MIT License text must be retained in copies or substantial portions of the software.

See the [LICENSE](LICENSE) file for the complete license terms.

**Copyright © 2026 Syravon Cybersecurity.**

SPDX-License-Identifier: MIT

---

## 👨‍💻 Developer

**SYRAVON Cybersecurity**

- **GitHub Profile:** https://github.com/syravon
- **Project Repository:** https://github.com/syravon/Syravon-Sentinel-V3
- **Official Release:** https://github.com/syravon/Syravon-Sentinel-V3/releases/tag/v3.0.0

---

<p align="center">
  Made with ❤️ by <strong>SYRAVON Cybersecurity</strong>
</p>

<p align="center">
  *Built for controlled, authorized, and responsible security assessment.*
</p>
