# SecureData – Browser-Based Data Loss Prevention System

> *Protecting sensitive information before it leaves the organization.*

SecureData is a browser-based Data Loss Prevention (DLP) system combining a Chrome Extension (Manifest V3), a Flask REST API with a rule-based detection and policy engine, and a React Admin Dashboard backed by SQLite or PostgreSQL.

---

## Architecture Overview

```mermaid
flowchart LR
    Emp["Employee Browser"] --> Ext["Chrome Extension (MV3)"]
    Ext -->|"X-Extension-Key"| API["Flask REST API"]
    API --> Det["Detection & File Scanner"]
    Det --> Risk["Risk Engine (0-100)"]
    Risk --> Pol["Policy Engine"]
    Pol --> DB[("SQLite / PostgreSQL (Metadata Only)")]
    DB --> Dash["React Admin Dashboard"]
    Dash -->|"Bearer Token"| API
```

### Project Structure
- **`extension/`** — Chrome Extension (Manifest V3) with capture-phase form submission, file upload, and clipboard `paste` scanning (including `contenteditable` editors, iframes, and Shadow DOM inputs), strict password/OTP/CVV exclusion, Shadow-DOM warning/block modals, offline fallback, and minimal permissions (`["storage"]`).
- **`backend/`** — Modular Flask REST API with regex/keyword detection, safe multi-format file scanning (`TXT`, `CSV`, `PDF`, `XLSX`), deduplicated 0–100 risk scoring, configurable policy evaluation, PBKDF2-SHA256 admin authentication with optional invite-gated sign-up (`SIGNUP_INVITE_CODE`), multi-tenant organization isolation, audit CSV export, and SQLAlchemy ORM (SQLite locally, PostgreSQL in production).
- **`frontend/`** — React + Vite + Tailwind + Lucide + Recharts Admin Dashboard covering Overview, Incidents, Policies, Detection Rules, Audit Logs, and Settings.
- **`demo/`** — Test upload portal (`demo_upload_page.html`, also served at `GET /demo`), sample file generator, and API scenario runner.
- **`scripts/package_extension.py`** — CLI script to package a pre-configured `dist/securedata-extension.zip` targeting a deployed backend URL.

---


## Security Notes
- Designed as a functional prototype, not a commercial enterprise DLP replacement.
- Passwords, hidden inputs, OTP/CVV fields, and keystroke sequences are never collected.
- Raw sensitive values are never persisted to the database or written to logs — metadata only.
- Pattern matching identifies *pattern-like* values (e.g., Aadhaar-like 12-digit numbers, Luhn-passing card-like numbers).
