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

## Local Setup

### 1. Start the Backend API (`http://127.0.0.1:5001`)
```bash
python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements.txt
backend/.venv/bin/python backend/run.py
```

### 2. Start the Admin Dashboard (`http://localhost:5173`)
```bash
npm --prefix frontend install
npm --prefix frontend run dev
```
Default local credentials (configured via `.env.example`): `admin` / `SecureDataAdmin!2026`

### 3. Load the Chrome Extension
1. Open `chrome://extensions/` and enable **Developer mode**.
2. Click **Load unpacked** and select `extension/`.
3. Click the **SecureData** icon → **Open Test Portal** (`http://127.0.0.1:5001/demo`).

### 4. Run Tests
```bash
PYTHONPATH=backend backend/.venv/bin/pytest backend/tests -v
node --test backend/tests/extension_behavior.test.js
```

---

## Deployment (Render + Vercel + Chrome Extension)

1. **Backend & PostgreSQL (Render)**
   - Deploy via `render.yaml` (Python `3.11.11`, Gunicorn, PostgreSQL `securedata-db`).
   - Configure environment variables:
     - `ADMIN_DEFAULT_PASSWORD` — strong initial admin password
     - `SIGNUP_INVITE_CODE` — invite code required for public sign-up (leave empty only if open sign-up is intended)
     - `ALLOWED_ORIGINS` — `https://<your-vercel-app>.vercel.app`
2. **Admin Dashboard (Vercel)**
   - Import the repo with **Root Directory** set to `frontend` (`frontend/vercel.json` handles SPA routing and `/api` proxying).
   - Set `VITE_API_BASE_URL=https://<your-render-service>.onrender.com` if not proxying through `vercel.json`.
3. **Distribute the Chrome Extension**
   - Administrators can download a pre-configured `.zip` directly from **Settings** in the dashboard, or package one via CLI:
   ```bash
   python3 scripts/package_extension.py \
     --backend-url https://<your-render-service>.onrender.com \
     --api-key "<ORG_EXTENSION_API_KEY>" \
     --output dist/securedata-extension.zip
   ```
   Unzip and load via `chrome://extensions/` → **Developer mode** → **Load unpacked**.

---

## Security Notes
- Designed as a functional prototype, not a commercial enterprise DLP replacement.
- Passwords, hidden inputs, OTP/CVV fields, and keystroke sequences are never collected.
- Raw sensitive values are never persisted to the database or written to logs — metadata only.
- Pattern matching identifies *pattern-like* values (e.g., Aadhaar-like 12-digit numbers, Luhn-passing card-like numbers).
