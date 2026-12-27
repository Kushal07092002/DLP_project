"""
Application Configuration (Environment-Driven)
----------------------------------------------
Loads settings from environment variables / `.env` file via python-dotenv.
No production secrets are hardcoded here; defaults are clearly marked as
local development fallbacks.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BASE_DIR.parent

# Load root .env first, then backend/.env if present
load_dotenv(PROJECT_ROOT / ".env")
load_dotenv(BASE_DIR / ".env")


class Config:
    """Base Flask configuration."""

    APP_NAME = "SecureData DLP"
    APP_VERSION = "1.0.0"

    # Signing secret for HMAC bearer tokens. Ephemeral random key if unset so
    # production never silently runs with a predictable literal string.
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)

    # Shared API key for Chrome Extension authentication
    EXTENSION_API_KEY = (os.getenv("EXTENSION_API_KEY") or "").strip() or "securedata-dev-extension-key-change-me"

    # Database URI (SQLite default for local dev; normalize Render's postgres:// prefix)
    _default_db = BASE_DIR / "instance" / "securedata.db"
    _raw_db_url = (os.getenv("DATABASE_URL") or "").strip() or f"sqlite:///{_default_db}"
    if _raw_db_url.startswith("postgres://"):
        _raw_db_url = _raw_db_url.replace("postgres://", "postgresql://", 1)
    SQLALCHEMY_DATABASE_URI = _raw_db_url
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = (
        {"pool_pre_ping": True, "pool_recycle": 300}
        if not _raw_db_url.startswith("sqlite:")
        else {}
    )

    # Maximum HTTP request upload size (slightly above 5 MB file limit to allow multipart headers)
    MAX_FILE_SIZE_BYTES = int((os.getenv("MAX_FILE_SIZE_BYTES") or "").strip() or str(5 * 1024 * 1024))
    MAX_CONTENT_LENGTH = MAX_FILE_SIZE_BYTES + 1024 * 1024

    # Restricted CORS origins
    _raw_origins = (os.getenv("ALLOWED_ORIGINS") or "").strip() or (
        "https://dlp-project-ecru.vercel.app,http://localhost:5173,http://127.0.0.1:5173"
    )
    ALLOWED_ORIGINS = [o.strip() for o in _raw_origins.split(",") if o.strip()]

    # Seed defaults (only applied when DB is brand new / no admin exists)
    ADMIN_USERNAME = (os.getenv("ADMIN_USERNAME") or "").strip() or "admin"
    ADMIN_NAME = (os.getenv("ADMIN_NAME") or "").strip() or "Security Administrator"
    ADMIN_DEFAULT_PASSWORD = (os.getenv("ADMIN_DEFAULT_PASSWORD") or "").strip() or "SecureDataAdmin!2026"

    # Optional invite code gating administrator self-signup on public deployments
    SIGNUP_INVITE_CODE = (os.getenv("SIGNUP_INVITE_CODE") or "").strip()

    DATA_RETENTION_DAYS = int((os.getenv("DATA_RETENTION_DAYS") or "").strip() or "90")
    TOKEN_MAX_AGE_SECONDS = int((os.getenv("TOKEN_MAX_AGE_SECONDS") or "").strip() or str(8 * 60 * 60))


class TestConfig(Config):
    """Isolated in-memory database configuration for automated pytest runs."""

    TESTING = True
    SECRET_KEY = "test-secret-key-for-pytest-only"
    EXTENSION_API_KEY = "test-extension-key"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}
    ALLOWED_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]
    ADMIN_USERNAME = "admin"
    ADMIN_DEFAULT_PASSWORD = "TestAdminPassword!1"
    SIGNUP_INVITE_CODE = ""
