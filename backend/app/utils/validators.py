"""
Input & File Validation Utilities
---------------------------------
What this module does:
    Validates incoming REST API payloads and uploaded files (extension, MIME
    type, file size, non-empty check, and magic-byte signature verification).

Why it is required:
    Centralizing validation keeps route handlers thin and enforces strict
    allowlist security before any data reaches parsers or the database.
"""

from __future__ import annotations

import re
from typing import Any

from app.utils.sanitizers import normalize_domain, sanitize_filename

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({"txt", "csv", "pdf", "xlsx"})
ALLOWED_ACTIONS: frozenset[str] = frozenset({"ALLOW", "WARN", "BLOCK"})
ALLOWED_STATUSES: frozenset[str] = frozenset({"Open", "Investigating", "Resolved", "False Positive"})
ALLOWED_EVENT_TYPES: frozenset[str] = frozenset({"form_submit", "file_upload", "paste", "manual_scan"})

ALLOWED_MIME_TYPES: dict[str, frozenset[str]] = {
    "txt": frozenset({"text/plain", "application/octet-stream", ""}),
    "csv": frozenset({"text/csv", "application/csv", "text/plain", "application/vnd.ms-excel", "application/octet-stream", ""}),
    "pdf": frozenset({"application/pdf", "application/octet-stream", ""}),
    "xlsx": frozenset(
        {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "application/zip",
            "application/octet-stream",
            "",
        }
    ),
}

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


class ValidationError(ValueError):
    """Raised when an API request payload or uploaded file fails validation."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def get_file_extension(filename: str) -> str:
    """Return lowercase extension without leading dot, or empty string."""
    if "." not in filename:
        return ""
    return filename.rsplit(".", 1)[1].lower().strip()


def validate_uploaded_file(
    raw_bytes: bytes,
    filename: str | None,
    mimetype: str | None,
    max_size_bytes: int = 5 * 1024 * 1024,
) -> dict[str, Any]:
    """
    Validate an uploaded file against size, extension, MIME, and magic bytes.

    Security considerations:
        Relying on filename extension alone allows disguised executables to
        bypass filters. Checking magic bytes (`%PDF-` for PDF, `PK\\x03\\x04`
        for XLSX, and absence of null bytes for TXT/CSV) prevents spoofing.
    """
    safe_name = sanitize_filename(filename)
    ext = get_file_extension(safe_name)
    mime = (mimetype or "").split(";")[0].strip().lower()
    size = len(raw_bytes)

    if size == 0:
        raise ValidationError(f"Uploaded file '{safe_name}' is empty (0 bytes).", 400)

    if size > max_size_bytes:
        limit_mb = max_size_bytes / (1024 * 1024)
        raise ValidationError(
            f"Uploaded file '{safe_name}' exceeds maximum size of {limit_mb:.1f} MB.",
            413,
        )

    if ext not in ALLOWED_EXTENSIONS:
        raise ValidationError(
            f"Unsupported file format '.{ext or 'unknown'}'. Allowed formats: TXT, CSV, PDF, XLSX.",
            400,
        )

    if mime not in ALLOWED_MIME_TYPES[ext]:
        raise ValidationError(
            f"MIME type '{mime}' is not permitted for '.{ext}' files.",
            400,
        )

    # Magic-byte verification to catch renamed/disguised binary payloads
    if ext == "pdf" and not raw_bytes.startswith(b"%PDF-"):
        raise ValidationError("File content does not match valid PDF signature (%PDF-).", 400)

    if ext == "xlsx" and not raw_bytes.startswith(b"PK\x03\x04"):
        raise ValidationError("File content does not match valid XLSX/ZIP signature.", 400)

    if ext in {"txt", "csv"} and b"\x00" in raw_bytes[:4096]:
        raise ValidationError(f"File '{safe_name}' contains binary null bytes and is not valid {ext.upper()}.", 400)

    return {
        "file_name": safe_name,
        "file_type": ext,
        "file_size": size,
        "mime_type": mime,
    }


def validate_scan_text_payload(data: Any) -> dict[str, Any]:
    """Validate POST /api/scan/text JSON payload."""
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a JSON object.")

    text = data.get("text", "")
    if not isinstance(text, str):
        raise ValidationError("'text' must be a string.")

    # Guard against excessively large text payloads consuming CPU in regex scans
    if len(text) > 500_000:
        raise ValidationError("'text' exceeds maximum length of 500,000 characters.", 413)

    event_type = str(data.get("event_type", "form_submit")).strip().lower()
    if event_type not in ALLOWED_EVENT_TYPES:
        event_type = "form_submit"

    employee_code = str(data.get("employee_code", "EMP-1001")).strip()[:64] or "EMP-1001"
    website = normalize_domain(data.get("website", "")) or "unknown"

    file_name = sanitize_filename(data["file_name"]) if data.get("file_name") else None
    file_size = data.get("file_size")
    if file_size is not None:
        try:
            file_size = max(0, int(file_size))
        except (TypeError, ValueError):
            file_size = None

    return {
        "text": text,
        "website": website,
        "event_type": event_type,
        "employee_code": employee_code,
        "record_event": bool(data.get("record_event", True)),
        "file_name": file_name,
        "file_size": file_size,
    }


def validate_domain_list(domains: Any, field_name: str) -> list[str]:
    """Normalize and validate a list of domain names."""
    if not isinstance(domains, list):
        raise ValidationError(f"'{field_name}' must be a list of domain names.")

    cleaned: list[str] = []
    seen: set[str] = set()
    for item in domains:
        if not isinstance(item, str):
            continue
        domain = normalize_domain(item)
        if not domain:
            continue
        if not _DOMAIN_RE.match(domain):
            raise ValidationError(f"Invalid domain format '{item}' in '{field_name}'.")
        if domain not in seen:
            seen.add(domain)
            cleaned.append(domain)
    return cleaned


def validate_keyword_list(keywords: Any) -> list[str]:
    """Normalize and deduplicate confidential keywords."""
    if not isinstance(keywords, list):
        raise ValidationError("'confidential_keywords' must be a list of strings.")

    cleaned: list[str] = []
    seen: set[str] = set()
    for kw in keywords:
        if not isinstance(kw, str):
            continue
        val = kw.strip().lower()
        if len(val) < 2:
            raise ValidationError("Confidential keywords must be at least 2 characters long.")
        if len(val) > 80:
            raise ValidationError("Confidential keywords must be 80 characters or fewer.")
        if val not in seen:
            seen.add(val)
            cleaned.append(val)
    return cleaned


def validate_policy_config_payload(data: Any) -> dict[str, Any]:
    """Validate PUT /api/policies/config JSON payload."""
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a JSON object.")

    result: dict[str, Any] = {}

    if "risk_thresholds" in data:
        rt = data["risk_thresholds"]
        if not isinstance(rt, dict):
            raise ValidationError("'risk_thresholds' must be an object.")
        try:
            warn_t = int(rt.get("warn_threshold", 20))
            block_t = int(rt.get("block_threshold", 50))
            domain_w = int(rt.get("restricted_domain_weight", 30))
        except (TypeError, ValueError) as exc:
            raise ValidationError("Risk thresholds must be integers.") from exc

        if not (1 <= warn_t <= 99):
            raise ValidationError("'warn_threshold' must be between 1 and 99.")
        if not (2 <= block_t <= 100):
            raise ValidationError("'block_threshold' must be between 2 and 100.")
        if warn_t >= block_t:
            raise ValidationError("'warn_threshold' must be strictly lower than 'block_threshold'.")
        if not (0 <= domain_w <= 100):
            raise ValidationError("'restricted_domain_weight' must be between 0 and 100.")

        result["risk_thresholds"] = {
            "warn_threshold": warn_t,
            "block_threshold": block_t,
            "restricted_domain_weight": domain_w,
        }

    if "confidential_keywords" in data:
        result["confidential_keywords"] = validate_keyword_list(data["confidential_keywords"])

    if "approved_websites" in data:
        result["approved_websites"] = validate_domain_list(data["approved_websites"], "approved_websites")

    if "restricted_websites" in data:
        result["restricted_websites"] = validate_domain_list(data["restricted_websites"], "restricted_websites")

    return result
