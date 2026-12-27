"""
Sanitization Helpers (Zero-PII Logging & Safe Domain Normalization)
-------------------------------------------------------------------
What this module does:
    - Redacts sensitive pattern-like values from text before anything enters
      application logs or error strings.
    - Normalizes URLs/hostnames into clean lowercase domain names for reliable
      policy allow/restrict matching.
    - Sanitizes filenames so path traversal sequences cannot escape temp storage.

Security considerations:
    - Prevents accidental PII leakage through debug traces or HTTP error logs.
    - Strips userinfo, paths, queries, and ports before domain comparison.
"""

from __future__ import annotations

import os
import re
from urllib.parse import urlparse

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_RE = re.compile(r"(?<!\d)(?:[3-6]\d{3}[\s-]?)(?:\d{4}[\s-]?){2}\d{1,7}(?!\d)")
_AADHAAR_RE = re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_PHONE_IN_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?|91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|passcode|api[_ -]?key|secret[_ -]?key|"
    r"access[_ -]?token|auth[_ -]?token|client[_ -]?secret)\s*([:=])\s*\S+"
)


def sanitize_for_log(value: str) -> str:
    """
    Mask sensitive pattern-like substrings before writing messages to logs.

    Inputs:
        value: Arbitrary string that may accidentally contain user data.
    Returns:
        Redacted string safe for structured application logs.
    """
    if not value:
        return ""
    redacted = _CARD_RE.sub("[REDACTED_CARD]", str(value))
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    redacted = _AADHAAR_RE.sub("[REDACTED_AADHAAR]", redacted)
    redacted = _PHONE_IN_RE.sub("[REDACTED_PHONE]", redacted)
    redacted = _SECRET_RE.sub(r"\1\2 [REDACTED_SECRET]", redacted)
    return redacted


def normalize_domain(raw_value: str | None) -> str:
    """
    Extract a lowercase hostname without scheme, port, path, or trailing dot.

    Examples:
        "https://Sub.Pastebin.COM:443/raw/abc" -> "sub.pastebin.com"
        "pastebin.com/" -> "pastebin.com"
        "localhost:5173" -> "localhost"
    """
    if not raw_value:
        return ""
    candidate = str(raw_value).strip().lower()
    if not candidate:
        return ""

    # Prepend scheme if caller supplied a bare hostname so urlparse parses host cleanly
    if "://" not in candidate:
        candidate = f"http://{candidate}"

    parsed = urlparse(candidate)
    host = (parsed.hostname or "").strip().rstrip(".")
    return host


def sanitize_filename(filename: str | None) -> str:
    """
    Return a safe basename stripped of directory traversal characters.

    Why required:
        User-controlled filenames may include '../' or null bytes. Taking only
        the basename and restricting characters prevents path traversal bugs.
    """
    if not filename:
        return "unnamed_file"
    base = os.path.basename(str(filename).replace("\\", "/")).strip()
    cleaned = re.sub(r"[^A-Za-z0-9._ -]", "_", base)
    return cleaned[:180] or "unnamed_file"
