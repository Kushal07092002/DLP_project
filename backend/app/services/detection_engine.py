"""
DLP Detection Engine
--------------------
What this module does:
    Scans plain text for sensitive pattern-like indicators:
      - Email addresses
      - Indian phone-number-like patterns
      - Aadhaar-like 12-digit patterns
      - Credit-card-like number patterns (with syntactic Luhn check)
      - Customer ID patterns (e.g., CUST-10023, ACX-98421)
      - Configurable confidential keywords / phrases

Why it is required:
    Separates content inspection from HTTP routes, risk math, and policy logic
    so the exact same engine serves text forms, uploaded files, and unit tests.

Security considerations (CRITICAL):
    - Returns METADATA ONLY (`detection_type`, `label`, `match_count`,
      `severity`, `risk_weight`, `disclaimer`). NEVER returns or logs raw
      matched values!
    - Pattern matching identifies *pattern-like* values only. It does NOT
      verify real Aadhaar numbers against UIDAI or active payment cards
      against card networks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DetectionSpec:
    """Metadata describing a supported pattern detector."""

    detection_type: str
    label: str
    default_severity: str
    default_weight: int
    default_action: str
    description: str
    disclaimer: str


DEFAULT_DETECTION_SPECS: dict[str, DetectionSpec] = {
    "email": DetectionSpec(
        detection_type="email",
        label="Email Address",
        default_severity="Low",
        default_weight=10,
        default_action="ALLOW",
        description="Detects standard email address formats (local@domain.tld).",
        disclaimer="Pattern match detects syntactically valid email formats only.",
    ),
    "phone_in": DetectionSpec(
        detection_type="phone_in",
        label="Indian Phone Number-like",
        default_severity="Medium",
        default_weight=15,
        default_action="WARN",
        description="Detects 10-digit Indian mobile patterns starting with 6–9 (optional +91/91/0 prefix).",
        disclaimer="Pattern match does not confirm whether the phone number is active or assigned.",
    ),
    "aadhaar_like": DetectionSpec(
        detection_type="aadhaar_like",
        label="Aadhaar-like Number",
        default_severity="High",
        default_weight=30,
        default_action="WARN",
        description="Detects 12-digit patterns starting with 2–9 (continuous, spaced, or hyphenated).",
        disclaimer="Pattern match ONLY. Does NOT validate real Aadhaar numbers via UIDAI or Verhoeff checksum.",
    ),
    "credit_card_like": DetectionSpec(
        detection_type="credit_card_like",
        label="Credit Card-like Number",
        default_severity="Critical",
        default_weight=40,
        default_action="BLOCK",
        description="Detects 13–19 digit payment card-like patterns passing a syntactic Luhn check.",
        disclaimer="Luhn check is syntactic only. Does NOT confirm an active or real payment card.",
    ),
    "customer_id": DetectionSpec(
        detection_type="customer_id",
        label="Customer ID",
        default_severity="Medium",
        default_weight=15,
        default_action="WARN",
        description="Detects enterprise customer identifier patterns (CUST-, ACX-, CID-, ACCT- followed by 4–10 digits).",
        disclaimer="Matches configured internal identifier prefixes only.",
    ),
    "confidential_keyword": DetectionSpec(
        detection_type="confidential_keyword",
        label="Confidential Keyword",
        default_severity="Medium",
        default_weight=20,
        default_action="WARN",
        description="Matches administrator-configured confidential words and phrases (case-insensitive).",
        disclaimer="Keyword matching may produce false positives in educational or quoted discussions.",
    ),
    "internal_endpoint": DetectionSpec(
        detection_type="internal_endpoint",
        label="Internal Network URL / Private IP",
        default_severity="Medium",
        default_weight=25,
        default_action="WARN",
        description="Detects private RFC 1918 IPv4 addresses (10.x.x.x, 172.16–31.x.x, 192.168.x.x) and internal intranet URLs.",
        disclaimer="Detects private network address formats to prevent leaking internal topology.",
    ),
}

DEFAULT_CONFIDENTIAL_KEYWORDS: list[str] = [
    "confidential",
    "internal use only",
    "restricted",
    "salary sheet",
    "client database",
    "acxiom proprietary",
    "strictly private",
    "nda protected",
]

# Email regex: standard local@domain.tld bounded cleanly on word edges.
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Indian mobile number pattern:
#   (?<!\d)             -> prevent matching inside longer digit sequences
#   (?:\+91[\s-]?|91[\s-]?|0)? -> optional +91, 91, or leading 0 country/trunk prefix
#   [6-9]\d{4}[\s-]?\d{5}      -> 10 digits beginning with 6–9 (optionally split 5+5)
#   (?!\d)              -> ensure match does not continue into more digits
PHONE_IN_PATTERN = re.compile(
    r"(?<!\d)(?:\+91[\s-]?|91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"
)

# Aadhaar-like 12-digit pattern:
#   UIDAI numbers start with 2–9 and are formatted as 12 digits or 4-4-4 groups.
#   Negative lookbehind/ahead prevent slicing digits out of longer IDs/cards.
AADHAAR_LIKE_PATTERN = re.compile(
    r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"
)

# Credit-card-like pattern:
#   Matches 13–19 digits starting with 3, 4, 5, or 6 (major card prefixes),
#   optionally grouped with spaces or hyphens. Validated with Luhn helper below.
CREDIT_CARD_PATTERN = re.compile(
    r"(?<!\d)(?:[3-6]\d{3}[\s-]?)(?:\d{4}[\s-]?){2}\d{1,7}(?!\d)"
)

# Enterprise Customer ID pattern (e.g., CUST-10023, ACX_987654, CID12345).
CUSTOMER_ID_PATTERN = re.compile(
    r"\b(?:CUST|ACX|CID|ACCT)[-_]?\d{4,10}\b",
    re.IGNORECASE,
)

# Private RFC 1918 IPv4 / internal intranet URL pattern (10.x, 172.16–31.x, 192.168.x).
INTERNAL_ENDPOINT_PATTERN = re.compile(
    r"(?<!\d)(?:https?://)?(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|"
    r"172\.(?:1[6-9]|2\d|3[0-1])(?:\.\d{1,3}){2})(?::\d{2,5})?(?:/[^\s]*)?(?!\d)",
    re.IGNORECASE,
)


def passes_luhn_check(digits: str) -> bool:
    """
    Apply the standard Luhn (mod 10) checksum to a digit-only string.

    Why used:
        Dramatically lowers false positives from random 16-digit tracking numbers
        or timestamps. Still strictly a syntactic check, NOT card verification.
    """
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    double_digit = False
    for ch in reversed(digits):
        num = ord(ch) - 48
        if double_digit:
            num *= 2
            if num > 9:
                num -= 9
        total += num
        double_digit = not double_digit
    return total % 10 == 0


def _span_overlaps(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    """Return True if [start, end) overlaps any previously claimed character span."""
    return any(start < existing_end and end > existing_start for existing_start, existing_end in spans)


def scan_text(
    text: str,
    rules_by_type: dict[str, dict[str, Any]] | None = None,
    confidential_keywords: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Inspect text and return privacy-safe detection metadata objects.

    Inputs:
        text: Plain text extracted from a form submission or supported file.
        rules_by_type: Optional dict keyed by `detection_type` containing
            `enabled` (bool), `risk_weight` (int), and `action` (str).
        confidential_keywords: Optional custom list of confidential terms.

    Returns:
        List of detection metadata dicts. Raw matched substrings are discarded
        immediately and never included in the return structure.
    """
    if not text or not isinstance(text, str):
        return []

    rules = rules_by_type or {}
    keywords = (
        confidential_keywords
        if confidential_keywords is not None
        else DEFAULT_CONFIDENTIAL_KEYWORDS
    )

    def rule_enabled(det_type: str) -> bool:
        if det_type not in rules:
            return True
        return bool(rules[det_type].get("enabled", True))

    def rule_weight(det_type: str) -> int:
        spec = DEFAULT_DETECTION_SPECS[det_type]
        if det_type in rules and rules[det_type].get("risk_weight") is not None:
            return int(rules[det_type]["risk_weight"])
        return spec.default_weight

    def make_finding(det_type: str, match_count: int) -> dict[str, Any]:
        spec = DEFAULT_DETECTION_SPECS[det_type]
        return {
            "detection_type": det_type,
            "label": spec.label,
            "match_count": match_count,
            "severity": spec.default_severity,
            "risk_weight": rule_weight(det_type),
            "disclaimer": spec.disclaimer,
        }

    findings: list[dict[str, Any]] = []
    claimed_card_spans: list[tuple[int, int]] = []

    # 1. Credit-card-like patterns FIRST so we record their spans and avoid
    #    double-counting substrings as Aadhaar-like or phone-like numbers.
    if rule_enabled("credit_card_like"):
        card_matches = 0
        for m in CREDIT_CARD_PATTERN.finditer(text):
            digits = re.sub(r"[\s-]", "", m.group(0))
            if passes_luhn_check(digits):
                card_matches += 1
                claimed_card_spans.append((m.start(), m.end()))
        if card_matches > 0:
            findings.append(make_finding("credit_card_like", card_matches))

    # 2. Email addresses
    if rule_enabled("email"):
        email_matches = len(EMAIL_PATTERN.findall(text))
        if email_matches > 0:
            findings.append(make_finding("email", email_matches))

    # 3. Aadhaar-like 12-digit patterns (skip spans already claimed by card numbers)
    aadhaar_spans: list[tuple[int, int]] = []
    if rule_enabled("aadhaar_like"):
        aadhaar_matches = 0
        for m in AADHAAR_LIKE_PATTERN.finditer(text):
            if _span_overlaps(m.start(), m.end(), claimed_card_spans):
                continue
            digits = re.sub(r"[\s-]", "", m.group(0))
            if len(digits) == 12:
                aadhaar_matches += 1
                aadhaar_spans.append((m.start(), m.end()))
        if aadhaar_matches > 0:
            findings.append(make_finding("aadhaar_like", aadhaar_matches))

    # 4. Indian phone-number-like patterns (skip spans claimed by cards or Aadhaar-like)
    if rule_enabled("phone_in"):
        phone_matches = 0
        excluded_spans = claimed_card_spans + aadhaar_spans
        for m in PHONE_IN_PATTERN.finditer(text):
            if _span_overlaps(m.start(), m.end(), excluded_spans):
                continue
            phone_matches += 1
        if phone_matches > 0:
            findings.append(make_finding("phone_in", phone_matches))

    # 5. Customer ID patterns
    if rule_enabled("customer_id"):
        cust_matches = len(CUSTOMER_ID_PATTERN.findall(text))
        if cust_matches > 0:
            findings.append(make_finding("customer_id", cust_matches))

    # 6. Configurable confidential keywords (case-insensitive whole-phrase match)
    if rule_enabled("confidential_keyword") and keywords:
        keyword_hits = 0
        for kw in keywords:
            cleaned = str(kw).strip()
            if not cleaned:
                continue
            # Use word boundaries around alphanumeric edges to avoid partial word noise
            pattern = re.compile(rf"(?<!\w){re.escape(cleaned)}(?!\w)", re.IGNORECASE)
            keyword_hits += len(pattern.findall(text))
        if keyword_hits > 0:
            findings.append(make_finding("confidential_keyword", keyword_hits))

    # 7. Internal network URLs / private RFC 1918 IPv4 addresses
    if rule_enabled("internal_endpoint"):
        internal_matches = len(INTERNAL_ENDPOINT_PATTERN.findall(text))
        if internal_matches > 0:
            findings.append(make_finding("internal_endpoint", internal_matches))

    return findings
