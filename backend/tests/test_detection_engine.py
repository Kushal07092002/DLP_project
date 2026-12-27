"""Unit tests for the DLP Detection Engine (synthetic data only)."""
from __future__ import annotations

import json

from app.services.detection_engine import passes_luhn_check, scan_text


def test_normal_text_no_detections():
    findings = scan_text("Hello team, please review the quarterly product roadmap agenda for Monday.")
    assert findings == []


def test_email_detection_metadata_only():
    raw_email = "test.employee@example.com"
    findings = scan_text(f"Contact me at {raw_email} for follow-up.")
    assert len(findings) == 1
    assert findings[0]["detection_type"] == "email"
    assert findings[0]["match_count"] == 1
    # Verify raw sensitive value never leaks into metadata output
    assert raw_email not in json.dumps(findings)


def test_indian_phone_detection():
    # Note: bare "919812345678" without separator is indistinguishable from a
    # 12-digit Aadhaar-like pattern starting with 9, so country code uses "91-".
    samples = ["+91 98765 43210", "91-9812345678", "09988776655", "8765432109"]
    findings = scan_text("Reach support at " + " or ".join(samples))
    types = {f["detection_type"]: f for f in findings}
    assert "phone_in" in types
    assert types["phone_in"]["match_count"] == 4
    assert "98765" not in json.dumps(findings)


def test_aadhaar_like_pattern_detection():
    fake_aadhaar = "2345 6789 0123"
    findings = scan_text(f"Synthetic ID reference: {fake_aadhaar}")
    types = {f["detection_type"]: f for f in findings}
    assert "aadhaar_like" in types
    assert types["aadhaar_like"]["match_count"] == 1
    assert fake_aadhaar not in json.dumps(findings)
    assert "UIDAI" in types["aadhaar_like"]["disclaimer"]


def test_credit_card_like_detection_with_luhn():
    # Classic synthetic Visa test number (passes Luhn)
    fake_card = "4532 0151 1283 0366"
    assert passes_luhn_check(fake_card.replace(" ", ""))
    findings = scan_text(f"Card number for test: {fake_card}")
    types = {f["detection_type"]: f for f in findings}
    assert "credit_card_like" in types
    # Ensure card digits were not double-counted as Aadhaar-like or phone-like
    assert "aadhaar_like" not in types
    assert "phone_in" not in types
    assert "4532" not in json.dumps(findings)


def test_customer_id_and_confidential_keyword():
    text = "Customer CUST-90421 requested the Confidential salary sheet."
    findings = scan_text(text)
    types = {f["detection_type"]: f for f in findings}
    assert "customer_id" in types
    assert "confidential_keyword" in types
    assert types["confidential_keyword"]["match_count"] == 2
    assert "CUST-90421" not in json.dumps(findings)


def test_multiple_sensitive_patterns_and_disabled_rule():
    text = (
        "Email: demo@example.com, Phone: 9876543210, "
        "Aadhaar-like: 2345 6789 0123, Keyword: confidential"
    )
    findings = scan_text(text)
    detected = {f["detection_type"] for f in findings}
    assert {"email", "phone_in", "aadhaar_like", "confidential_keyword"}.issubset(detected)

    # Disabling email rule skips email detection cleanly
    findings_no_email = scan_text(text, rules_by_type={"email": {"enabled": False}})
    assert "email" not in {f["detection_type"] for f in findings_no_email}


def test_internal_endpoint_detected_and_passwords_api_keys_ignored():
    from app.services.policy_engine import evaluate_policy
    from app.utils.sanitizers import sanitize_for_log

    # Passwords and API keys must NOT trigger DLP alerts so normal logins/env edits work
    creds_only = "Password : SyntheticPass!99\nAPI_KEY=sk-123456789012345678901234"
    assert scan_text(creds_only) == []

    # Private RFC 1918 intranet URLs still trigger internal_endpoint (WARN, +25)
    internal_sample = "Url: http://192.168.10.25:8080/portal/\nUsername : demo_user"
    findings = scan_text(internal_sample)
    detected = {f["detection_type"] for f in findings}
    assert detected == {"internal_endpoint"}
    assert "192.168.10.25" not in json.dumps(findings)

    decision = evaluate_policy(detections=findings, website="external-chat.example")
    assert decision["risk_score"] == 25
    assert decision["severity"] == "Medium"
    assert decision["action"] == "WARN"

    # Log sanitizer continues redacting plaintext password values defensively
    redacted = sanitize_for_log("Password : SyntheticPass!99")
    assert "SyntheticPass!99" not in redacted
    assert "[REDACTED_SECRET]" in redacted
