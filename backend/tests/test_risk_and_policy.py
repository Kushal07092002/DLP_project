"""Unit tests for the Risk Scoring Engine and Policy Engine."""
from __future__ import annotations

from app.services.policy_engine import evaluate_policy
from app.services.risk_engine import calculate_risk, classify_severity


def test_severity_bands():
    assert classify_severity(0) == "Low"
    assert classify_severity(19) == "Low"
    assert classify_severity(20) == "Medium"
    assert classify_severity(49) == "Medium"
    assert classify_severity(50) == "High"
    assert classify_severity(79) == "High"
    assert classify_severity(80) == "Critical"
    assert classify_severity(100) == "Critical"


def test_deduplicated_scoring_and_cap_at_100():
    # Duplicate detection_type entries must be counted once
    detections = [
        {"detection_type": "email", "label": "Email Address", "match_count": 10, "risk_weight": 10},
        {"detection_type": "email", "label": "Email Address", "match_count": 5, "risk_weight": 10},
        {"detection_type": "credit_card_like", "label": "Card", "match_count": 1, "risk_weight": 40},
        {"detection_type": "aadhaar_like", "label": "Aadhaar-like", "match_count": 1, "risk_weight": 30},
        {"detection_type": "confidential_keyword", "label": "Keyword", "match_count": 3, "risk_weight": 20},
    ]
    res = calculate_risk(detections, is_restricted_domain=True, domain_risk_weight=30)
    # Sum without dupes: 10 + 40 + 30 + 20 + 30 = 130 -> capped to 100
    assert res["raw_score"] == 130
    assert res["risk_score"] == 100
    assert res["severity"] == "Critical"


def test_policy_clean_allow():
    eval_res = evaluate_policy(detections=[], website="example.org")
    assert eval_res["action"] == "ALLOW"
    assert eval_res["risk_score"] == 0
    assert "ALLOW" in eval_res["explanation"]


def test_policy_high_risk_block():
    detections = [
        {"detection_type": "aadhaar_like", "label": "Aadhaar-like", "match_count": 1, "risk_weight": 30},
        {"detection_type": "confidential_keyword", "label": "Confidential Keyword", "match_count": 1, "risk_weight": 20},
    ]
    eval_res = evaluate_policy(detections=detections, website="external-portal.org")
    assert eval_res["risk_score"] == 50
    assert eval_res["severity"] == "High"
    assert eval_res["action"] == "BLOCK"


def test_policy_restricted_website_blocks_even_without_pii():
    eval_res = evaluate_policy(detections=[], website="https://raw.pastebin.com/upload")
    assert eval_res["destination_status"] == "restricted"
    assert eval_res["action"] == "BLOCK"
    assert eval_res["risk_score"] == 30
    assert "pastebin.com" in eval_res["explanation"]


def test_policy_approved_website_still_evaluates_content():
    # Approved domain with clean content -> ALLOW
    clean = evaluate_policy(detections=[], website="portal.acxiom.com")
    assert clean["destination_status"] == "approved"
    assert clean["action"] == "ALLOW"

    # Approved domain with high-risk content -> still BLOCK
    risky = evaluate_policy(
        detections=[
            {"detection_type": "credit_card_like", "label": "Card", "match_count": 1, "risk_weight": 40},
            {"detection_type": "confidential_keyword", "label": "Keyword", "match_count": 1, "risk_weight": 20},
        ],
        website="portal.acxiom.com",
    )
    assert risky["destination_status"] == "approved"
    assert risky["action"] == "BLOCK"
    assert "still evaluated" in risky["explanation"]
