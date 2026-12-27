"""
Rule-Based Risk Scoring Engine
------------------------------
What this module does:
    Computes a transparent, deterministic risk score (0 to 100) from detection
    metadata and destination context, then classifies the score into severity
    bands:
      -  0–19: Low
      - 20–49: Medium
      - 50–79: High
      - 80–100: Critical

Design rationale:
    - Deduplicates by `detection_type` so repeating the same category (e.g.,
      50 email addresses in a newsletter) does not artificially hit 100.
    - Caps final score at 100.
    - Thresholds and weights are demonstration defaults, NOT official industry
      standards, and can be adjusted by administrators via the Policies UI.
"""

from __future__ import annotations

from typing import Any


def classify_severity(risk_score: int) -> str:
    """Map numeric risk score (0–100) to human-readable severity tier."""
    if risk_score >= 80:
        return "Critical"
    if risk_score >= 50:
        return "High"
    if risk_score >= 20:
        return "Medium"
    return "Low"


def calculate_risk(
    detections: list[dict[str, Any]],
    is_restricted_domain: bool = False,
    domain_risk_weight: int = 30,
) -> dict[str, Any]:
    """
    Calculate deduplicated risk score (0–100) with a transparent breakdown.

    Inputs:
        detections: List of detection metadata dicts produced by `scan_text`.
        is_restricted_domain: True if the target website matches a restricted rule.
        domain_risk_weight: Extra risk weight added for restricted destinations.

    Returns:
        Dict with `risk_score`, `severity`, `raw_score`, and `breakdown` list.
    """
    seen_types: set[str] = set()
    breakdown: list[dict[str, Any]] = []
    raw_score = 0

    for finding in detections:
        det_type = str(finding.get("detection_type", "unknown"))
        # Deduplicate so repeated matches of one category are counted once
        if det_type in seen_types:
            continue
        seen_types.add(det_type)

        weight = max(0, int(finding.get("risk_weight", 0)))
        raw_score += weight
        breakdown.append(
            {
                "factor": finding.get("label") or det_type,
                "detection_type": det_type,
                "weight": weight,
            }
        )

    if is_restricted_domain and domain_risk_weight > 0:
        raw_score += int(domain_risk_weight)
        breakdown.append(
            {
                "factor": "Restricted Destination Domain",
                "detection_type": "restricted_domain",
                "weight": int(domain_risk_weight),
            }
        )

    capped_score = min(100, raw_score)
    return {
        "risk_score": capped_score,
        "raw_score": raw_score,
        "severity": classify_severity(capped_score),
        "breakdown": breakdown,
    }
