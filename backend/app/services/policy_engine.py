"""
Configurable DLP Policy Engine
------------------------------
What this module does:
    Combines detection metadata, destination classification (approved, neutral,
    or restricted website), deduplicated risk score, and admin-configured rules
    to produce a final enforceable action: `ALLOW`, `WARN`, or `BLOCK`.

Why separated from risk scoring:
    Risk scoring measures *how sensitive* an event is; policy evaluation
    decides *what action the organization wants to take*. Separating them lets
    administrators tune thresholds or per-rule actions without changing regex
    or scoring code.

Decision precedence:
    1. Restricted destination domain -> BLOCK (always enforced).
    2. Highest explicit action among triggered detection rules (`BLOCK` > `WARN` > `ALLOW`).
    3. Score threshold rules (`>= block_threshold` -> BLOCK, `>= warn_threshold` -> WARN).
    4. Otherwise -> ALLOW.
    Note: Approved destinations do NOT bypass content scanning; they still
    evaluate content policy so sensitive leaks to internal portals remain audited.
"""

from __future__ import annotations

from typing import Any

from app.services.risk_engine import calculate_risk
from app.utils.sanitizers import normalize_domain

ACTION_PRIORITY: dict[str, int] = {
    "ALLOW": 0,
    "WARN": 1,
    "BLOCK": 2,
}

DEFAULT_RISK_THRESHOLDS: dict[str, int] = {
    "warn_threshold": 20,
    "block_threshold": 50,
    "restricted_domain_weight": 30,
}

DEFAULT_RESTRICTED_WEBSITES: list[str] = [
    "pastebin.com",
    "transfer.sh",
    "anonfiles.com",
    "wetransfer.com",
    "hastebin.com",
]

DEFAULT_APPROVED_WEBSITES: list[str] = [
    "acxiom.com",
    "internal.company.local",
    "localhost",
    "127.0.0.1",
]


def domain_matches_list(domain: str, domain_list: list[str]) -> str | None:
    """
    Check whether `domain` exactly matches or is a subdomain of any rule entry.

    Example:
        "raw.pastebin.com" matches "pastebin.com"
        "notpastebin.com" does NOT match "pastebin.com"
    """
    clean = normalize_domain(domain)
    if not clean:
        return None
    for entry in domain_list:
        pattern = normalize_domain(entry)
        if not pattern:
            continue
        if clean == pattern or clean.endswith(f".{pattern}"):
            return pattern
    return None


def _strictest_action(current: str, candidate: str) -> str:
    """Return whichever policy action is stricter (`BLOCK` > `WARN` > `ALLOW`)."""
    cur = current.upper() if current else "ALLOW"
    cand = candidate.upper() if candidate else "ALLOW"
    return cand if ACTION_PRIORITY.get(cand, 0) > ACTION_PRIORITY.get(cur, 0) else cur


def evaluate_policy(
    detections: list[dict[str, Any]],
    website: str | None,
    rules_by_type: dict[str, dict[str, Any]] | None = None,
    policy_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Evaluate detections + destination against active organization DLP policy.

    Returns:
        Dict containing `action`, `risk_score`, `severity`, `destination_status`,
        `matched_domain_rule`, `breakdown`, `reasons`, and `explanation`.
    """
    rules = rules_by_type or {}
    config = policy_config or {}
    thresholds = {**DEFAULT_RISK_THRESHOLDS, **(config.get("risk_thresholds") or {})}
    restricted_list = config.get("restricted_websites")
    if restricted_list is None:
        restricted_list = DEFAULT_RESTRICTED_WEBSITES
    approved_list = config.get("approved_websites")
    if approved_list is None:
        approved_list = DEFAULT_APPROVED_WEBSITES

    domain = normalize_domain(website) or "unknown"
    matched_restricted = domain_matches_list(domain, restricted_list)
    matched_approved = domain_matches_list(domain, approved_list) if not matched_restricted else None

    is_restricted = matched_restricted is not None
    if is_restricted:
        destination_status = "restricted"
    elif matched_approved is not None:
        destination_status = "approved"
    else:
        destination_status = "neutral"

    risk = calculate_risk(
        detections=detections,
        is_restricted_domain=is_restricted,
        domain_risk_weight=int(thresholds["restricted_domain_weight"]),
    )
    score = risk["risk_score"]
    warn_threshold = int(thresholds["warn_threshold"])
    block_threshold = int(thresholds["block_threshold"])

    action = "ALLOW"
    reasons: list[str] = []

    # 1. Restricted destination always forces BLOCK
    if is_restricted:
        action = _strictest_action(action, "BLOCK")
        reasons.append(f"Destination '{domain}' matches restricted website policy '{matched_restricted}'.")

    # 2. Evaluate explicit per-rule actions for triggered detections
    for finding in detections:
        det_type = str(finding.get("detection_type", ""))
        label = finding.get("label", det_type)
        count = finding.get("match_count", 1)
        rule_cfg = rules.get(det_type, {})
        rule_action = str(rule_cfg.get("action", "ALLOW")).upper()

        reasons.append(f"Detected {label} ({count} match{'es' if count != 1 else ''}).")
        if rule_action in {"WARN", "BLOCK"}:
            action = _strictest_action(action, rule_action)
            if rule_action == "BLOCK":
                reasons.append(f"Rule policy for {label} enforces BLOCK.")
            elif rule_action == "WARN":
                reasons.append(f"Rule policy for {label} triggers WARN.")

    # 3. Evaluate cumulative risk score thresholds
    if score >= block_threshold:
        action = _strictest_action(action, "BLOCK")
        reasons.append(
            f"Risk score {score}/100 meets or exceeds the BLOCK threshold ({block_threshold})."
        )
    elif score >= warn_threshold:
        action = _strictest_action(action, "WARN")
        reasons.append(
            f"Risk score {score}/100 meets or exceeds the WARN threshold ({warn_threshold})."
        )

    # 4. Build concise human-readable explanation
    if not detections and not is_restricted:
        if destination_status == "approved":
            explanation = (
                f"No sensitive information detected. Destination '{domain}' is approved "
                f"and content policy evaluated cleanly — action ALLOW."
            )
        else:
            explanation = (
                f"No sensitive information detected on '{domain}' — action ALLOW."
            )
    else:
        dest_note = (
            f" (approved destination '{domain}' still evaluated under content policy)"
            if destination_status == "approved"
            else ""
        )
        explanation = (
            f"Policy decision: {action} (risk score {score}/100, {risk['severity']}){dest_note}. "
            + " ".join(reasons)
        )

    return {
        "action": action,
        "risk_score": score,
        "raw_score": risk["raw_score"],
        "severity": risk["severity"],
        "website": domain,
        "destination_status": destination_status,
        "matched_domain_rule": matched_restricted or matched_approved,
        "breakdown": risk["breakdown"],
        "reasons": reasons,
        "explanation": explanation,
        "thresholds": {
            "warn_threshold": warn_threshold,
            "block_threshold": block_threshold,
        },
    }
