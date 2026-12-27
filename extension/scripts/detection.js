/**
 * SecureData DLP — Client-Side Field Extraction & Offline Fallback Detection
 * --------------------------------------------------------------------------
 * What this module does:
 *   1. Safely extracts text values from supported HTML form controls while
 *      explicitly ignoring passwords, hidden fields, and authentication secrets.
 *   2. Provides a lightweight local pattern pre-screen used ONLY when the
 *      centralized Flask backend is unreachable (fail-safe offline mode).
 *
 * Why it is required:
 *   - Enforces the privacy boundary at the browser edge before any payload is
 *     evaluated or transmitted.
 *   - Guarantees we never collect keystrokes or password values.
 *   - Prevents silent failure if the backend service is temporarily offline.
 *
 * Security considerations:
 *   - Regex fallback patterns return metadata ONLY (type, label, match_count,
 *     severity, risk_weight) — never raw sensitive values.
 *   - Pattern matching identifies *pattern-like* values only; it does not
 *     authoritatively validate Aadhaar or payment card numbers.
 */

(function (global) {
  "use strict";

  // Input types that are safe to inspect for accidental PII leakage.
  const SUPPORTED_INPUT_TYPES = new Set([
    "text",
    "email",
    "search",
    "tel",
    "url",
    "",
  ]);

  // Autocomplete hints that indicate credentials or payment security codes
  // which must NEVER be inspected or logged by this DLP prototype.
  const EXCLUDED_AUTOCOMPLETE = new Set([
    "current-password",
    "new-password",
    "one-time-code",
    "cc-csc",
  ]);

  // Default fallback keywords mirroring backend defaults for offline mode.
  const DEFAULT_CONFIDENTIAL_KEYWORDS = [
    "confidential",
    "internal use only",
    "restricted",
    "salary sheet",
    "client database",
    "acxiom proprietary",
    "strictly private",
    "nda protected",
  ];

  /**
   * Normalize a DOM node to its nearest Element (handles Text nodes inside
   * contenteditable rich-text editors like ChatGPT, Gmail, Notion, and Slack).
   *
   * @param {Node|null} node
   * @returns {Element|null}
   */
  function normalizeElement(node) {
    if (!node) return null;
    if (node.nodeType === 3) {
      return node.parentElement || null;
    }
    return node.tagName ? node : null;
  }

  /**
   * Hard privacy exclusion: return true for password, hidden, OTP, or CVV
   * fields that must NEVER be inspected by SecureData DLP.
   *
   * @param {Node|null} node
   * @returns {boolean}
   */
  function isPasswordOrSecretField(node) {
    const el = normalizeElement(node);
    if (!el) return false;
    const tag = el.tagName.toLowerCase();
    if (tag !== "input") return false;

    const type = (el.getAttribute("type") || "text").toLowerCase().trim();
    const autocomplete = (el.getAttribute("autocomplete") || "").toLowerCase().trim();
    const nameOrId = `${el.name || ""} ${el.id || ""}`.toLowerCase();

    if (type === "password" || type === "hidden") return true;
    if (EXCLUDED_AUTOCOMPLETE.has(autocomplete)) return true;
    return /(?:^|[^a-z0-9])(password|passwd|cvv|cvc|otp|pin)(?:[^a-z0-9]|$)/.test(nameOrId);
  }

  /**
   * Determine whether a DOM form control is safe and supported for inspection.
   *
   * @param {Node} node - Form field element or nested text node.
   * @returns {boolean} True when eligible for text inspection.
   */
  function isSupportedField(node) {
    const el = normalizeElement(node);
    if (!el) return false;
    const tag = el.tagName.toLowerCase();

    if (tag === "textarea") {
      return !el.disabled;
    }

    if (tag === "input") {
      const type = (el.getAttribute("type") || "text").toLowerCase().trim();
      if (type === "file") return false;
      if (isPasswordOrSecretField(el)) return false;
      return SUPPORTED_INPUT_TYPES.has(type) && !el.disabled;
    }

    return el.isContentEditable === true;
  }

  /**
   * Extract combined text from supported fields within an HTML form element.
   *
   * @param {HTMLFormElement} form - Submitted form element.
   * @returns {{ combinedText: string, fieldCount: number }}
   */
  function extractFormTextFields(form) {
    if (!form || typeof form.querySelectorAll !== "function") {
      return { combinedText: "", fieldCount: 0 };
    }

    const candidates = form.querySelectorAll("input, textarea, [contenteditable='true']");
    const chunks = [];
    let fieldCount = 0;

    for (const el of candidates) {
      if (!isSupportedField(el)) continue;

      const value =
        el.isContentEditable === true ? el.innerText || "" : el.value || "";
      const trimmed = value.trim();
      if (trimmed.length > 0) {
        chunks.push(trimmed);
        fieldCount += 1;
      }
    }

    return {
      combinedText: chunks.join("\n"),
      fieldCount,
    };
  }

  /**
   * Lightweight Luhn syntactic check used only by offline credit-card fallback.
   * NOTE: Luhn verifies check-digit math, NOT whether a card is real or active.
   *
   * @param {string} digits - Digit-only candidate string.
   * @returns {boolean}
   */
  function passesLuhn(digits) {
    if (!/^\d{13,19}$/.test(digits)) return false;
    let sum = 0;
    let doubleNext = false;
    for (let i = digits.length - 1; i >= 0; i -= 1) {
      let n = digits.charCodeAt(i) - 48;
      if (doubleNext) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      doubleNext = !doubleNext;
    }
    return sum % 10 === 0;
  }

  function escapeRegex(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  /**
   * Local fallback detector executed for synchronous paste pre-screening and
   * when the Flask backend is offline. Returns metadata objects matching the
   * backend response schema without storing raw sensitive values.
   *
   * @param {string} text - Text to evaluate locally.
   * @param {Array<string>} [customKeywords] - Optional admin-configured keyword list.
   * @returns {{
   *   detections: Array<object>,
   *   risk_score: number,
   *   severity: string,
   *   action: string,
   *   explanation: string,
   *   offline_fallback: boolean
   * }}
   */
  function runOfflineScan(text, customKeywords) {
    const input = typeof text === "string" ? text : "";
    const detections = [];
    const cardSpans = [];

    // 1. Credit-card-like pattern (13–19 digits with optional spaces/hyphens)
    const cardRegex = /(?<!\d)(?:[3-6]\d{3}[\s-]?)(?:\d{4}[\s-]?){2}\d{1,7}(?!\d)/g;
    let cardCount = 0;
    let match;
    while ((match = cardRegex.exec(input)) !== null) {
      const digits = match[0].replace(/[\s-]/g, "");
      if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
        cardCount += 1;
        cardSpans.push([match.index, match.index + match[0].length]);
      }
    }
    if (cardCount > 0) {
      detections.push({
        detection_type: "credit_card_like",
        label: "Credit Card-like Number",
        match_count: cardCount,
        severity: "Critical",
        risk_weight: 40,
      });
    }

    // 2. Email addresses
    const emailMatches = input.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g);
    if (emailMatches && emailMatches.length > 0) {
      detections.push({
        detection_type: "email",
        label: "Email Address",
        match_count: emailMatches.length,
        severity: "Low",
        risk_weight: 10,
      });
    }

    // 3. Indian phone-number-like patterns
    const phoneMatches = input.match(
      /(?<!\d)(?:\+91[\s-]?|91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)/g
    );
    if (phoneMatches && phoneMatches.length > 0) {
      detections.push({
        detection_type: "phone_in",
        label: "Indian Phone Number-like",
        match_count: phoneMatches.length,
        severity: "Medium",
        risk_weight: 15,
      });
    }

    // 4. Aadhaar-like 12-digit patterns (skip spans inside detected card numbers)
    const aadhaarRegex = /(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g;
    let aadhaarCount = 0;
    while ((match = aadhaarRegex.exec(input)) !== null) {
      const idx = match.index;
      const overlapsCard = cardSpans.some(([s, e]) => idx >= s && idx < e);
      if (!overlapsCard) {
        aadhaarCount += 1;
      }
    }
    if (aadhaarCount > 0) {
      detections.push({
        detection_type: "aadhaar_like",
        label: "Aadhaar-like Number",
        match_count: aadhaarCount,
        severity: "High",
        risk_weight: 30,
      });
    }

    // 5. Customer ID pattern
    const custMatches = input.match(/\b(?:CUST|ACX|CID|ACCT)[-_]?\d{4,10}\b/gi);
    if (custMatches && custMatches.length > 0) {
      detections.push({
        detection_type: "customer_id",
        label: "Customer ID",
        match_count: custMatches.length,
        severity: "Medium",
        risk_weight: 15,
      });
    }

    // 6. Configurable confidential keywords (whole-word/phrase, case-insensitive)
    const keywords =
      Array.isArray(customKeywords) && customKeywords.length > 0
        ? customKeywords
        : DEFAULT_CONFIDENTIAL_KEYWORDS;
    let keywordCount = 0;
    for (const kw of keywords) {
      const cleaned = String(kw || "").trim();
      if (!cleaned) continue;
      const pattern = new RegExp(`(?<!\\w)${escapeRegex(cleaned)}(?!\\w)`, "gi");
      const hits = input.match(pattern);
      if (hits && hits.length > 0) {
        keywordCount += hits.length;
      }
    }
    if (keywordCount > 0) {
      detections.push({
        detection_type: "confidential_keyword",
        label: "Confidential Keyword",
        match_count: keywordCount,
        severity: "Medium",
        risk_weight: 20,
      });
    }

    // 7. Internal network URLs / private RFC 1918 IPv4 addresses
    const internalRegex =
      /(?<!\d)(?:https?:\/\/)?(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[0-1])(?:\.\d{1,3}){2})(?::\d{2,5})?(?:\/[^\s]*)?(?!\d)/gi;
    const internalMatches = input.match(internalRegex);
    if (internalMatches && internalMatches.length > 0) {
      detections.push({
        detection_type: "internal_endpoint",
        label: "Internal Network URL / Private IP",
        match_count: internalMatches.length,
        severity: "Medium",
        risk_weight: 25,
      });
    }

    // Deduplicated risk sum capped at 100
    const rawScore = detections.reduce((acc, d) => acc + d.risk_weight, 0);
    const riskScore = Math.min(100, rawScore);
    let severity = "Low";
    let action = "ALLOW";

    if (riskScore >= 80) {
      severity = "Critical";
      action = "BLOCK";
    } else if (riskScore >= 50) {
      severity = "High";
      action = "BLOCK";
    } else if (riskScore >= 20) {
      severity = "Medium";
      action = "WARN";
    }

    const explanation =
      detections.length === 0
        ? "Backend policy service is offline. Local fallback scan found no sensitive patterns."
        : `Backend policy service is offline. Local fallback detected ${detections
            .map((d) => `${d.label} (${d.match_count})`)
            .join(", ")} (score ${riskScore}/100).`;

    return {
      detections,
      risk_score: riskScore,
      severity,
      action,
      explanation,
      offline_fallback: true,
    };
  }

  const api = {
    normalizeElement,
    isPasswordOrSecretField,
    isSupportedField,
    extractFormTextFields,
    runOfflineScan,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    global.SecureDataDetection = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
