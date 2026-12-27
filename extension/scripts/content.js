/**
 * SecureData DLP — Content Script (Form & File Upload Enforcement)
 * ----------------------------------------------------------------
 * What this module does:
 *   1. Intercepts supported HTML form submissions (capture phase).
 *   2. Intercepts <input type="file"> selections to inspect files before upload.
 *   3. Renders an isolated Shadow-DOM modal for WARN and BLOCK decisions.
 *   4. Prevents unauthorized form submissions when policy action is BLOCK.
 *
 * Why Shadow DOM is used:
 *   Attaching the warning modal inside a closed ShadowRoot guarantees that the
 *   host website's CSS cannot distort, hide, or tamper with security warnings.
 *
 * Limitations (documented transparently):
 *   - Monitors standard HTML form submissions and <input type="file"> events.
 *   - Does NOT capture keystrokes, password fields, or non-browser apps.
 */

(function () {
  "use strict";

  const HOST_ID = "securedata-dlp-modal-host";
  const TOAST_ID = "securedata-dlp-toast-host";
  // Track forms explicitly cleared to proceed after ALLOW or user-accepted WARN
  const approvedForms = new WeakSet();

  function isSecureDataConsolePage() {
    if (
      (window.location.hostname === "localhost" ||
        window.location.hostname === "127.0.0.1") &&
      window.location.port === "5173"
    ) {
      return true;
    }
    return Boolean(
      document.title &&
        document.title.includes("SecureData — Enterprise DLP Console")
    );
  }

  // Fast exit for local dev Admin Console (deployed Vercel consoles are checked
  // dynamically inside handlers once document.title has been parsed).
  if (isSecureDataConsolePage()) {
    return;
  }

  // Cached config kept in sync via GET_CONFIG and chrome.storage.onChanged so
  // synchronous paste checks avoid async race conditions.
  let cachedConfig = {
    enabled: true,
    restrictedWebsites: [
      "pastebin.com",
      "transfer.sh",
      "anonfiles.com",
      "wetransfer.com",
      "hastebin.com",
    ],
    confidentialKeywords: [
      "confidential",
      "internal use only",
      "restricted",
      "salary sheet",
      "client database",
      "acxiom proprietary",
      "strictly private",
      "nda protected",
    ],
  };

  function refreshCachedConfig() {
    window.SecureDataPolicyClient.getConfig().then((resp) => {
      if (resp && resp.ok && resp.config) {
        cachedConfig.enabled = Boolean(resp.config.enabled);
        if (Array.isArray(resp.config.restrictedWebsites)) {
          cachedConfig.restrictedWebsites = resp.config.restrictedWebsites;
        }
        if (Array.isArray(resp.config.confidentialKeywords)) {
          cachedConfig.confidentialKeywords = resp.config.confidentialKeywords;
        }
      }
    });
  }

  refreshCachedConfig();

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      if (changes.enabled) {
        cachedConfig.enabled = Boolean(changes.enabled.newValue);
      }
      if (changes.restrictedWebsites && Array.isArray(changes.restrictedWebsites.newValue)) {
        cachedConfig.restrictedWebsites = changes.restrictedWebsites.newValue;
      }
      if (changes.confidentialKeywords && Array.isArray(changes.confidentialKeywords.newValue)) {
        cachedConfig.confidentialKeywords = changes.confidentialKeywords.newValue;
      }
    });
  }

  function isRestrictedHost(hostname) {
    const clean = String(hostname || "").toLowerCase().replace(/\.+$/, "");
    if (!clean) return false;
    return cachedConfig.restrictedWebsites.some((entry) => {
      const rule = String(entry || "").toLowerCase().replace(/\.+$/, "");
      return Boolean(rule) && (clean === rule || clean.endsWith(`.${rule}`));
    });
  }

  const MODAL_CSS = `
    :host {
      all: initial;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .sd-backdrop {
      position: fixed;
      inset: 0;
      z-index: 2147483647;
      background: rgba(17, 24, 39, 0.45);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .sd-modal {
      width: 100%;
      max-width: 440px;
      background: #ffffff;
      border: 1px solid #e5e7eb;
      border-radius: 6px;
      color: #111827;
      box-shadow: 0 10px 25px rgba(17, 24, 39, 0.14);
      overflow: hidden;
    }
    .sd-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 14px 18px;
      border-bottom: 1px solid #e5e7eb;
      background: #fafafa;
    }
    .sd-header-left {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .sd-dot {
      width: 8px;
      height: 8px;
      border-radius: 9999px;
      flex-shrink: 0;
    }
    .sd-dot-block { background: #dc2626; }
    .sd-dot-warn { background: #d97706; }
    .sd-title {
      margin: 0;
      font-size: 14px;
      font-weight: 600;
      letter-spacing: -0.01em;
    }
    .sd-badge {
      font-size: 11px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 4px;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }
    .sd-badge-block {
      background: #fef2f2;
      color: #b91c1c;
      border: 1px solid #fecaca;
    }
    .sd-badge-warn {
      background: #fffbeb;
      color: #b45309;
      border: 1px solid #fde68a;
    }
    .sd-body {
      padding: 16px 18px;
      font-size: 13px;
      line-height: 1.5;
      color: #374151;
    }
    .sd-meta {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
      margin: 12px 0;
      padding: 10px 12px;
      background: #fafafa;
      border: 1px solid #e5e7eb;
      border-radius: 4px;
      font-size: 12px;
    }
    .sd-meta-label {
      color: #6b7280;
      font-size: 11px;
      display: block;
    }
    .sd-meta-value {
      color: #111827;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
    }
    .sd-list {
      margin: 10px 0 0;
      padding-left: 18px;
      font-size: 12.5px;
      color: #1f2937;
    }
    .sd-list li {
      margin-bottom: 4px;
    }
    .sd-footer {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
      padding: 12px 18px;
      border-top: 1px solid #e5e7eb;
      background: #fafafa;
    }
    .sd-btn {
      font-family: inherit;
      font-size: 12.5px;
      font-weight: 500;
      padding: 7px 14px;
      border-radius: 5px;
      border: 1px solid #d1d5db;
      background: #ffffff;
      color: #111827;
      cursor: pointer;
    }
    .sd-btn:hover { background: #f3f4f6; }
    .sd-btn-primary {
      background: #111827;
      border-color: #111827;
      color: #ffffff;
    }
    .sd-btn-primary:hover { background: #1f2937; }
    .sd-btn-danger {
      background: #dc2626;
      border-color: #dc2626;
      color: #ffffff;
    }
    .sd-btn-danger:hover { background: #b91c1c; }
    .sd-note {
      margin-top: 10px;
      font-size: 11px;
      color: #6b7280;
    }
  `;

  function removeExistingModal() {
    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();
  }

  /**
   * Escape user/API strings before injecting into Shadow DOM markup.
   * @param {string} value
   * @returns {string}
   */
  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  /**
   * Render an enterprise WARN or BLOCK modal in a closed Shadow DOM.
   * Returns a Promise resolving to true if user clicks "Proceed Anyway" (WARN only),
   * or false if cancelled / dismissed (BLOCK always resolves to false).
   *
   * @param {object} result
   * @param {string} sourceLabel
   * @returns {Promise<boolean>}
   */
  function showPolicyModal(result, sourceLabel) {
    removeExistingModal();
    const isBlock = result.action === "BLOCK";
    const detections = Array.isArray(result.detections) ? result.detections : [];
    const score = typeof result.risk_score === "number" ? result.risk_score : 0;
    const severity = result.severity || (isBlock ? "High" : "Medium");

    const host = document.createElement("div");
    host.id = HOST_ID;
    const shadow = host.attachShadow({ mode: "closed" });

    const listItems = detections.length
      ? detections
          .map(
            (d) =>
              `<li><strong>${escapeHtml(d.label || d.detection_type)}</strong> — ${escapeHtml(
                d.match_count
              )} match${d.match_count === 1 ? "" : "es"} (${escapeHtml(d.severity)})</li>`
          )
          .join("")
      : `<li>${escapeHtml(result.explanation || "Policy restriction triggered.")}</li>`;

    shadow.innerHTML = `
      <style>${MODAL_CSS}</style>
      <div class="sd-backdrop" role="dialog" aria-modal="true">
        <div class="sd-modal">
          <div class="sd-header">
            <div class="sd-header-left">
              <span class="sd-dot ${isBlock ? "sd-dot-block" : "sd-dot-warn"}"></span>
              <h2 class="sd-title">${
                isBlock ? "Submission Blocked by DLP Policy" : "Sensitive Data Warning"
              }</h2>
            </div>
            <span class="sd-badge ${isBlock ? "sd-badge-block" : "sd-badge-warn"}">
              ${isBlock ? "Blocked" : "Warning"}
            </span>
          </div>
          <div class="sd-body">
            <div>${escapeHtml(
              result.explanation || "Potential sensitive data detected before submission."
            )}</div>
            <div class="sd-meta">
              <div>
                <span class="sd-meta-label">Risk Score</span>
                <span class="sd-meta-value">${escapeHtml(score)} / 100 (${escapeHtml(
      severity
    )})</span>
              </div>
              <div>
                <span class="sd-meta-label">Channel</span>
                <span class="sd-meta-value">${escapeHtml(sourceLabel)}</span>
              </div>
            </div>
            <ul class="sd-list">${listItems}</ul>
            <div class="sd-note">
              SecureData records detection metadata only — raw sensitive values are never stored.
            </div>
          </div>
          <div class="sd-footer">
            ${
              isBlock
                ? `<button class="sd-btn sd-btn-danger" data-action="cancel">Dismiss</button>`
                : `<button class="sd-btn" data-action="cancel">Cancel</button>
                   <button class="sd-btn sd-btn-primary" data-action="proceed">Proceed Anyway</button>`
            }
          </div>
        </div>
      </div>
    `;

    document.documentElement.appendChild(host);

    return new Promise((resolve) => {
      const cancelBtn = shadow.querySelector('[data-action="cancel"]');
      const proceedBtn = shadow.querySelector('[data-action="proceed"]');

      const cleanup = (decision) => {
        host.remove();
        resolve(decision);
      };

      if (cancelBtn) {
        cancelBtn.addEventListener("click", () => cleanup(false));
      }
      if (proceedBtn && !isBlock) {
        proceedBtn.addEventListener("click", () => cleanup(true));
      }
    });
  }

  /**
   * Check whether extension monitoring is currently enabled.
   * @returns {Promise<boolean>}
   */
  async function isMonitoringEnabled() {
    const resp = await window.SecureDataPolicyClient.getConfig();
    if (resp && resp.ok && resp.config) {
      return Boolean(resp.config.enabled);
    }
    return true;
  }

  /**
   * Evaluate text payload via backend service, falling back safely to local
   * regex detection if backend is unreachable.
   *
   * @param {string} text
   * @param {string} eventType
   * @param {object} extra
   * @returns {Promise<object>}
   */
  async function evaluateText(text, eventType, extra = {}) {
    const website = window.location.hostname || window.location.origin || "local-page";
    const resp = await window.SecureDataPolicyClient.scanText({
      text,
      website,
      event_type: eventType,
      ...extra,
    });

    if (resp && resp.ok && resp.data) {
      return resp.data;
    }

    // Backend unavailable — run fail-safe client-side detection
    return window.SecureDataDetection.runOfflineScan(text, cachedConfig.confidentialKeywords);
  }

  /**
   * Programmatically resubmit a form after explicit ALLOW or user WARN override.
   * Uses a WeakSet flag so our capture-phase listener does not loop infinitely.
   *
   * @param {HTMLFormElement} form
   * @param {HTMLElement|null} submitter
   */
  function resubmitForm(form, submitter) {
    approvedForms.add(form);
    if (typeof form.requestSubmit === "function") {
      try {
        form.requestSubmit(submitter || undefined);
        return;
      } catch (_err) {
        // Fallback to standard submit if requestSubmit rejects
      }
    }
    form.submit();
  }

  function showStatusToast(message, tone = "ok") {
    const existing = document.getElementById(TOAST_ID);
    if (existing) existing.remove();

    const host = document.createElement("div");
    host.id = TOAST_ID;
    const shadow = host.attachShadow({ mode: "closed" });
    const dotColor = tone === "ok" ? "#15803d" : tone === "warn" ? "#d97706" : "#dc2626";

    shadow.innerHTML = `
      <style>
        :host { all: initial; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        .sd-toast {
          position: fixed;
          right: 18px;
          bottom: 18px;
          z-index: 2147483647;
          display: flex;
          align-items: center;
          gap: 8px;
          padding: 9px 13px;
          background: #ffffff;
          color: #111827;
          border: 1px solid #e5e7eb;
          border-radius: 6px;
          font-size: 12.5px;
          font-weight: 500;
          box-shadow: 0 6px 18px rgba(17, 24, 39, 0.12);
        }
        .sd-toast-dot {
          width: 7px;
          height: 7px;
          border-radius: 9999px;
          background: ${dotColor};
          flex-shrink: 0;
        }
      </style>
      <div class="sd-toast" role="status">
        <span class="sd-toast-dot"></span>
        <span>${escapeHtml(message)}</span>
      </div>
    `;
    document.documentElement.appendChild(host);
    setTimeout(() => host.remove(), 2600);
  }

  function setNativeInputValue(target, value) {
    const proto =
      target instanceof HTMLTextAreaElement
        ? HTMLTextAreaElement.prototype
        : target instanceof HTMLInputElement
        ? HTMLInputElement.prototype
        : null;
    const descriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(target, value);
    } else {
      target.value = value;
    }
  }

  function insertTextAtCursor(target, text) {
    if (!target || !text) return;
    const el = window.SecureDataDetection.normalizeElement(target);
    if (!el) return;

    try {
      if (typeof el.focus === "function") el.focus();
    } catch (_err) {
      // Ignore focus errors on non-focusable elements
    }

    if (el.isContentEditable) {
      // execCommand integrates cleanly with ProseMirror/Lexical/React rich-text editors
      // (ChatGPT, Gmail, Notion, Slack) so internal editor state stays in sync.
      if (typeof document.execCommand === "function") {
        try {
          if (document.execCommand("insertText", false, text)) {
            return;
          }
        } catch (_err) {
          // Fall back to Range insertion below
        }
      }
      const sel = window.getSelection();
      if (sel && sel.rangeCount > 0) {
        const range = sel.getRangeAt(0);
        range.deleteContents();
        range.insertNode(document.createTextNode(text));
        range.collapse(false);
        sel.removeAllRanges();
        sel.addRange(range);
      } else {
        el.innerText = `${el.innerText || ""}${text}`;
      }
      el.dispatchEvent(new Event("input", { bubbles: true }));
      return;
    }

    if ("value" in el) {
      if (typeof el.selectionStart === "number" && typeof el.selectionEnd === "number") {
        const start = el.selectionStart;
        const end = el.selectionEnd;
        const val = el.value || "";
        const nextVal = val.slice(0, start) + text + val.slice(end);
        setNativeInputValue(el, nextVal);
        el.selectionStart = el.selectionEnd = start + text.length;
      } else {
        setNativeInputValue(el, `${el.value || ""}${text}`);
      }
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    }
  }

  /**
   * Capture-phase handler for all supported HTML form submissions.
   */
  async function handleFormSubmit(event) {
    if (isSecureDataConsolePage()) return;
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (approvedForms.has(form)) {
      approvedForms.delete(form);
      return;
    }

    // Immediately hold submission synchronously before async policy check
    event.preventDefault();
    event.stopPropagation();
    event.stopImmediatePropagation();

    const enabled = await isMonitoringEnabled();
    if (!enabled) {
      resubmitForm(form, event.submitter || null);
      return;
    }

    const { combinedText } = window.SecureDataDetection.extractFormTextFields(form);
    if (!combinedText) {
      resubmitForm(form, event.submitter || null);
      return;
    }

    const result = await evaluateText(combinedText, "form_submit");
    if (result.action === "ALLOW") {
      showStatusToast("SecureData: Scanned — Allowed", "ok");
      resubmitForm(form, event.submitter || null);
      return;
    }

    const proceed = await showPolicyModal(result, "Form Submit");
    if (proceed && result.action === "WARN") {
      window.SecureDataPolicyClient.logIncident({
        website: window.location.hostname || "local-page",
        event_type: "form_submit",
        detection_type: "user_override",
        risk_score: result.risk_score || 0,
        severity: result.severity || "Medium",
        action_taken: "WARN",
        explanation: "Employee acknowledged DLP warning and chose to proceed with form submission.",
      });
      resubmitForm(form, event.submitter || null);
    }
  }

  /**
   * Scan files pasted from clipboard (e.g., pasting a PDF/XLSX/CSV/TXT file into
   * webmail, chat apps, or upload portals).
   */
  async function handlePastedFiles(files) {
    const website = window.location.hostname || window.location.origin || "local-page";
    for (const file of files) {
      const prepared = await window.SecureDataFileScanner.prepareFileForScan(file);
      let result;

      if (prepared.mode === "rejected") {
        result = {
          action: "BLOCK",
          risk_score: 50,
          severity: "High",
          detections: [
            {
              detection_type: prepared.code.toLowerCase(),
              label: "File Policy Violation",
              match_count: 1,
              severity: "High",
            },
          ],
          explanation: prepared.reason,
        };
        window.SecureDataPolicyClient.logIncident({
          website,
          event_type: "paste",
          detection_type: prepared.code.toLowerCase(),
          risk_score: 50,
          severity: "High",
          action_taken: "BLOCK",
          explanation: prepared.reason,
          file_name: prepared.fileName,
          file_size: prepared.fileSize,
        });
      } else if (prepared.mode === "text") {
        result = await evaluateText(prepared.text, "paste", {
          file_name: prepared.fileName,
          file_size: prepared.fileSize,
        });
      } else {
        const resp = await window.SecureDataPolicyClient.scanFile({
          ...prepared,
          website,
        });
        result =
          resp && resp.ok && resp.data
            ? resp.data
            : {
                action: "WARN",
                risk_score: 30,
                severity: "Medium",
                detections: [],
                explanation:
                  (resp && resp.error) ||
                  "Unable to scan pasted file because the DLP backend is unavailable.",
              };
      }

      if (result.action === "BLOCK" || result.action === "WARN") {
        await showPolicyModal(result, `Pasted File: ${prepared.fileName}`);
      } else {
        showStatusToast(`SecureData: ${prepared.fileName} paste scanned — Allowed`, "ok");
      }
    }
  }

  /**
   * Universal capture-phase clipboard paste handler registered on `window`.
   * Inspects text and file pastes across standard inputs, textareas,
   * contenteditable rich editors (ChatGPT, Gmail, Notion, Slack), Shadow DOMs,
   * and custom JS paste targets while strictly excluding password/secret fields.
   */
  async function handlePaste(event) {
    if (isSecureDataConsolePage()) return;
    if (!cachedConfig.enabled) return;
    if (!event.clipboardData) return;

    const rawTarget =
      (typeof event.composedPath === "function" && event.composedPath()[0]) ||
      event.target ||
      document.activeElement;
    const target = window.SecureDataDetection.normalizeElement(rawTarget);

    // Hard privacy exclusion: never inspect passwords, hidden tokens, OTPs, or CVVs.
    if (window.SecureDataDetection.isPasswordOrSecretField(target)) return;

    // 1. Check pasted files (if any)
    if (event.clipboardData.files && event.clipboardData.files.length > 0) {
      const files = Array.from(event.clipboardData.files);
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
      await handlePastedFiles(files);
      return;
    }

    // 2. Check pasted plain text anywhere on the page
    const pastedText = event.clipboardData.getData("text/plain") || "";
    if (!pastedText.trim()) return;

    const offlineCheck = window.SecureDataDetection.runOfflineScan(
      pastedText,
      cachedConfig.confidentialKeywords
    );
    const onRestrictedSite = isRestrictedHost(window.location.hostname);
    if (!onRestrictedSite && offlineCheck.detections.length === 0) {
      return;
    }

    // Hold paste synchronously so sensitive data never flashes into the page
    event.preventDefault();
    event.stopPropagation();
    event.stopImmediatePropagation();

    const result = await evaluateText(pastedText, "paste");
    if (result.action === "ALLOW") {
      insertTextAtCursor(target, pastedText);
      showStatusToast("SecureData: Paste scanned — Allowed", "ok");
      return;
    }

    const proceed = await showPolicyModal(result, "Clipboard Paste");
    if (proceed && result.action === "WARN") {
      window.SecureDataPolicyClient.logIncident({
        website: window.location.hostname || "local-page",
        event_type: "paste",
        detection_type: "user_override",
        risk_score: result.risk_score || 0,
        severity: result.severity || "Medium",
        action_taken: "WARN",
        explanation: "Employee acknowledged DLP warning and chose to proceed with pasting sensitive content.",
      });
      insertTextAtCursor(target, pastedText);
    }
  }

  /**
   * Capture-phase handler for <input type="file"> file selection events.
   */
  async function handleFileChange(event) {
    if (isSecureDataConsolePage()) return;
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || input.type !== "file") return;
    if (!input.files || input.files.length === 0) return;

    const enabled = await isMonitoringEnabled();
    if (!enabled) return;

    const website = window.location.hostname || window.location.origin || "local-page";

    for (const file of Array.from(input.files)) {
      const prepared = await window.SecureDataFileScanner.prepareFileForScan(file);
      let result;

      if (prepared.mode === "rejected") {
        result = {
          action: "BLOCK",
          risk_score: 50,
          severity: "High",
          detections: [
            {
              detection_type: prepared.code.toLowerCase(),
              label: "File Policy Violation",
              match_count: 1,
              severity: "High",
            },
          ],
          explanation: prepared.reason,
        };
        // Persist client-side rejection event in backend audit log
        window.SecureDataPolicyClient.logIncident({
          website,
          event_type: "file_upload",
          detection_type: prepared.code.toLowerCase(),
          risk_score: 50,
          severity: "High",
          action_taken: "BLOCK",
          explanation: prepared.reason,
          file_name: prepared.fileName,
          file_size: prepared.fileSize,
        });
      } else if (prepared.mode === "text") {
        result = await evaluateText(prepared.text, "file_upload", {
          file_name: prepared.fileName,
          file_size: prepared.fileSize,
        });
      } else {
        const resp = await window.SecureDataPolicyClient.scanFile({
          ...prepared,
          website,
        });
        result =
          resp && resp.ok && resp.data
            ? resp.data
            : {
                action: "WARN",
                risk_score: 30,
                severity: "Medium",
                detections: [],
                explanation:
                  (resp && resp.error) ||
                  "Unable to scan binary document because the DLP backend is unavailable.",
              };
      }

      if (result.action === "BLOCK") {
        input.value = "";
        await showPolicyModal(result, `File: ${prepared.fileName}`);
        return;
      }

      if (result.action === "ALLOW") {
        showStatusToast(`SecureData: ${prepared.fileName} scanned — Allowed`, "ok");
      }

      if (result.action === "WARN") {
        const keep = await showPolicyModal(result, `File: ${prepared.fileName}`);
        if (!keep) {
          input.value = "";
          return;
        }
      }
    }
  }

  // Register capture-phase listeners so SecureData runs before site scripts.
  // Registering `paste` on `window` catches rich-text editors, Shadow DOMs,
  // and custom paste handlers across all websites.
  window.addEventListener("paste", handlePaste, true);
  document.addEventListener("submit", handleFormSubmit, true);
  document.addEventListener("change", handleFileChange, true);
})();
