/**
 * SecureData DLP — Manifest V3 Background Service Worker
 * ------------------------------------------------------
 * What this module does:
 *   1. Stores and manages extension configuration in chrome.storage.local.
 *   2. Proxies authenticated REST API requests to the Flask policy backend.
 *   3. Maintains live session counters (scanned, warned, blocked) and badge state.
 *   4. Sends heartbeats to POST /api/health/extension-heartbeat so the Admin
 *      Dashboard shows real extension connectivity status.
 *
 * Security considerations:
 *   - Host permissions are narrowly scoped to the local Flask backend origin.
 *   - Extension API key lives solely in chrome.storage.local and is never
 *     injected into untrusted webpage contexts.
 *   - Network failures return structured { ok: false, offline: true } responses
 *     so content scripts can invoke local fallback scanning safely.
 */

const DEFAULT_CONFIG = {
  enabled: true,
  backendUrl: "http://127.0.0.1:5001",
  extensionApiKey: "securedata-dev-extension-key-change-me",
  employeeCode: "EMP-1001",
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
  scannedCount: 0,
  warnedCount: 0,
  blockedCount: 0,
  lastHeartbeatAt: null,
};

/**
 * Retrieve merged extension settings from chrome.storage.local.
 * @returns {Promise<object>}
 */
async function loadConfig() {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULT_CONFIG));
  return { ...DEFAULT_CONFIG, ...stored };
}

/**
 * Update extension toolbar badge to communicate active state at a glance.
 * @param {"ON"|"OFF"|"ERR"} state
 */
function updateBadge(state) {
  if (!chrome.action) return;
  if (state === "OFF") {
    chrome.action.setBadgeText({ text: "OFF" });
    chrome.action.setBadgeBackgroundColor({ color: "#6B7280" });
  } else if (state === "ERR") {
    chrome.action.setBadgeText({ text: "!" });
    chrome.action.setBadgeBackgroundColor({ color: "#D97706" });
  } else {
    chrome.action.setBadgeText({ text: "ON" });
    chrome.action.setBadgeBackgroundColor({ color: "#15803D" });
  }
}

/**
 * Increment local session counters based on policy decision.
 * @param {string} action - "ALLOW" | "WARN" | "BLOCK"
 */
async function incrementCounters(action) {
  const cfg = await loadConfig();
  const next = {
    scannedCount: (cfg.scannedCount || 0) + 1,
    warnedCount: cfg.warnedCount || 0,
    blockedCount: cfg.blockedCount || 0,
  };
  if (action === "WARN") next.warnedCount += 1;
  if (action === "BLOCK") next.blockedCount += 1;
  await chrome.storage.local.set(next);
}

/**
 * Convert a base64 string into a Blob suitable for FormData upload.
 * @param {string} base64
 * @param {string} mimeType
 * @returns {Blob}
 */
function base64ToBlob(base64, mimeType) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: mimeType || "application/octet-stream" });
}

/**
 * Send a lightweight heartbeat to the Flask backend so the Admin Dashboard
 * can report real extension connectivity.
 */
async function sendHeartbeat() {
  const cfg = await loadConfig();
  const baseUrl = (cfg.backendUrl || DEFAULT_CONFIG.backendUrl).replace(/\/+$/, "");
  try {
    const res = await fetch(`${baseUrl}/api/health/extension-heartbeat`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Extension-Key": cfg.extensionApiKey || "",
      },
      body: JSON.stringify({
        employee_code: cfg.employeeCode,
        monitoring_enabled: Boolean(cfg.enabled),
        extension_version: chrome.runtime.getManifest().version,
      }),
    });
    if (res.ok) {
      const data = await res.json().catch(() => ({}));
      const updates = { lastHeartbeatAt: new Date().toISOString() };
      if (Array.isArray(data.restricted_websites)) {
        updates.restrictedWebsites = data.restricted_websites;
      }
      if (Array.isArray(data.confidential_keywords)) {
        updates.confidentialKeywords = data.confidential_keywords;
      }
      await chrome.storage.local.set(updates);
      updateBadge(cfg.enabled ? "ON" : "OFF");
      return { ok: true };
    }
    updateBadge("ERR");
    return { ok: false, status: res.status };
  } catch (err) {
    updateBadge("ERR");
    return { ok: false, offline: true, error: String(err) };
  }
}

/**
 * Perform an authenticated JSON POST against the Flask backend.
 * @param {string} path
 * @param {object} body
 * @returns {Promise<object>}
 */
async function postJson(path, body) {
  const cfg = await loadConfig();
  const baseUrl = (cfg.backendUrl || DEFAULT_CONFIG.backendUrl).replace(/\/+$/, "");
  const url = `${baseUrl}${path}`;

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Extension-Key": cfg.extensionApiKey || "",
      },
      body: JSON.stringify({
        ...body,
        employee_code: body.employee_code || cfg.employeeCode,
      }),
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        error: data.error || `Backend returned HTTP ${res.status}`,
      };
    }

    updateBadge(cfg.enabled ? "ON" : "OFF");
    return { ok: true, data };
  } catch (err) {
    updateBadge("ERR");
    return {
      ok: false,
      offline: true,
      error: "Unable to reach SecureData backend service.",
    };
  }
}

/**
 * Upload a validated binary file (.pdf / .xlsx) to POST /api/scan/file.
 * @param {object} payload
 * @returns {Promise<object>}
 */
async function postFile(payload) {
  const cfg = await loadConfig();
  const baseUrl = (cfg.backendUrl || DEFAULT_CONFIG.backendUrl).replace(/\/+$/, "");
  const formData = new FormData();
  const blob = base64ToBlob(payload.base64, payload.mimeType);
  formData.append("file", blob, payload.fileName);
  formData.append("website", payload.website || "");
  formData.append("employee_code", cfg.employeeCode);
  formData.append("event_type", "file_upload");

  try {
    const res = await fetch(`${baseUrl}/api/scan/file`, {
      method: "POST",
      headers: {
        "X-Extension-Key": cfg.extensionApiKey || "",
      },
      body: formData,
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        error: data.error || `Backend returned HTTP ${res.status}`,
      };
    }

    updateBadge(cfg.enabled ? "ON" : "OFF");
    return { ok: true, data };
  } catch (err) {
    updateBadge("ERR");
    return {
      ok: false,
      offline: true,
      error: "Unable to reach SecureData backend service.",
    };
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  const cfg = await loadConfig();
  await chrome.storage.local.set(cfg);
  updateBadge(cfg.enabled ? "ON" : "OFF");
  sendHeartbeat();
});

chrome.runtime.onStartup.addListener(async () => {
  const cfg = await loadConfig();
  updateBadge(cfg.enabled ? "ON" : "OFF");
  sendHeartbeat();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.enabled) {
    updateBadge(changes.enabled.newValue ? "ON" : "OFF");
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    if (!message || !message.type) {
      sendResponse({ ok: false, error: "Invalid message." });
      return;
    }

    if (message.type === "GET_CONFIG") {
      const cfg = await loadConfig();
      // Keep cached restricted sites and custom keywords fresh automatically
      const lastMs = cfg.lastHeartbeatAt ? Date.parse(cfg.lastHeartbeatAt) : 0;
      if (!lastMs || Date.now() - lastMs > 60000) {
        sendHeartbeat().catch(() => {});
      }
      sendResponse({
        ok: true,
        config: {
          enabled: cfg.enabled,
          employeeCode: cfg.employeeCode,
          restrictedWebsites: cfg.restrictedWebsites || DEFAULT_CONFIG.restrictedWebsites,
          confidentialKeywords:
            cfg.confidentialKeywords || DEFAULT_CONFIG.confidentialKeywords,
        },
      });
      return;
    }

    if (message.type === "SEND_HEARTBEAT") {
      sendResponse(await sendHeartbeat());
      return;
    }

    if (message.type === "SCAN_TEXT") {
      const result = await postJson("/api/scan/text", {
        ...message.payload,
        record_event: true,
      });
      if (result.ok && result.data) {
        await incrementCounters(result.data.action || "ALLOW");
      } else if (message.payload && message.payload.fallback_action) {
        await incrementCounters(message.payload.fallback_action);
      }
      sendResponse(result);
      return;
    }

    if (message.type === "SCAN_FILE") {
      const result = await postFile(message.payload || {});
      if (result.ok && result.data) {
        await incrementCounters(result.data.action || "ALLOW");
      }
      sendResponse(result);
      return;
    }

    if (message.type === "LOG_INCIDENT") {
      const result = await postJson("/api/incidents", message.payload || {});
      if (result.ok && message.payload && message.payload.action_taken === "BLOCK") {
        await incrementCounters("BLOCK");
      }
      sendResponse(result);
      return;
    }

    sendResponse({ ok: false, error: `Unknown message type: ${message.type}` });
  })();

  // Return true to keep the message channel open for async sendResponse
  return true;
});
