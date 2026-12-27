/**
 * SecureData DLP — Policy Client (Message-Passing Bridge)
 * -------------------------------------------------------
 * What this module does:
 *   Wraps chrome.runtime.sendMessage calls from the content script to the
 *   privileged Manifest V3 background service worker.
 *
 * Security considerations:
 *   - Content scripts run in an isolated world on untrusted web pages.
 *   - API keys and backend URLs are NEVER exposed to window/page scripts.
 *   - All network communication flows through the background service worker.
 */

(function (global) {
  "use strict";

  /**
   * Send a typed message to background.js and resolve with its response.
   * @param {object} payload
   * @returns {Promise<object>}
   */
  function sendMessage(payload) {
    return new Promise((resolve) => {
      if (
        typeof chrome === "undefined" ||
        !chrome.runtime ||
        typeof chrome.runtime.sendMessage !== "function"
      ) {
        resolve({ ok: false, offline: true, error: "Extension runtime unavailable." });
        return;
      }

      try {
        chrome.runtime.sendMessage(payload, (response) => {
          if (chrome.runtime.lastError) {
            resolve({
              ok: false,
              offline: true,
              error: chrome.runtime.lastError.message,
            });
            return;
          }
          resolve(response || { ok: false, offline: true, error: "Empty response." });
        });
      } catch (err) {
        resolve({ ok: false, offline: true, error: String(err) });
      }
    });
  }

  function getConfig() {
    return sendMessage({ type: "GET_CONFIG" });
  }

  function scanText(payload) {
    return sendMessage({ type: "SCAN_TEXT", payload });
  }

  function scanFile(payload) {
    return sendMessage({ type: "SCAN_FILE", payload });
  }

  function logIncident(payload) {
    return sendMessage({ type: "LOG_INCIDENT", payload });
  }

  const api = {
    getConfig,
    scanText,
    scanFile,
    logIncident,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    global.SecureDataPolicyClient = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
