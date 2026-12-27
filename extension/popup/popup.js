/**
 * SecureData DLP — Extension Popup Controller
 * -------------------------------------------
 * Reads and updates settings in chrome.storage.local and checks live
 * connectivity against the Flask backend GET /api/health endpoint.
 */

const DEFAULTS = {
  enabled: true,
  backendUrl: "http://127.0.0.1:5001",
  extensionApiKey: "securedata-dev-extension-key-change-me",
  employeeCode: "EMP-1001",
  scannedCount: 0,
  warnedCount: 0,
  blockedCount: 0,
};

const els = {
  backendStatus: document.getElementById("backendStatus"),
  enabledToggle: document.getElementById("enabledToggle"),
  monitoringHint: document.getElementById("monitoringHint"),
  scannedCount: document.getElementById("scannedCount"),
  warnedCount: document.getElementById("warnedCount"),
  blockedCount: document.getElementById("blockedCount"),
  employeeCodeInput: document.getElementById("employeeCodeInput"),
  backendUrlInput: document.getElementById("backendUrlInput"),
  apiKeyInput: document.getElementById("apiKeyInput"),
  saveConfigBtn: document.getElementById("saveConfigBtn"),
  saveMessage: document.getElementById("saveMessage"),
  resetStatsBtn: document.getElementById("resetStatsBtn"),
  openDemoLink: document.getElementById("openDemoLink"),
};

function renderState(cfg) {
  els.enabledToggle.checked = Boolean(cfg.enabled);
  els.monitoringHint.textContent = cfg.enabled
    ? "Inspecting supported forms & files"
    : "Monitoring paused by user";
  els.scannedCount.textContent = String(cfg.scannedCount || 0);
  els.warnedCount.textContent = String(cfg.warnedCount || 0);
  els.blockedCount.textContent = String(cfg.blockedCount || 0);
  els.employeeCodeInput.value = cfg.employeeCode || DEFAULTS.employeeCode;
  els.backendUrlInput.value = cfg.backendUrl || DEFAULTS.backendUrl;
  els.apiKeyInput.value = cfg.extensionApiKey || "";
  if (els.openDemoLink) {
    const base = (cfg.backendUrl || DEFAULTS.backendUrl).replace(/\/+$/, "");
    els.openDemoLink.href = `${base}/demo`;
  }
}

async function pingBackend(backendUrl) {
  const base = (backendUrl || DEFAULTS.backendUrl).replace(/\/+$/, "");
  try {
    const res = await fetch(`${base}/api/health`, { method: "GET" });
    if (res.ok) {
      els.backendStatus.textContent = "Connected";
      els.backendStatus.className = "status-pill status-online";
      chrome.runtime.sendMessage({ type: "SEND_HEARTBEAT" });
      return;
    }
  } catch (_err) {
    // Offline or blocked
  }
  els.backendStatus.textContent = "Offline";
  els.backendStatus.className = "status-pill status-offline";
}

async function init() {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULTS));
  const cfg = { ...DEFAULTS, ...stored };
  renderState(cfg);
  await pingBackend(cfg.backendUrl);
}

els.enabledToggle.addEventListener("change", async () => {
  const enabled = els.enabledToggle.checked;
  await chrome.storage.local.set({ enabled });
  els.monitoringHint.textContent = enabled
    ? "Inspecting supported forms & files"
    : "Monitoring paused by user";
  chrome.runtime.sendMessage({ type: "SEND_HEARTBEAT" });
});

els.saveConfigBtn.addEventListener("click", async () => {
  const employeeCode = els.employeeCodeInput.value.trim() || DEFAULTS.employeeCode;
  const backendUrl =
    els.backendUrlInput.value.trim().replace(/\/+$/, "") || DEFAULTS.backendUrl;
  const extensionApiKey = els.apiKeyInput.value.trim();

  await chrome.storage.local.set({ employeeCode, backendUrl, extensionApiKey });
  if (els.openDemoLink) {
    els.openDemoLink.href = `${backendUrl}/demo`;
  }
  els.saveMessage.textContent = "Settings saved.";
  await pingBackend(backendUrl);
  setTimeout(() => {
    els.saveMessage.textContent = "";
  }, 2500);
});

els.resetStatsBtn.addEventListener("click", async () => {
  await chrome.storage.local.set({
    scannedCount: 0,
    warnedCount: 0,
    blockedCount: 0,
  });
  els.scannedCount.textContent = "0";
  els.warnedCount.textContent = "0";
  els.blockedCount.textContent = "0";
});

init();
