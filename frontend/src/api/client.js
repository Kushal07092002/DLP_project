/**
 * SecureData API Client
 * ---------------------
 * Centralized fetch wrapper communicating with the Flask backend API.
 * Uses Vite env `VITE_API_BASE_URL` or defaults to relative `/api` (proxied in dev).
 */

const IS_VERCEL_PROD =
  typeof window !== "undefined" &&
  window.location.hostname === "dlp-project-ecru.vercel.app";

// Route deployed Vercel traffic through same-origin vercel.json /api proxy
// to eliminate CORS preflight issues regardless of stale backend env vars.
const API_BASE = IS_VERCEL_PROD
  ? ""
  : (import.meta.env.VITE_API_BASE_URL || "").replace(/\/+$/, "");

const TOKEN_KEY = "securedata_admin_token";
const LAST_USERNAME_KEY = "securedata_last_username";

export function getStoredToken() {
  try {
    return localStorage.getItem(TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

export function setStoredToken(token) {
  try {
    if (token) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
  } catch {
    // Ignore storage failures in restricted modes
  }
}

export function getLastUsername() {
  try {
    return localStorage.getItem(LAST_USERNAME_KEY) || "";
  } catch {
    return "";
  }
}

export function setLastUsername(username) {
  try {
    const clean = String(username || "").trim();
    if (clean) {
      localStorage.setItem(LAST_USERNAME_KEY, clean);
    }
  } catch {
    // Ignore storage failures in restricted modes
  }
}

const OFFLINE_MESSAGE =
  "Unable to reach the SecureData backend API. Make sure the Flask server is running on port 5001.";

async function request(path, options = {}) {
  const token = getStoredToken();
  const headers = {
    ...(options.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
    ...(options.headers || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
    });
  } catch {
    throw new Error(OFFLINE_MESSAGE);
  }

  if (response.status === 401 && !path.startsWith("/api/auth/")) {
    window.dispatchEvent(new CustomEvent("securedata:unauthorized"));
  }

  const contentType = response.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  const data = isJson
    ? await response.json().catch(() => ({}))
    : await response.text();

  if (!response.ok) {
    if (response.status >= 500 && !isJson) {
      const err = new Error(OFFLINE_MESSAGE);
      err.status = response.status;
      throw err;
    }
    const message =
      (data && typeof data === "object" && data.error) ||
      `Request failed (HTTP ${response.status})`;
    const err = new Error(message);
    err.status = response.status;
    throw err;
  }

  return data;
}

export const api = {
  getHealth: () => request("/api/health"),
  getOrgHealth: () => request("/api/health/status"),

  login: (username, password) =>
    request("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  getSignupConfig: () => request("/api/auth/signup-config"),
  signup: (username, name, password, inviteCode = "", organizationName = "") =>
    request("/api/auth/signup", {
      method: "POST",
      body: JSON.stringify({
        username,
        name,
        password,
        ...(inviteCode ? { invite_code: inviteCode } : {}),
        ...(organizationName ? { organization_name: organizationName } : {}),
      }),
    }),
  getMe: () => request("/api/auth/me"),

  getOverview: (days = 14) => request(`/api/analytics/overview?days=${days}`),

  getIncidents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    });
    return request(`/api/incidents?${qs.toString()}`);
  },
  getIncident: (id) => request(`/api/incidents/${id}`),
  updateIncidentStatus: (id, status) =>
    request(`/api/incidents/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),

  getPolicies: () => request("/api/policies"),
  updatePolicy: (id, payload) =>
    request(`/api/policies/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  getPolicyConfig: () => request("/api/policies/config"),
  updatePolicyConfig: (payload) =>
    request("/api/policies/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  getAuditLogs: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    });
    return request(`/api/audit-logs?${qs.toString()}`);
  },

  exportAuditLogsCsv: async (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    });
    const token = getStoredToken();
    const res = await fetch(`${API_BASE}/api/audit-logs/export?${qs.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      throw new Error(`CSV export failed (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "securedata_audit_logs.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  getSettings: () => request("/api/settings"),
  updateSettings: (payload) =>
    request("/api/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  rotateExtensionKey: () =>
    request("/api/settings/rotate-key", {
      method: "POST",
    }),
  downloadExtensionZip: async (slug = "org") => {
    const token = getStoredToken();
    const res = await fetch(`${API_BASE}/api/extension/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      throw new Error(`Extension download failed (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `securedata-extension-${slug}.zip`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  runRetentionCleanup: () =>
    request("/api/settings/retention-cleanup", {
      method: "POST",
    }),
};
