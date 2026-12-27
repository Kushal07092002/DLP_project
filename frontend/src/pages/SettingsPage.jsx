import React, { useEffect, useState } from "react";
import { useOutletContext } from "react-router-dom";
import { Copy, Download, Eye, EyeOff, RefreshCw, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { formatTimestamp } from "../components/Badge";
import { ConfirmModal } from "../components/ConfirmModal";

export function SettingsPage() {
  const { health } = useOutletContext() || {};
  const [settings, setSettings] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [saving, setSaving] = useState(false);
  const [cleanupOpen, setCleanupOpen] = useState(false);
  const [rotateOpen, setRotateOpen] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [downloading, setDownloading] = useState(false);

  async function loadSettings() {
    setLoading(true);
    setError("");
    try {
      const res = await api.getSettings();
      setSettings(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadSettings();
  }, []);

  async function handleSave() {
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      const res = await api.updateSettings({
        monitoring_enabled: settings.monitoring_enabled,
        data_retention_days: Number(settings.data_retention_days),
      });
      setSettings((prev) => ({
        ...prev,
        monitoring_enabled: res.monitoring_enabled,
        data_retention_days: res.data_retention_days,
      }));
      setSuccess("System settings saved.");
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  async function handleRotateKey() {
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      const res = await api.rotateExtensionKey();
      setSettings((prev) => ({
        ...prev,
        organization: {
          ...prev.organization,
          extension_api_key: res.extension_api_key,
        },
      }));
      setShowKey(true);
      setSuccess(res.message);
      setRotateOpen(false);
    } catch (err) {
      setError(err.message);
      setRotateOpen(false);
    } finally {
      setSaving(false);
    }
  }

  async function handleCopyKey() {
    const key = settings?.organization?.extension_api_key || "";
    if (!key) return;
    try {
      await navigator.clipboard.writeText(key);
      setSuccess("Organization extension API key copied to clipboard.");
    } catch {
      setError("Could not copy automatically. Reveal the key and copy manually.");
    }
  }

  async function handleDownloadExtension() {
    setDownloading(true);
    setError("");
    setSuccess("");
    try {
      await api.downloadExtensionZip(settings?.organization?.slug || "org");
      setSuccess(
        "Downloaded pre-configured Chrome Extension (.zip). Unzip and load via chrome://extensions/ → Developer mode → Load unpacked."
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setDownloading(false);
    }
  }

  async function handleCleanup() {
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      const res = await api.runRetentionCleanup();
      setSuccess(
        `Retention cleanup completed: ${res.deleted_incidents} incident(s) and ${res.deleted_audit_logs} audit log(s) removed.`
      );
      setCleanupOpen(false);
    } catch (err) {
      setError(err.message);
      setCleanupOpen(false);
    } finally {
      setSaving(false);
    }
  }

  if (loading || !settings) {
    return <div className="text-[13px] text-gray-500">Loading settings...</div>;
  }

  const backendOk = health?.status === "ok";
  const extInfo = settings.extension || {};
  const org = settings.organization || {};
  const apiKey = org.extension_api_key || "";
  const maskedKey = apiKey ? `${apiKey.slice(0, 6)}${"•".repeat(20)}${apiKey.slice(-4)}` : "—";

  return (
    <div className="space-y-4 max-w-4xl">
      {error && (
        <div className="px-4 py-2.5 text-[13px] bg-red-50 border border-red-200 text-red-700 rounded-md">
          {error}
        </div>
      )}
      {success && (
        <div className="px-4 py-2.5 text-[13px] bg-green-50 border border-green-200 text-green-700 rounded-md">
          {success}
        </div>
      )}

      {/* Organization & Chrome Extension Distribution */}
      <div className="bg-white border border-gray-200 rounded-md p-4 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-[13.5px] font-semibold text-gray-900">
              Organization &amp; Chrome Extension Distribution
            </h2>
            <p className="text-[12px] text-gray-500 mt-0.5">
              Workspace: <strong className="text-gray-800">{org.name}</strong> ({org.slug}) —
              completely isolated from other organizations.
            </p>
          </div>
          <button
            type="button"
            onClick={handleDownloadExtension}
            disabled={downloading}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[12.5px] font-medium text-white bg-[#1D4ED8] hover:bg-blue-800 rounded-md disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            {downloading ? "Packaging..." : "Download Extension (.zip)"}
          </button>
        </div>

        <div className="border border-gray-200 rounded-md p-3 bg-[#FAFAFA] space-y-2">
          <div className="text-[11.5px] font-medium text-gray-600">
            Organization Extension API Key
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <code className="flex-1 min-w-[200px] px-2.5 py-1.5 text-[12px] bg-white border border-gray-200 rounded font-mono text-gray-800 break-all">
              {showKey ? apiKey : maskedKey}
            </code>
            <button
              type="button"
              onClick={() => setShowKey((s) => !s)}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[12px] bg-white border border-gray-300 rounded-md hover:bg-gray-50"
            >
              {showKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              {showKey ? "Hide" : "Reveal"}
            </button>
            <button
              type="button"
              onClick={handleCopyKey}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[12px] bg-white border border-gray-300 rounded-md hover:bg-gray-50"
            >
              <Copy className="w-3.5 h-3.5" /> Copy
            </button>
            <button
              type="button"
              onClick={() => setRotateOpen(true)}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[12px] text-amber-800 bg-amber-50 border border-amber-200 rounded-md hover:bg-amber-100"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Rotate
            </button>
          </div>
          <p className="text-[11.5px] text-gray-500">
            The downloaded <code>.zip</code> is already pre-configured with your backend URL and
            this organization&apos;s API key. Unzip it, load via <code>chrome://extensions/</code>{" "}
            → <strong>Developer mode</strong> → <strong>Load unpacked</strong>, and set a unique
            Employee ID (e.g., <code>EMP-PC01</code>) in the popup on each PC.
          </p>
        </div>
      </div>

      {/* Connection status panels */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-white border border-gray-200 rounded-md p-4">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-[13.5px] font-semibold text-gray-900">Backend API Status</h2>
            <span
              className={`text-[11px] font-medium px-2 py-0.5 rounded-full border ${
                backendOk
                  ? "bg-green-50 border-green-200 text-green-700"
                  : "bg-red-50 border-red-200 text-red-700"
              }`}
            >
              {backendOk ? "Connected" : "Offline"}
            </span>
          </div>
          <dl className="text-[12.5px] space-y-1.5 text-gray-600 mt-3">
            <div className="flex justify-between">
              <dt>Database</dt>
              <dd className="font-medium text-gray-900">{health?.database || "unknown"}</dd>
            </div>
            <div className="flex justify-between">
              <dt>API Version</dt>
              <dd className="font-medium text-gray-900">{settings.version}</dd>
            </div>
            <div className="flex justify-between">
              <dt>Max Upload Scan Size</dt>
              <dd className="font-medium text-gray-900 tabular-nums">
                {settings.max_file_size_mb} MB
              </dd>
            </div>
          </dl>
        </div>

        <div className="bg-white border border-gray-200 rounded-md p-4">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-[13.5px] font-semibold text-gray-900">Chrome Extension Status</h2>
            <span
              className={`text-[11px] font-medium px-2 py-0.5 rounded-full border ${
                extInfo.connected
                  ? "bg-green-50 border-green-200 text-green-700"
                  : "bg-gray-50 border-gray-200 text-gray-600"
              }`}
            >
              {extInfo.connected ? "Active" : "No Recent Heartbeat"}
            </span>
          </div>
          <dl className="text-[12.5px] space-y-1.5 text-gray-600 mt-3">
            <div className="flex justify-between">
              <dt>Last Heartbeat</dt>
              <dd className="font-medium text-gray-900">
                {extInfo.last_seen ? formatTimestamp(extInfo.last_seen) : "Never"}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt>Reported Employee</dt>
              <dd className="font-medium text-gray-900">{extInfo.employee_code || "—"}</dd>
            </div>
            <div className="flex justify-between">
              <dt>Extension Version</dt>
              <dd className="font-medium text-gray-900">{extInfo.extension_version || "—"}</dd>
            </div>
          </dl>
        </div>
      </div>

      {/* Monitoring & retention */}
      <div className="bg-white border border-gray-200 rounded-md p-4 space-y-4">
        <div>
          <h2 className="text-[13.5px] font-semibold text-gray-900">
            Monitoring &amp; Data Retention
          </h2>
          <p className="text-[12px] text-gray-500 mt-0.5">
            Controls scanning enforcement and metadata retention exclusively for {org.name}.
          </p>
        </div>

        <label className="flex items-center justify-between gap-4 border border-gray-200 rounded-md p-3 bg-[#FAFAFA] cursor-pointer">
          <div>
            <div className="text-[13px] font-medium text-gray-900">Organization DLP Monitoring</div>
            <div className="text-[11.5px] text-gray-500">
              When disabled, scan endpoints return ALLOW without inspecting submissions for this
              organization.
            </div>
          </div>
          <input
            type="checkbox"
            checked={Boolean(settings.monitoring_enabled)}
            onChange={(e) =>
              setSettings((p) => ({ ...p, monitoring_enabled: e.target.checked }))
            }
            className="w-4 h-4 rounded border-gray-300 text-[#1D4ED8]"
          />
        </label>

        <div className="flex flex-wrap items-end gap-3">
          <label className="block">
            <span className="text-[12px] font-medium text-gray-700">Retention Period (days)</span>
            <input
              type="number"
              min={1}
              max={3650}
              value={settings.data_retention_days}
              onChange={(e) =>
                setSettings((p) => ({ ...p, data_retention_days: e.target.value }))
              }
              className="mt-1 w-40 px-3 py-1.5 text-[13px] border border-gray-300 rounded-md tabular-nums"
            />
          </label>

          <button
            type="button"
            onClick={handleSave}
            disabled={saving}
            className="px-3.5 py-1.5 text-[13px] font-medium text-white bg-[#111827] hover:bg-gray-800 rounded-md disabled:opacity-50"
          >
            {saving ? "Saving..." : "Save Settings"}
          </button>

          <button
            type="button"
            onClick={() => setCleanupOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[13px] font-medium text-red-700 bg-white border border-red-200 hover:bg-red-50 rounded-md"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Run Retention Cleanup
          </button>
        </div>
      </div>

      {/* Application info & scope */}
      <div className="bg-white border border-gray-200 rounded-md p-4">
        <h2 className="text-[13.5px] font-semibold text-gray-900">
          Application Scope &amp; Security Disclosure
        </h2>
        <ul className="mt-2.5 space-y-1.5 text-[12.5px] text-gray-600 list-disc pl-5 leading-relaxed">
          <li>
            <strong>{settings.service} v{settings.version}</strong> is an educational enterprise
            prototype demonstrating multi-tenant browser-based DLP architecture.
          </li>
          <li>
            Enforcement covers supported HTML form submissions, clipboard pastes, and{" "}
            <code className="text-gray-800">&lt;input type="file"&gt;</code> selections. It does
            not replace OS-level endpoint DLP, network proxies, or CASB platforms.
          </li>
          <li>
            Passwords, hidden inputs, OTP/CVV fields, and keystroke sequences are never collected.
          </li>
          <li>
            Pattern matching detects <em>pattern-like</em> values (e.g., Aadhaar-like 12-digit or
            Luhn-passing card-like numbers) and does not perform authoritative UIDAI or bank
            validation.
          </li>
        </ul>
      </div>

      <ConfirmModal
        open={rotateOpen}
        title="Rotate Extension API Key"
        description="Immediately invalidate the current Chrome Extension API key? Existing employee extensions using the old key will stop authenticating until re-downloaded or updated."
        confirmLabel="Rotate Key"
        danger
        busy={saving}
        onConfirm={handleRotateKey}
        onCancel={() => setRotateOpen(false)}
      />

      <ConfirmModal
        open={cleanupOpen}
        title="Run Data Retention Cleanup"
        description={`Permanently remove all incidents and audit logs older than ${settings.data_retention_days} day(s) for ${org.name}? This action cannot be undone.`}
        confirmLabel="Purge Expired Records"
        danger
        busy={saving}
        onConfirm={handleCleanup}
        onCancel={() => setCleanupOpen(false)}
      />
    </div>
  );
}
