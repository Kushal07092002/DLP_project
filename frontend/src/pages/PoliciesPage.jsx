import React, { useEffect, useState } from "react";
import { Plus, X } from "lucide-react";
import { api } from "../api/client";
import { ConfirmModal } from "../components/ConfirmModal";

function TagListEditor({ title, description, placeholder, items, onAdd, onRemove, tone = "neutral" }) {
  const [draft, setDraft] = useState("");
  const badgeTone =
    tone === "red"
      ? "bg-red-50 border-red-200 text-red-700"
      : tone === "green"
      ? "bg-green-50 border-green-200 text-green-700"
      : "bg-gray-50 border-gray-200 text-gray-800";

  function handleAdd(e) {
    e.preventDefault();
    const cleaned = draft.trim().toLowerCase();
    if (!cleaned) return;
    onAdd(cleaned);
    setDraft("");
  }

  return (
    <div className="bg-white border border-gray-200 rounded-md p-4">
      <h2 className="text-[13.5px] font-semibold text-gray-900">{title}</h2>
      <p className="text-[12px] text-gray-500 mt-0.5 mb-3">{description}</p>

      <form onSubmit={handleAdd} className="flex gap-2 mb-3">
        <input
          type="text"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder={placeholder}
          className="flex-1 px-3 py-1.5 text-[12.5px] border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
        />
        <button
          type="submit"
          className="inline-flex items-center gap-1 px-3 py-1.5 text-[12.5px] font-medium border border-gray-300 rounded-md bg-white text-gray-800 hover:bg-gray-50"
        >
          <Plus className="w-3.5 h-3.5" /> Add
        </button>
      </form>

      {items.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {items.map((item) => (
            <span
              key={item}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-[12px] border rounded ${badgeTone}`}
            >
              <span>{item}</span>
              <button
                type="button"
                onClick={() => onRemove(item)}
                className="opacity-60 hover:opacity-100"
                aria-label={`Remove ${item}`}
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          ))}
        </div>
      ) : (
        <div className="text-[12px] text-gray-400">No entries configured.</div>
      )}
    </div>
  );
}

export function PoliciesPage() {
  const [config, setConfig] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    api
      .getPolicyConfig()
      .then((res) => setConfig(res))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  function updateThreshold(field, value) {
    setConfig((prev) => ({
      ...prev,
      risk_thresholds: {
        ...prev.risk_thresholds,
        [field]: value === "" ? "" : Number(value),
      },
    }));
  }

  function addItem(field, val) {
    setConfig((prev) => ({
      ...prev,
      [field]: prev[field].includes(val) ? prev[field] : [...prev[field], val],
    }));
  }

  function removeItem(field, val) {
    setConfig((prev) => ({
      ...prev,
      [field]: prev[field].filter((x) => x !== val),
    }));
  }

  function validateBeforeConfirm() {
    setError("");
    setSuccess("");
    const rt = config.risk_thresholds;
    if (rt.warn_threshold >= rt.block_threshold) {
      setError("Warning threshold must be strictly lower than the Block threshold.");
      return;
    }
    if (rt.warn_threshold < 1 || rt.block_threshold > 100) {
      setError("Risk thresholds must stay within 1 to 100.");
      return;
    }
    setConfirmOpen(true);
  }

  async function saveChanges() {
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      const res = await api.updatePolicyConfig(config);
      setConfig(res.config);
      setSuccess("Security policy configuration saved and logged to audit trail.");
      setConfirmOpen(false);
    } catch (err) {
      setError(err.message);
      setConfirmOpen(false);
    } finally {
      setSaving(false);
    }
  }

  if (loading || !config) {
    return <div className="text-[13px] text-gray-500">Loading security policy configuration...</div>;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-gray-500">
          Configure risk score thresholds, confidential keywords, and destination domain policies.
        </p>
        <button
          type="button"
          onClick={validateBeforeConfirm}
          className="px-3.5 py-1.5 text-[13px] font-medium text-white bg-[#111827] hover:bg-gray-800 rounded-md"
        >
          Save Policy Changes
        </button>
      </div>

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

      {/* Risk thresholds */}
      <div className="bg-white border border-gray-200 rounded-md p-4">
        <h2 className="text-[13.5px] font-semibold text-gray-900">Risk Score Thresholds</h2>
        <p className="text-[12px] text-gray-500 mt-0.5 mb-4">
          Demonstration thresholds (0–100 scale, capped at 100). Adjust to tune sensitivity.
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <label className="block">
            <span className="text-[12px] font-medium text-gray-700">WARN Threshold</span>
            <input
              type="number"
              min={1}
              max={99}
              value={config.risk_thresholds.warn_threshold}
              onChange={(e) => updateThreshold("warn_threshold", e.target.value)}
              className="mt-1 w-full px-3 py-1.5 text-[13px] border border-gray-300 rounded-md tabular-nums"
            />
            <span className="text-[11px] text-gray-400">Default: 20</span>
          </label>

          <label className="block">
            <span className="text-[12px] font-medium text-gray-700">BLOCK Threshold</span>
            <input
              type="number"
              min={2}
              max={100}
              value={config.risk_thresholds.block_threshold}
              onChange={(e) => updateThreshold("block_threshold", e.target.value)}
              className="mt-1 w-full px-3 py-1.5 text-[13px] border border-gray-300 rounded-md tabular-nums"
            />
            <span className="text-[11px] text-gray-400">Default: 50</span>
          </label>

          <label className="block">
            <span className="text-[12px] font-medium text-gray-700">
              Restricted Domain Weight
            </span>
            <input
              type="number"
              min={0}
              max={100}
              value={config.risk_thresholds.restricted_domain_weight}
              onChange={(e) => updateThreshold("restricted_domain_weight", e.target.value)}
              className="mt-1 w-full px-3 py-1.5 text-[13px] border border-gray-300 rounded-md tabular-nums"
            />
            <span className="text-[11px] text-gray-400">Default: +30</span>
          </label>
        </div>
      </div>

      <TagListEditor
        title="Confidential Keywords"
        description="Case-insensitive words or phrases triggering Confidential Keyword detection."
        placeholder="e.g., project phoenix"
        items={config.confidential_keywords}
        onAdd={(v) => addItem("confidential_keywords", v)}
        onRemove={(v) => removeItem("confidential_keywords", v)}
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <TagListEditor
          title="Approved Websites"
          description="Trusted domains. Content policy is STILL evaluated on approved destinations."
          placeholder="e.g., acxiom.com"
          items={config.approved_websites}
          onAdd={(v) => addItem("approved_websites", v)}
          onRemove={(v) => removeItem("approved_websites", v)}
          tone="green"
        />

        <TagListEditor
          title="Restricted Websites"
          description="Disallowed external destinations. Submissions to matching domains are always BLOCKED."
          placeholder="e.g., pastebin.com"
          items={config.restricted_websites}
          onAdd={(v) => addItem("restricted_websites", v)}
          onRemove={(v) => removeItem("restricted_websites", v)}
          tone="red"
        />
      </div>

      <ConfirmModal
        open={confirmOpen}
        title="Confirm Policy Update"
        description={`Save changes immediately? WARN threshold: ${config.risk_thresholds.warn_threshold}, BLOCK threshold: ${config.risk_thresholds.block_threshold}, Keywords: ${config.confidential_keywords.length}, Approved sites: ${config.approved_websites.length}, Restricted sites: ${config.restricted_websites.length}. This update will be recorded in Audit Logs.`}
        confirmLabel="Save Policy"
        busy={saving}
        onConfirm={saveChanges}
        onCancel={() => setConfirmOpen(false)}
      />
    </div>
  );
}
