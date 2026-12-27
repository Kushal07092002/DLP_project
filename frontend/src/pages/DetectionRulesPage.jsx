import React, { useEffect, useState } from "react";
import { api } from "../api/client";
import { ConfirmModal } from "../components/ConfirmModal";

export function DetectionRulesPage() {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [pendingRule, setPendingRule] = useState(null);
  const [saving, setSaving] = useState(false);

  async function loadRules() {
    setLoading(true);
    setError("");
    try {
      const res = await api.getPolicies();
      setRules(res.items || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadRules();
  }, []);

  function updateLocal(id, field, value) {
    setRules((prev) =>
      prev.map((r) => (r.id === id ? { ...r, [field]: value } : r))
    );
  }

  async function commitRuleUpdate() {
    if (!pendingRule) return;
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      const res = await api.updatePolicy(pendingRule.id, {
        enabled: pendingRule.enabled,
        risk_weight: Number(pendingRule.risk_weight),
        action: pendingRule.action,
      });
      setRules((prev) =>
        prev.map((r) => (r.id === pendingRule.id ? res.policy : r))
      );
      setSuccess(`Updated rule "${res.policy.label}".`);
      setPendingRule(null);
    } catch (err) {
      setError(err.message);
      setPendingRule(null);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-4">
      <p className="text-[13px] text-gray-500">
        Enable or disable individual detectors, tune deduplicated risk weights, and set default
        policy actions. Pattern matches identify pattern-like data only.
      </p>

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

      <div className="bg-white border border-gray-200 rounded-md overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-[12.5px]">
            <thead className="bg-[#FAFAFA] border-b border-gray-200 text-left text-gray-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Detection Rule</th>
                <th className="px-4 py-2.5 font-medium">Enabled</th>
                <th className="px-4 py-2.5 font-medium">Risk Weight</th>
                <th className="px-4 py-2.5 font-medium">Rule Action</th>
                <th className="px-4 py-2.5 font-medium text-right">Update</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200">
              {loading && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-gray-500">
                    Loading detection rules...
                  </td>
                </tr>
              )}
              {rules.map((rule) => (
                <tr key={rule.id} className="align-top">
                  <td className="px-4 py-3 max-w-md">
                    <div className="font-medium text-gray-900">{rule.label}</div>
                    <div className="text-[11.5px] text-gray-500 mt-0.5">{rule.description}</div>
                    {rule.disclaimer && (
                      <div className="text-[11px] text-gray-400 mt-1">{rule.disclaimer}</div>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        onChange={(e) => updateLocal(rule.id, "enabled", e.target.checked)}
                        className="rounded border-gray-300 text-[#1D4ED8] focus:ring-blue-200"
                      />
                      <span className="text-[12px] text-gray-700">
                        {rule.enabled ? "Active" : "Disabled"}
                      </span>
                    </label>
                  </td>
                  <td className="px-4 py-3">
                    <input
                      type="number"
                      min={0}
                      max={100}
                      value={rule.risk_weight}
                      onChange={(e) => updateLocal(rule.id, "risk_weight", e.target.value)}
                      className="w-20 px-2.5 py-1 text-[12.5px] border border-gray-300 rounded-md tabular-nums"
                    />
                  </td>
                  <td className="px-4 py-3">
                    <select
                      value={rule.action}
                      onChange={(e) => updateLocal(rule.id, "action", e.target.value)}
                      className="px-2.5 py-1 text-[12.5px] border border-gray-300 rounded-md bg-white"
                    >
                      <option value="ALLOW">ALLOW</option>
                      <option value="WARN">WARN</option>
                      <option value="BLOCK">BLOCK</option>
                    </select>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      type="button"
                      onClick={() => setPendingRule(rule)}
                      className="px-3 py-1 text-[12px] font-medium text-gray-800 bg-white border border-gray-300 rounded-md hover:bg-gray-50"
                    >
                      Save
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmModal
        open={Boolean(pendingRule)}
        title="Confirm Rule Update"
        description={
          pendingRule
            ? `Apply changes to "${pendingRule.label}"? Status: ${
                pendingRule.enabled ? "Active" : "Disabled"
              }, Risk Weight: +${pendingRule.risk_weight}, Action: ${pendingRule.action}.`
            : ""
        }
        confirmLabel="Apply Rule"
        busy={saving}
        onConfirm={commitRuleUpdate}
        onCancel={() => setPendingRule(null)}
      />
    </div>
  );
}
