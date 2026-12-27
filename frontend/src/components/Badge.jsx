import React from "react";

/**
 * Restrained semantic badges for policy actions, severities, and incident statuses.
 */
const STYLES = {
  ALLOW: "bg-green-50 text-green-700 border-green-200",
  WARN: "bg-amber-50 text-amber-700 border-amber-200",
  BLOCK: "bg-red-50 text-red-700 border-red-200",
  Low: "bg-gray-50 text-gray-700 border-gray-200",
  Medium: "bg-amber-50 text-amber-700 border-amber-200",
  High: "bg-orange-50 text-orange-700 border-orange-200",
  Critical: "bg-red-50 text-red-700 border-red-200",
  Open: "bg-red-50 text-red-700 border-red-200",
  Investigating: "bg-blue-50 text-blue-700 border-blue-200",
  Resolved: "bg-green-50 text-green-700 border-green-200",
  "False Positive": "bg-gray-100 text-gray-700 border-gray-200",
  CONFIG: "bg-blue-50 text-blue-700 border-blue-200",
  MAINTENANCE: "bg-gray-100 text-gray-700 border-gray-200",
};

export function Badge({ value, label }) {
  const key = String(value ?? "");
  const cls = STYLES[key] || "bg-gray-50 text-gray-700 border-gray-200";
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-[11px] font-medium rounded border whitespace-nowrap ${cls}`}
    >
      {label || key}
    </span>
  );
}

export function formatTimestamp(isoString) {
  if (!isoString) return "—";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return isoString;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
