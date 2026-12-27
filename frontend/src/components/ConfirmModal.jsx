import React from "react";
import { X } from "lucide-react";

/**
 * Reusable confirmation modal used before saving policy or retention changes.
 */
export function ConfirmModal({ open, title, description, confirmLabel = "Confirm", danger = false, onConfirm, onCancel, busy = false }) {
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-gray-900/40 p-4">
      <div className="w-full max-w-md bg-white border border-gray-200 rounded-md shadow-lg">
        <div className="flex items-center justify-between px-4 py-3 border-b border-gray-200">
          <h3 className="text-sm font-semibold text-gray-900">{title}</h3>
          <button
            type="button"
            onClick={onCancel}
            className="text-gray-400 hover:text-gray-600 p-0.5 rounded"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="px-4 py-3.5 text-[13px] text-gray-600 leading-relaxed">
          {description}
        </div>
        <div className="flex items-center justify-end gap-2 px-4 py-3 bg-[#FAFAFA] border-t border-gray-200 rounded-b-md">
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            className="px-3 py-1.5 text-[13px] font-medium text-gray-700 bg-white border border-gray-300 rounded-md hover:bg-gray-50 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={busy}
            className={`px-3 py-1.5 text-[13px] font-medium text-white rounded-md disabled:opacity-50 ${
              danger
                ? "bg-red-600 hover:bg-red-700"
                : "bg-[#111827] hover:bg-gray-800"
            }`}
          >
            {busy ? "Working..." : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
