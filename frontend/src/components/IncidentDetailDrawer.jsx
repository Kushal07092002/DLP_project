import React, { useEffect, useState } from "react";
import { X } from "lucide-react";
import { api } from "../api/client";
import { Badge, formatBytes, formatTimestamp } from "./Badge";

const STATUS_OPTIONS = ["Open", "Investigating", "Resolved", "False Positive"];

export function IncidentDetailDrawer({ incidentId, onClose, onStatusUpdated }) {
  const [incident, setIncident] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [updating, setUpdating] = useState(false);

  useEffect(() => {
    if (!incidentId) {
      setIncident(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError("");
    api
      .getIncident(incidentId)
      .then((res) => {
        if (active) setIncident(res.incident);
      })
      .catch((err) => {
        if (active) setError(err.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [incidentId]);

  if (!incidentId) return null;

  async function handleStatusChange(e) {
    const newStatus = e.target.value;
    setUpdating(true);
    setError("");
    try {
      const res = await api.updateIncidentStatus(incidentId, newStatus);
      setIncident(res.incident);
      if (onStatusUpdated) onStatusUpdated(res.incident);
    } catch (err) {
      setError(err.message);
    } finally {
      setUpdating(false);
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-gray-900/30">
      <div className="w-full max-w-lg h-full bg-white border-l border-gray-200 flex flex-col">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-gray-200">
          <div>
            <h2 className="text-sm font-semibold text-gray-900">
              {incident ? incident.incident_uid : "Incident Details"}
            </h2>
            <p className="text-xs text-gray-500 mt-0.5">
              Metadata-only record — raw sensitive values are never stored.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 text-gray-400 hover:text-gray-700 rounded"
            aria-label="Close drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {loading && <div className="text-[13px] text-gray-500">Loading incident details...</div>}
          {error && (
            <div className="px-3 py-2 text-[13px] bg-red-50 border border-red-200 text-red-700 rounded-md">
              {error}
            </div>
          )}

          {incident && !loading && (
            <>
              <div className="flex items-center gap-2 flex-wrap">
                <Badge value={incident.action_taken} />
                <Badge value={incident.severity} />
                <span className="text-xs font-medium text-gray-600 tabular-nums border border-gray-200 rounded px-2 py-0.5 bg-[#FAFAFA]">
                  Risk Score: {incident.risk_score} / 100
                </span>
              </div>

              <div className="grid grid-cols-2 gap-x-4 gap-y-3 text-[13px] border border-gray-200 rounded-md p-3.5 bg-[#FAFAFA]">
                <div>
                  <div className="text-[11px] text-gray-500">Timestamp</div>
                  <div className="font-medium text-gray-900 mt-0.5">
                    {formatTimestamp(incident.created_at)}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-gray-500">Employee ID</div>
                  <div className="font-medium text-gray-900 mt-0.5">{incident.employee_code}</div>
                </div>
                <div>
                  <div className="text-[11px] text-gray-500">Destination Website</div>
                  <div className="font-medium text-gray-900 mt-0.5 break-all">
                    {incident.website}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-gray-500">Event Channel</div>
                  <div className="font-medium text-gray-900 mt-0.5">{incident.event_type}</div>
                </div>
                {incident.file_name && (
                  <>
                    <div>
                      <div className="text-[11px] text-gray-500">File Name</div>
                      <div className="font-medium text-gray-900 mt-0.5 break-all">
                        {incident.file_name}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-gray-500">File Size</div>
                      <div className="font-medium text-gray-900 mt-0.5 tabular-nums">
                        {formatBytes(incident.file_size)}
                      </div>
                    </div>
                  </>
                )}
              </div>

              <div>
                <label className="block text-xs font-medium text-gray-700 mb-1.5">
                  Incident Status
                </label>
                <select
                  value={incident.status}
                  disabled={updating}
                  onChange={handleStatusChange}
                  className="w-full px-3 py-2 text-[13px] border border-gray-300 rounded-md bg-white text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
                >
                  {STATUS_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wide mb-2">
                  Policy Decision Explanation
                </h3>
                <p className="text-[13px] text-gray-700 leading-relaxed bg-[#FAFAFA] border border-gray-200 rounded-md p-3">
                  {incident.explanation || "No policy explanation recorded."}
                </p>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wide mb-2">
                  Detection Metadata
                </h3>
                {incident.detections && incident.detections.length > 0 ? (
                  <div className="border border-gray-200 rounded-md overflow-hidden">
                    <table className="w-full text-[12.5px]">
                      <thead className="bg-[#FAFAFA] border-b border-gray-200 text-gray-500 text-left">
                        <tr>
                          <th className="px-3 py-2 font-medium">Category</th>
                          <th className="px-3 py-2 font-medium">Matches</th>
                          <th className="px-3 py-2 font-medium">Severity</th>
                          <th className="px-3 py-2 font-medium text-right">Weight</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-200">
                        {incident.detections.map((d, idx) => (
                          <tr key={`${d.detection_type}-${idx}`}>
                            <td className="px-3 py-2 text-gray-900 font-medium">
                              {d.label || d.detection_type}
                            </td>
                            <td className="px-3 py-2 tabular-nums text-gray-700">
                              {d.match_count}
                            </td>
                            <td className="px-3 py-2">
                              <Badge value={d.severity} />
                            </td>
                            <td className="px-3 py-2 text-right tabular-nums text-gray-700">
                              +{d.risk_weight}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="text-[13px] text-gray-500 border border-gray-200 rounded-md p-3 bg-[#FAFAFA]">
                    No content pattern detections recorded for this event.
                  </div>
                )}
              </div>

              {incident.risk_breakdown && incident.risk_breakdown.length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wide mb-2">
                    Risk Score Breakdown (Capped at 100)
                  </h3>
                  <ul className="border border-gray-200 rounded-md divide-y divide-gray-200 text-[12.5px]">
                    {incident.risk_breakdown.map((item, idx) => (
                      <li key={idx} className="flex items-center justify-between px-3 py-2">
                        <span className="text-gray-700">{item.factor}</span>
                        <span className="font-medium text-gray-900 tabular-nums">
                          +{item.weight}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
