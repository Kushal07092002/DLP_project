import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from "recharts";
import { RefreshCw } from "lucide-react";
import { api } from "../api/client";
import { Badge, formatTimestamp } from "../components/Badge";
import { IncidentDetailDrawer } from "../components/IncidentDetailDrawer";

const SEVERITY_COLORS = {
  Low: "#9CA3AF",
  Medium: "#D97706",
  High: "#EA580C",
  Critical: "#DC2626",
};

export function OverviewPage() {
  const [data, setData] = useState(null);
  const [days, setDays] = useState(14);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);

  async function loadOverview(rangeDays = days) {
    setLoading(true);
    setError("");
    try {
      const res = await api.getOverview(rangeDays);
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadOverview(days);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [days]);

  const summary = data?.summary || {
    total_events: 0,
    sensitive_detections: 0,
    allowed_events: 0,
    warning_events: 0,
    blocked_events: 0,
    high_risk_incidents: 0,
  };
  const trend = data?.activity_trend || [];
  const distribution = data?.risk_distribution || [];
  const recent = data?.recent_incidents || [];
  const hasEvents = summary.total_events > 0;

  return (
    <div className="space-y-5">
      {/* Compact toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-gray-500">
          Real-time monitoring metrics calculated directly from recorded database events.
        </p>
        <div className="flex items-center gap-2">
          <select
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
            className="px-2.5 py-1.5 text-[12.5px] border border-gray-200 rounded-md bg-white text-gray-700"
          >
            <option value={7}>Last 7 days</option>
            <option value={14}>Last 14 days</option>
            <option value={30}>Last 30 days</option>
          </select>
          <button
            type="button"
            onClick={() => loadOverview(days)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[12.5px] font-medium border border-gray-200 rounded-md bg-white text-gray-700 hover:bg-gray-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="px-4 py-2.5 text-[13px] bg-red-50 border border-red-200 text-red-700 rounded-md">
          {error}
        </div>
      )}

      {/* Structured hairline KPI strip (no huge floating cards) */}
      <div className="bg-white border border-gray-200 rounded-md overflow-hidden grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6">
        {[
          { label: "Total Scanned", value: summary.total_events, tone: "text-gray-900" },
          { label: "Sensitive Hits", value: summary.sensitive_detections, tone: "text-gray-900" },
          { label: "Allowed", value: summary.allowed_events, tone: "text-green-700" },
          { label: "Warnings", value: summary.warning_events, tone: "text-amber-700" },
          { label: "Blocked", value: summary.blocked_events, tone: "text-red-700" },
          { label: "High / Critical", value: summary.high_risk_incidents, tone: "text-red-700" },
        ].map((metric) => (
          <div
            key={metric.label}
            className="px-4 py-3.5 border-b border-r border-gray-200 -mb-px -mr-px"
          >
            <div className="text-[11.5px] font-medium text-gray-500">{metric.label}</div>
            <div className={`text-[22px] font-semibold mt-1 tabular-nums ${metric.tone}`}>
              {loading && !data ? "—" : metric.value}
            </div>
          </div>
        ))}
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 bg-white border border-gray-200 rounded-md p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-[13.5px] font-semibold text-gray-900">
              Security Activity Trend
            </h2>
            <div className="flex items-center gap-3 text-[11px] text-gray-500">
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-[#15803D]" /> Allowed
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-[#D97706]" /> Warning
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-[#DC2626]" /> Blocked
              </span>
            </div>
          </div>
          {hasEvents && trend.length > 0 ? (
            <div className="h-[240px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={trend} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E5E7EB" vertical={false} />
                  <XAxis
                    dataKey="date"
                    tick={{ fontSize: 11, fill: "#6B7280" }}
                    tickFormatter={(v) => v.slice(5)}
                    axisLine={{ stroke: "#E5E7EB" }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fill: "#6B7280" }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      fontSize: 12,
                      borderRadius: 6,
                      border: "1px solid #E5E7EB",
                      boxShadow: "none",
                    }}
                  />
                  <Bar dataKey="allowed" stackId="a" fill="#15803D" name="Allowed" />
                  <Bar dataKey="warnings" stackId="a" fill="#D97706" name="Warning" />
                  <Bar dataKey="blocked" stackId="a" fill="#DC2626" name="Blocked" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-[240px] flex flex-col items-center justify-center text-center border border-dashed border-gray-200 rounded-md bg-[#FAFAFA] px-4">
              <div className="text-[13px] font-medium text-gray-700">No monitoring activity yet</div>
              <p className="text-[12px] text-gray-500 mt-1 max-w-sm">
                Charts populate strictly from live scans submitted through the Chrome Extension or
                scanning API.
              </p>
            </div>
          )}
        </div>

        <div className="bg-white border border-gray-200 rounded-md p-4">
          <h2 className="text-[13.5px] font-semibold text-gray-900 mb-3">Risk Distribution</h2>
          {hasEvents ? (
            <div className="h-[240px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={distribution} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E5E7EB" vertical={false} />
                  <XAxis
                    dataKey="severity"
                    tick={{ fontSize: 11, fill: "#6B7280" }}
                    axisLine={{ stroke: "#E5E7EB" }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fill: "#6B7280" }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      fontSize: 12,
                      borderRadius: 6,
                      border: "1px solid #E5E7EB",
                      boxShadow: "none",
                    }}
                  />
                  <Bar dataKey="count" name="Events" radius={[3, 3, 0, 0]}>
                    {distribution.map((entry) => (
                      <Cell
                        key={entry.severity}
                        fill={SEVERITY_COLORS[entry.severity] || "#9CA3AF"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-[240px] flex flex-col items-center justify-center text-center border border-dashed border-gray-200 rounded-md bg-[#FAFAFA] px-4">
              <div className="text-[13px] font-medium text-gray-700">No risk data recorded</div>
              <p className="text-[12px] text-gray-500 mt-1">
                Submit a synthetic scan to inspect risk classification.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Recent incidents table */}
      <div className="bg-white border border-gray-200 rounded-md overflow-hidden">
        <div className="px-4 py-3 border-b border-gray-200 flex items-center justify-between">
          <h2 className="text-[13.5px] font-semibold text-gray-900">Recent Security Events</h2>
          <Link
            to="/incidents"
            className="text-[12px] font-medium text-[#1D4ED8] hover:underline"
          >
            View all incidents
          </Link>
        </div>

        {recent.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-[12.5px]">
              <thead className="bg-[#FAFAFA] border-b border-gray-200 text-left text-gray-500">
                <tr>
                  <th className="px-4 py-2 font-medium">Incident ID</th>
                  <th className="px-4 py-2 font-medium">Timestamp</th>
                  <th className="px-4 py-2 font-medium">Employee</th>
                  <th className="px-4 py-2 font-medium">Website</th>
                  <th className="px-4 py-2 font-medium">Detection</th>
                  <th className="px-4 py-2 font-medium">Risk</th>
                  <th className="px-4 py-2 font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200">
                {recent.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => setSelectedIncidentId(row.id)}
                    className="hover:bg-gray-50 cursor-pointer"
                  >
                    <td className="px-4 py-2.5 font-medium text-gray-900 tabular-nums whitespace-nowrap">
                      {row.incident_uid}
                    </td>
                    <td className="px-4 py-2.5 text-gray-600 whitespace-nowrap">
                      {formatTimestamp(row.created_at)}
                    </td>
                    <td className="px-4 py-2.5 text-gray-700 whitespace-nowrap">
                      {row.employee_code}
                    </td>
                    <td className="px-4 py-2.5 text-gray-700 max-w-[200px] truncate">
                      {row.website}
                    </td>
                    <td className="px-4 py-2.5 text-gray-600 max-w-[200px] truncate">
                      {row.detection_type}
                    </td>
                    <td className="px-4 py-2.5 tabular-nums font-medium text-gray-900">
                      {row.risk_score}
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge value={row.action_taken} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="px-4 py-10 text-center text-[13px] text-gray-500">
            No security events recorded yet. Load the Chrome Extension or run{" "}
            <code className="text-gray-700 bg-gray-100 px-1.5 py-0.5 rounded text-[12px]">
              demo/run_demo_scenarios.py
            </code>{" "}
            to generate synthetic test events.
          </div>
        )}
      </div>

      <IncidentDetailDrawer
        incidentId={selectedIncidentId}
        onClose={() => setSelectedIncidentId(null)}
        onStatusUpdated={() => loadOverview(days)}
      />
    </div>
  );
}
