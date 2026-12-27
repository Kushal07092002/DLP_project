import React, { useEffect, useState } from "react";
import { ArrowUpDown, ChevronLeft, ChevronRight, Search } from "lucide-react";
import { api } from "../api/client";
import { Badge, formatTimestamp } from "../components/Badge";
import { IncidentDetailDrawer } from "../components/IncidentDetailDrawer";

export function IncidentsPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [pages, setPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);

  const [filters, setFilters] = useState({
    search: "",
    action: "",
    severity: "",
    status: "",
    sort_by: "created_at",
    sort_dir: "desc",
    page: 1,
    per_page: 12,
  });

  async function fetchIncidents(params = filters) {
    setLoading(true);
    setError("");
    try {
      const res = await api.getIncidents(params);
      setItems(res.items || []);
      setTotal(res.total || 0);
      setPages(Math.max(1, res.pages || 1));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const timer = setTimeout(() => fetchIncidents(filters), 150);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters]);

  function toggleSort(column) {
    setFilters((prev) => ({
      ...prev,
      sort_by: column,
      sort_dir: prev.sort_by === column && prev.sort_dir === "desc" ? "asc" : "desc",
      page: 1,
    }));
  }

  return (
    <div className="space-y-4">
      <div className="bg-white border border-gray-200 rounded-md p-3.5 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-gray-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search ID, employee, website, detection type..."
            value={filters.search}
            onChange={(e) => setFilters((p) => ({ ...p, search: e.target.value, page: 1 }))}
            className="w-full pl-8 pr-3 py-1.5 text-[12.5px] border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
          />
        </div>

        <select
          value={filters.action}
          onChange={(e) => setFilters((p) => ({ ...p, action: e.target.value, page: 1 }))}
          className="px-2.5 py-1.5 text-[12.5px] border border-gray-300 rounded-md bg-white text-gray-700"
        >
          <option value="">All Actions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="WARN">WARN</option>
          <option value="BLOCK">BLOCK</option>
        </select>

        <select
          value={filters.severity}
          onChange={(e) => setFilters((p) => ({ ...p, severity: e.target.value, page: 1 }))}
          className="px-2.5 py-1.5 text-[12.5px] border border-gray-300 rounded-md bg-white text-gray-700"
        >
          <option value="">All Severities</option>
          <option value="Low">Low</option>
          <option value="Medium">Medium</option>
          <option value="High">High</option>
          <option value="Critical">Critical</option>
        </select>

        <select
          value={filters.status}
          onChange={(e) => setFilters((p) => ({ ...p, status: e.target.value, page: 1 }))}
          className="px-2.5 py-1.5 text-[12.5px] border border-gray-300 rounded-md bg-white text-gray-700"
        >
          <option value="">All Statuses</option>
          <option value="Open">Open</option>
          <option value="Investigating">Investigating</option>
          <option value="Resolved">Resolved</option>
          <option value="False Positive">False Positive</option>
        </select>
      </div>

      {error && (
        <div className="px-4 py-2.5 text-[13px] bg-red-50 border border-red-200 text-red-700 rounded-md">
          {error}
        </div>
      )}

      <div className="bg-white border border-gray-200 rounded-md overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-[12.5px]">
            <thead className="bg-[#FAFAFA] border-b border-gray-200 text-left text-gray-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Incident ID</th>
                <th className="px-4 py-2.5 font-medium">
                  <button
                    type="button"
                    onClick={() => toggleSort("created_at")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    Timestamp <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="px-4 py-2.5 font-medium">Employee</th>
                <th className="px-4 py-2.5 font-medium">
                  <button
                    type="button"
                    onClick={() => toggleSort("website")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    Website <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="px-4 py-2.5 font-medium">Detection Type</th>
                <th className="px-4 py-2.5 font-medium">
                  <button
                    type="button"
                    onClick={() => toggleSort("risk_score")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    Risk Score <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="px-4 py-2.5 font-medium">Action</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200">
              {!loading && items.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-gray-500">
                    No incidents match the current filters.
                  </td>
                </tr>
              )}
              {items.map((row) => (
                <tr
                  key={row.id}
                  onClick={() => setSelectedId(row.id)}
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
                  <td className="px-4 py-2.5 text-gray-700 max-w-[180px] truncate">
                    {row.website}
                  </td>
                  <td className="px-4 py-2.5 text-gray-600 max-w-[200px] truncate">
                    {row.detection_type}
                  </td>
                  <td className="px-4 py-2.5 tabular-nums font-medium text-gray-900">
                    {row.risk_score} <span className="text-gray-400 font-normal">({row.severity})</span>
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge value={row.action_taken} />
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge value={row.status} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="px-4 py-2.5 border-t border-gray-200 bg-[#FAFAFA] flex items-center justify-between text-[12px] text-gray-600">
          <span className="tabular-nums">
            Showing {items.length} of {total} incident{total === 1 ? "" : "s"}
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={filters.page <= 1}
              onClick={() => setFilters((p) => ({ ...p, page: Math.max(1, p.page - 1) }))}
              className="p-1 border border-gray-300 rounded bg-white hover:bg-gray-50 disabled:opacity-40"
              aria-label="Previous page"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
            <span className="px-2 tabular-nums">
              Page {filters.page} / {pages}
            </span>
            <button
              type="button"
              disabled={filters.page >= pages}
              onClick={() => setFilters((p) => ({ ...p, page: Math.min(pages, p.page + 1) }))}
              className="p-1 border border-gray-300 rounded bg-white hover:bg-gray-50 disabled:opacity-40"
              aria-label="Next page"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      <IncidentDetailDrawer
        incidentId={selectedId}
        onClose={() => setSelectedId(null)}
        onStatusUpdated={() => fetchIncidents(filters)}
      />
    </div>
  );
}
