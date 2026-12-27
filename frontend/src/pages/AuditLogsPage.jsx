import React, { useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, Download, Search } from "lucide-react";
import { api } from "../api/client";
import { Badge, formatTimestamp } from "../components/Badge";

export function AuditLogsPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [pages, setPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState("");

  const [filters, setFilters] = useState({
    search: "",
    decision: "",
    start_date: "",
    end_date: "",
    page: 1,
    per_page: 15,
  });

  async function loadLogs(params = filters) {
    setLoading(true);
    setError("");
    try {
      const res = await api.getAuditLogs(params);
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
    const timer = setTimeout(() => loadLogs(filters), 150);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters]);

  async function handleExport() {
    setExporting(true);
    setError("");
    try {
      await api.exportAuditLogsCsv({
        search: filters.search,
        decision: filters.decision,
        start_date: filters.start_date,
        end_date: filters.end_date,
      });
    } catch (err) {
      setError(err.message);
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="bg-white border border-gray-200 rounded-md p-3.5 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[180px]">
          <Search className="w-3.5 h-3.5 text-gray-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search employee, website, reason..."
            value={filters.search}
            onChange={(e) => setFilters((p) => ({ ...p, search: e.target.value, page: 1 }))}
            className="w-full pl-8 pr-3 py-1.5 text-[12.5px] border border-gray-300 rounded-md"
          />
        </div>

        <select
          value={filters.decision}
          onChange={(e) => setFilters((p) => ({ ...p, decision: e.target.value, page: 1 }))}
          className="px-2.5 py-1.5 text-[12.5px] border border-gray-300 rounded-md bg-white"
        >
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="WARN">WARN</option>
          <option value="BLOCK">BLOCK</option>
          <option value="CONFIG">CONFIG</option>
          <option value="MAINTENANCE">MAINTENANCE</option>
        </select>

        <input
          type="date"
          value={filters.start_date}
          onChange={(e) => setFilters((p) => ({ ...p, start_date: e.target.value, page: 1 }))}
          className="px-2.5 py-1.5 text-[12.5px] border border-gray-300 rounded-md bg-white"
          title="Start date"
        />

        <input
          type="date"
          value={filters.end_date}
          onChange={(e) => setFilters((p) => ({ ...p, end_date: e.target.value, page: 1 }))}
          className="px-2.5 py-1.5 text-[12.5px] border border-gray-300 rounded-md bg-white"
          title="End date"
        />

        <button
          type="button"
          onClick={handleExport}
          disabled={exporting}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[12.5px] font-medium text-white bg-[#111827] hover:bg-gray-800 rounded-md disabled:opacity-50"
        >
          <Download className="w-3.5 h-3.5" />
          {exporting ? "Exporting..." : "Export CSV"}
        </button>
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
                <th className="px-4 py-2.5 font-medium">Timestamp</th>
                <th className="px-4 py-2.5 font-medium">Employee / Actor</th>
                <th className="px-4 py-2.5 font-medium">Website</th>
                <th className="px-4 py-2.5 font-medium">Event Type</th>
                <th className="px-4 py-2.5 font-medium">Decision</th>
                <th className="px-4 py-2.5 font-medium">Detection Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200">
              {!loading && items.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-gray-500">
                    No audit log entries recorded yet.
                  </td>
                </tr>
              )}
              {items.map((row) => (
                <tr key={row.id} className="hover:bg-gray-50">
                  <td className="px-4 py-2.5 text-gray-600 whitespace-nowrap">
                    {formatTimestamp(row.timestamp)}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <span className="font-medium text-gray-900">{row.employee_code}</span>
                    <span className="text-gray-400 text-[11px] ml-1.5">({row.actor})</span>
                  </td>
                  <td className="px-4 py-2.5 text-gray-700 max-w-[160px] truncate">
                    {row.website}
                  </td>
                  <td className="px-4 py-2.5 text-gray-600 whitespace-nowrap">
                    {row.event_type}
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge value={row.policy_decision} />
                  </td>
                  <td className="px-4 py-2.5 text-gray-600 max-w-[340px]">
                    {row.detection_reason || row.event_description}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="px-4 py-2.5 border-t border-gray-200 bg-[#FAFAFA] flex items-center justify-between text-[12px] text-gray-600">
          <span className="tabular-nums">
            Showing {items.length} of {total} log entr{total === 1 ? "y" : "ies"}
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
    </div>
  );
}
