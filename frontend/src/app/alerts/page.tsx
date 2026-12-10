"use client";

import { useEffect, useState } from "react";
import { AlertDetailModal } from "@/components/AlertDetailModal";
import { IngestModal } from "@/components/IngestModal";
import { fetchAlerts } from "@/lib/api";
import { Alert } from "@/lib/types";

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [isIngestOpen, setIsIngestOpen] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadAlerts = async () => {
    setLoading(true);
    try {
      const data = await fetchAlerts({
        search: search || undefined,
        severity: severityFilter || undefined,
        source_type: sourceFilter || undefined,
        limit: 50,
      });
      setAlerts(data.items || []);
      setTotal(data.total || 0);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAlerts();
  }, [severityFilter, sourceFilter]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    loadAlerts();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#E5E0D8] pb-5">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-[#141519]">
            Security Alerts
          </h1>
          <p className="mt-1 text-sm text-[#52555E]">
            Showing {alerts.length} of {total} alerts
          </p>
        </div>
        <button
          onClick={() => setIsIngestOpen(true)}
          className="rounded-lg bg-[#141519] px-4 py-2 text-xs font-medium text-[#FAF8F5] transition-colors hover:bg-[#2C5E8A]"
        >
          + Add Alert
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-[#E5E0D8] bg-white p-3.5 text-xs">
        <form onSubmit={handleSearchSubmit} className="flex-1 min-w-[220px]">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search computer name, IP, username, or ID..."
            className="w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3 py-2 text-xs text-[#141519] placeholder-[#7B7E88] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
          />
        </form>

        <select
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value)}
          className="rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3 py-2 text-xs text-[#141519] focus:outline-none"
        >
          <option value="">All Sources</option>
          <option value="SIEM_ALERT">SIEM</option>
          <option value="EDR_ALERT">EDR</option>
          <option value="FIREWALL_ALERT">Firewall</option>
          <option value="MANUAL_UPLOAD">Manual</option>
        </select>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3 py-2 text-xs text-[#141519] focus:outline-none"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>

        <button
          onClick={loadAlerts}
          className="rounded-lg border border-[#CFC8BC] bg-white px-3.5 py-2 font-medium text-[#141519] hover:bg-[#F3F0EA]"
        >
          Refresh
        </button>
      </div>

      {/* Alerts Table */}
      <div className="overflow-x-auto rounded-xl border border-[#E5E0D8] bg-white">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-[#E5E0D8] bg-[#F3F0EA]/70 text-[#52555E]">
            <tr>
              <th className="px-4 py-3 font-medium">Time (UTC)</th>
              <th className="px-4 py-3 font-medium">Source</th>
              <th className="px-4 py-3 font-medium">Severity</th>
              <th className="px-4 py-3 font-medium">Event</th>
              <th className="px-4 py-3 font-medium">Device / IP</th>
              <th className="px-4 py-3 font-medium">User</th>
              <th className="px-4 py-3 font-medium">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E5E0D8]">
            {loading ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-[#7B7E88]">
                  Loading alerts...
                </td>
              </tr>
            ) : alerts.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-[#7B7E88]">
                  No alerts found. Use &quot;+ Add Alert&quot; to add one.
                </td>
              </tr>
            ) : (
              alerts.map((alert) => (
                <tr
                  key={alert.id}
                  onClick={() => setSelectedAlert(alert)}
                  className="cursor-pointer transition-colors hover:bg-[#FAF8F5]"
                >
                  <td className="px-4 py-3 font-mono text-[11px] text-[#52555E] whitespace-nowrap">
                    {new Date(alert.timestamp).toISOString().replace(".000Z", "Z")}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#7B7E88] whitespace-nowrap">
                    {alert.source_type}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span className="rounded border border-[#E5E0D8] bg-[#FAF8F5] px-2 py-0.5 text-[11px] font-medium text-[#141519]">
                      {alert.source_severity}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-medium text-[#141519]">
                    {alert.event_type}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#52555E] whitespace-nowrap">
                    {alert.hostname || alert.source_ip || "—"}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#52555E] whitespace-nowrap">
                    {alert.username || "—"}
                  </td>
                  <td className="px-4 py-3 text-[11px] text-[#7B7E88] whitespace-nowrap">
                    {alert.status}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <IngestModal
        isOpen={isIngestOpen}
        onClose={() => setIsIngestOpen(false)}
        onSuccess={loadAlerts}
      />

      <AlertDetailModal
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
      />
    </div>
  );
}
