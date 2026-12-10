"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { MetricCard } from "@/components/MetricCard";
import { IngestModal } from "@/components/IngestModal";
import { AlertDetailModal } from "@/components/AlertDetailModal";
import { fetchAlerts, fetchOverview } from "@/lib/api";
import { Alert, OverviewMetrics } from "@/lib/types";

export default function OverviewPage() {
  const [metrics, setMetrics] = useState<OverviewMetrics>({
    total_alerts_received: 0,
    investigation_groups_count: 0,
    alerts_requiring_review: 0,
    recent_investigations: [],
  });
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [isIngestOpen, setIsIngestOpen] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadData = async () => {
    try {
      const [overviewData, alertsData] = await Promise.all([
        fetchOverview(),
        fetchAlerts({ limit: 5 }),
      ]);
      setMetrics(overviewData);
      setRecentAlerts(alertsData.items || []);
    } catch (err) {
      console.error("Error loading overview data:", err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#E5E0D8] pb-5">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-[#141519]">
            Security Overview
          </h1>
          <p className="mt-1 text-sm text-[#52555E]">
            Alert tracking and active case status
          </p>
        </div>
        <div className="flex space-x-3">
          <button
            data-tour="add-alert-btn"
            onClick={() => setIsIngestOpen(true)}
            className="rounded-lg bg-[#141519] px-4 py-2 text-xs font-medium text-[#FAF8F5] transition-colors hover:bg-[#2C5E8A]"
          >
            + Add Alert
          </button>
          <Link
            data-tour="view-alerts-btn"
            href="/alerts"
            className="rounded-lg border border-[#CFC8BC] bg-white px-4 py-2 text-xs font-medium text-[#141519] transition-colors hover:bg-[#F3F0EA]"
          >
            View All Alerts
          </Link>
        </div>
      </div>

      {/* Overview Metrics */}
      <div
        data-tour="metric-cards"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3"
      >
        <MetricCard
          label="Total Alerts Received"
          value={loading ? "—" : metrics.total_alerts_received}
          subtext="All raw alerts saved in Sentinel"
        />
        <MetricCard
          label="Investigations"
          value={loading ? "—" : metrics.investigation_groups_count}
          subtext="Open security cases being checked"
        />
        <MetricCard
          label="Alerts to Review"
          value={loading ? "—" : metrics.alerts_requiring_review}
          subtext="Waiting for a person to check (never auto-closed)"
        />
      </div>

      {/* Grid: Recent Investigations & Recent Alerts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section
          data-tour="recent-investigations"
          className="rounded-xl border border-[#E5E0D8] bg-white"
        >
          <div className="flex items-center justify-between border-b border-[#E5E0D8] px-5 py-3.5">
            <h2 className="font-display text-sm font-semibold text-[#141519]">
              Recent Investigations
            </h2>
            <Link
              href="/investigations"
              className="text-xs font-medium text-[#2C5E8A] hover:underline"
            >
              All Investigations →
            </Link>
          </div>

          <div className="divide-y divide-[#E5E0D8]">
            {metrics.recent_investigations.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#7B7E88]">
                No active investigations yet.
              </div>
            ) : (
              metrics.recent_investigations.map((inv) => (
                <div
                  key={inv.id}
                  className="p-4 transition-colors hover:bg-[#FAF8F5]"
                >
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-sm font-medium text-[#141519]">
                      {inv.title}
                    </span>
                    <span className="rounded border border-[#E5E0D8] bg-[#F3F0EA] px-2 py-0.5 font-mono text-[10px] uppercase text-[#52555E]">
                      {inv.status}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-4 text-xs text-[#7B7E88]">
                    <span>Severity: {inv.severity}</span>
                    <span>Alerts: {inv.member_count}</span>
                    <span>
                      Updated: {new Date(inv.updated_at).toLocaleDateString()}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        <section
          data-tour="recent-alerts"
          className="rounded-xl border border-[#E5E0D8] bg-white"
        >
          <div className="flex items-center justify-between border-b border-[#E5E0D8] px-5 py-3.5">
            <h2 className="font-display text-sm font-semibold text-[#141519]">
              Recent Alerts
            </h2>
            <Link
              href="/alerts"
              className="text-xs font-medium text-[#2C5E8A] hover:underline"
            >
              All Alerts →
            </Link>
          </div>

          <div className="divide-y divide-[#E5E0D8]">
            {recentAlerts.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#7B7E88]">
                No alerts yet. Click &quot;+ Add Alert&quot; to add one.
              </div>
            ) : (
              recentAlerts.map((alert) => (
                <div
                  key={alert.id}
                  onClick={() => setSelectedAlert(alert)}
                  className="cursor-pointer p-4 transition-colors hover:bg-[#FAF8F5]"
                >
                  <div className="flex items-baseline justify-between gap-2">
                    <div className="flex items-center space-x-2">
                      <span className="font-mono text-[11px] text-[#7B7E88]">
                        {alert.source_type}
                      </span>
                      <span className="text-[#CFC8BC]">/</span>
                      <span className="text-sm font-medium text-[#141519]">
                        {alert.event_type}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-[#7B7E88]">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-4 text-xs text-[#7B7E88]">
                    <span className="font-mono">ID: {alert.source_identifier}</span>
                    <span>Severity: {alert.source_severity}</span>
                    {alert.hostname && (
                      <span className="font-mono">Device: {alert.hostname}</span>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Safety Rules Notice */}
      <div
        data-tour="safety-rules"
        className="rounded-xl border border-[#E5E0D8] bg-[#F3F0EA]/70 p-5 text-xs text-[#52555E]"
      >
        <div className="mb-1.5 font-display text-sm font-semibold text-[#141519]">
          Sentinel Safety Rules
        </div>
        <div className="leading-relaxed">
          • Original alerts are saved word-for-word and cannot be changed. •
          Alerts are never automatically marked safe or closed. • Email access
          is turned off by default and only works if you allow it. • Every user
          action is recorded in an activity log.
        </div>
      </div>

      <IngestModal
        isOpen={isIngestOpen}
        onClose={() => setIsIngestOpen(false)}
        onSuccess={loadData}
      />

      <AlertDetailModal
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
      />
    </div>
  );
}
