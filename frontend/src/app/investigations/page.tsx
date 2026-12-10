"use client";

import { useEffect, useState } from "react";
import { fetchInvestigations } from "@/lib/api";
import { InvestigationSummary } from "@/lib/types";

export default function InvestigationsPage() {
  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchInvestigations().then((data) => {
      setInvestigations(data);
      setLoading(false);
    });
  }, []);

  return (
    <div className="space-y-6">
      <div className="border-b border-[#E5E0D8] pb-5">
        <h1 className="font-display text-2xl font-semibold tracking-tight text-[#141519]">
          Investigations
        </h1>
        <p className="mt-1 text-sm text-[#52555E]">
          Case tracking and related alerts
        </p>
      </div>

      <div className="rounded-xl border border-[#E5E0D8] bg-[#F3F0EA]/70 p-4 text-xs text-[#52555E]">
        <div className="font-display text-sm font-semibold text-[#141519] mb-1">
          How investigations work
        </div>
        <p className="leading-relaxed">
          Cases let you group related alerts together and review them in one
          place. Alerts are never grouped or closed without human review.
        </p>
      </div>

      <div className="rounded-xl border border-[#E5E0D8] bg-white">
        <div className="border-b border-[#E5E0D8] px-5 py-3.5 text-xs font-medium text-[#52555E]">
          Active Investigations ({investigations.length})
        </div>
        <div className="divide-y divide-[#E5E0D8]">
          {loading ? (
            <div className="p-6 text-center text-xs text-[#7B7E88]">
              Loading investigations...
            </div>
          ) : investigations.length === 0 ? (
            <div className="p-6 text-center text-xs text-[#7B7E88]">
              No active investigations yet.
            </div>
          ) : (
            investigations.map((inv) => (
              <div key={inv.id} className="p-5 hover:bg-[#FAF8F5] transition-colors">
                <div className="flex items-baseline justify-between gap-3">
                  <span className="font-display text-base font-medium text-[#141519]">
                    {inv.title}
                  </span>
                  <span className="rounded border border-[#E5E0D8] bg-[#F3F0EA] px-2.5 py-0.5 font-mono text-[11px] text-[#52555E]">
                    {inv.status}
                  </span>
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-6 text-xs text-[#7B7E88]">
                  <span className="font-mono">Case ID: {inv.id}</span>
                  <span>Severity: {inv.severity}</span>
                  <span>Related Alerts: {inv.member_count}</span>
                  <span>Updated: {new Date(inv.updated_at).toLocaleDateString()}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
