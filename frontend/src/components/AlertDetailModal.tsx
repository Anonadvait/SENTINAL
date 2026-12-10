"use client";

import { useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Alert } from "@/lib/types";

interface AlertDetailModalProps {
  alert: Alert | null;
  onClose: () => void;
}

export function AlertDetailModal({ alert, onClose }: AlertDetailModalProps) {
  const [activeTab, setActiveTab] = useState<"summary" | "raw" | "normalized">(
    "summary"
  );

  return (
    <AnimatePresence>
      {alert && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18 }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.97, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: 8 }}
            transition={{ type: "spring", stiffness: 360, damping: 28 }}
            className="relative flex max-h-[90vh] w-full max-w-4xl flex-col rounded-2xl border border-[#CFC8BC] bg-white text-[#141519] shadow-xl"
          >
        <div className="flex items-center justify-between border-b border-[#E5E0D8] px-6 py-4">
          <div>
            <div className="flex items-center space-x-2 font-mono text-xs text-[#7B7E88]">
              <span>{alert.source_type}</span>
              <span>/</span>
              <span>{alert.source_identifier}</span>
            </div>
            <h2 className="mt-1 font-display text-lg font-semibold tracking-tight text-[#141519]">
              {alert.event_type}
            </h2>
          </div>

          <button
            onClick={onClose}
            className="rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3 py-1.5 text-xs font-medium text-[#52555E] hover:bg-[#F3F0EA] hover:text-[#141519]"
          >
            Close
          </button>
        </div>

        <div className="flex border-b border-[#E5E0D8] bg-[#FAF8F5] px-6 text-xs font-medium">
          {(
            [
              { id: "summary", label: "Summary & Details" },
              { id: "raw", label: "Original Alert" },
              { id: "normalized", label: "Standard Format" },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`relative px-3 py-3 transition-colors ${
                activeTab === tab.id
                  ? "text-[#141519]"
                  : "text-[#7B7E88] hover:text-[#141519]"
              }`}
            >
              {tab.label}
              {activeTab === tab.id && (
                <motion.span
                  layoutId="alert-modal-tab-underline"
                  transition={{ type: "spring", stiffness: 420, damping: 32 }}
                  className="absolute right-0 bottom-0 left-0 h-[2px] bg-[#141519]"
                />
              )}
            </button>
          ))}
        </div>

        <div className="overflow-y-auto p-6 text-xs">
          {activeTab === "summary" && (
            <div className="space-y-5">
              <div className="grid grid-cols-2 gap-4 rounded-xl border border-[#E5E0D8] bg-[#FAF8F5] p-4">
                <div>
                  <div className="text-[11px] text-[#7B7E88]">Severity</div>
                  <div className="mt-1 font-medium text-[#141519]">
                    {alert.source_severity}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[#7B7E88]">Status</div>
                  <div className="mt-1 font-medium text-[#141519]">
                    {alert.status}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[#7B7E88]">
                    Time Alert Happened
                  </div>
                  <div className="mt-1 font-mono text-[#52555E]">
                    {new Date(alert.timestamp).toISOString()}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[#7B7E88]">
                    Time Received by Sentinel
                  </div>
                  <div className="mt-1 font-mono text-[#52555E]">
                    {new Date(alert.ingested_at).toISOString()}
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-[#E5E0D8] bg-[#FAF8F5] p-4">
                <div className="mb-3 font-display text-xs font-semibold text-[#141519]">
                  Device &amp; Network Details
                </div>
                <div className="grid grid-cols-2 gap-4 font-mono text-[11px]">
                  <div>
                    <span className="text-[#7B7E88]">Source IP: </span>
                    <span className="text-[#141519]">{alert.source_ip || "—"}</span>
                  </div>
                  <div>
                    <span className="text-[#7B7E88]">Destination IP: </span>
                    <span className="text-[#141519]">{alert.destination_ip || "—"}</span>
                  </div>
                  <div>
                    <span className="text-[#7B7E88]">Device Name: </span>
                    <span className="text-[#141519]">{alert.hostname || "—"}</span>
                  </div>
                  <div>
                    <span className="text-[#7B7E88]">User / Account: </span>
                    <span className="text-[#141519]">{alert.username || "—"}</span>
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-[#E5E0D8] bg-[#FAF8F5] p-4 font-mono text-[11px]">
                <div className="mb-1.5 font-sans text-[#7B7E88]">
                  Duplicate Check Code (SHA-256)
                </div>
                <div className="break-all text-[#52555E]">
                  {alert.dedup_fingerprint}
                </div>
                <div className="mt-3 text-[#7B7E88]">Alert ID: {alert.id}</div>
              </div>
            </div>
          )}

          {activeTab === "raw" && (
            <div>
              <div className="mb-2 text-xs text-[#7B7E88]">
                Exact original alert data as received. Cannot be changed.
              </div>
              <pre className="max-h-[50vh] overflow-auto rounded-xl border border-[#E5E0D8] bg-[#FAF8F5] p-4 font-mono text-[11px] leading-relaxed text-[#141519]">
                {JSON.stringify(alert.raw_alert, null, 2)}
              </pre>
            </div>
          )}

          {activeTab === "normalized" && (
            <div>
              <div className="mb-2 text-xs text-[#7B7E88]">
                Alert data organized into Sentinel&apos;s standard layout.
              </div>
              <pre className="max-h-[50vh] overflow-auto rounded-xl border border-[#E5E0D8] bg-[#FAF8F5] p-4 font-mono text-[11px] leading-relaxed text-[#141519]">
                {JSON.stringify(alert.normalized_data, null, 2)}
              </pre>
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#E5E0D8] bg-[#FAF8F5] px-6 py-3 text-xs text-[#7B7E88]">
          <div className="font-mono">Organization: {alert.org_id}</div>
          <button
            onClick={onClose}
            className="rounded-lg border border-[#CFC8BC] bg-white px-4 py-1.5 font-medium text-[#141519] hover:bg-[#F3F0EA]"
          >
            Close
          </button>
        </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
