"use client";

import { useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ingestAlert } from "@/lib/api";

interface IngestModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: () => void;
}

const PRESETS: Record<string, any> = {
  "Failed Login": {
    source_type: "SIEM_ALERT",
    source_identifier: `SIEM-EVT-${Math.floor(10000 + Math.random() * 90000)}`,
    event_type: "AUTHENTICATION_FAILURE",
    source_severity: "MEDIUM",
    timestamp: new Date().toISOString(),
    source_ip: "192.168.1.105",
    destination_ip: "10.0.0.5",
    hostname: "DC01.corp.internal",
    username: "jdoe",
    device_info: { os: "Windows Server 2022", role: "Domain Controller" },
    user_info: { department: "Engineering" },
    raw_details: { failure_reason: "Unknown user name or bad password", event_id: 4625 },
  },
  "Suspicious PowerShell Script": {
    source_type: "EDR_ALERT",
    source_identifier: `EDR-DET-${Math.floor(10000 + Math.random() * 90000)}`,
    event_type: "SUSPICIOUS_PROCESS_EXECUTION",
    source_severity: "HIGH",
    timestamp: new Date().toISOString(),
    source_ip: "10.0.4.45",
    hostname: "FIN-LPT-009.corp.internal",
    username: "sconnor",
    device_info: { os: "Windows 11 Pro", agent_version: "7.14.2" },
    user_info: { department: "Finance" },
    raw_details: {
      process_name: "powershell.exe",
      parent_process: "excel.exe",
      command_line: "powershell.exe -nop -w hidden -enc JABj...",
    },
  },
  "Unusual DNS Activity": {
    source_type: "FIREWALL_ALERT",
    source_identifier: `FW-DNS-${Math.floor(10000 + Math.random() * 90000)}`,
    event_type: "UNUSUAL_DNS_ACTIVITY",
    source_severity: "HIGH",
    timestamp: new Date().toISOString(),
    source_ip: "10.0.12.88",
    destination_ip: "8.8.8.8",
    hostname: "SRV-APP-04.corp.internal",
    username: "svc_appsync",
    raw_details: { query: "4a7f8b9c0d1e2f.stage2.c2infra.xyz", query_type: "TXT" },
  },
  "Multiple Failed Logins": {
    source_type: "SIEM_ALERT",
    source_identifier: `SIEM-MFA-${Math.floor(10000 + Math.random() * 90000)}`,
    event_type: "MULTIPLE_FAILED_LOGINS",
    source_severity: "CRITICAL",
    timestamp: new Date().toISOString(),
    source_ip: "203.0.113.195",
    destination_ip: "10.0.1.20",
    hostname: "VPN-GW-01.corp.internal",
    username: "admin",
    raw_details: { failed_attempts_count: 14, time_window_seconds: 60 },
  },
  "Suspicious Network Connection": {
    source_type: "FIREWALL_ALERT",
    source_identifier: `FW-OUT-${Math.floor(10000 + Math.random() * 90000)}`,
    event_type: "SUSPICIOUS_NETWORK_CONNECTION",
    source_severity: "HIGH",
    timestamp: new Date().toISOString(),
    source_ip: "10.0.4.45",
    destination_ip: "198.51.100.77",
    hostname: "FIN-LPT-009.corp.internal",
    username: "sconnor",
    raw_details: { dest_port: 4444, protocol: "TCP", reputation: "MALICIOUS_C2" },
  },
};

export function IngestModal({ isOpen, onClose, onSuccess }: IngestModalProps) {
  const [jsonPayload, setJsonPayload] = useState(
    JSON.stringify(PRESETS["Failed Login"], null, 2)
  );
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [message, setMessage] = useState<{ text: string; error: boolean } | null>(
    null
  );

  const handlePreset = (name: string) => {
    setJsonPayload(JSON.stringify(PRESETS[name], null, 2));
    setMessage(null);
  };

  const handleSubmit = async () => {
    setMessage(null);
    let parsed: any;
    try {
      parsed = JSON.parse(jsonPayload);
    } catch (err: any) {
      setMessage({ text: `Invalid JSON syntax: ${err.message}`, error: true });
      return;
    }

    setIsSubmitting(true);
    const result = await ingestAlert(parsed);
    setIsSubmitting(false);

    if (result.ok) {
      setMessage({ text: "Alert added successfully.", error: false });
      setTimeout(() => {
        onSuccess();
        onClose();
      }, 700);
    } else {
      setMessage({ text: result.error || "Could not add alert.", error: true });
    }
  };

  return (
    <AnimatePresence>
      {isOpen && (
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
            className="relative flex max-h-[90vh] w-full max-w-2xl flex-col rounded-2xl border border-[#CFC8BC] bg-white text-[#141519] shadow-xl"
          >
        <div className="flex items-center justify-between border-b border-[#E5E0D8] px-6 py-4">
          <div>
            <h3 className="font-display text-base font-semibold tracking-tight">
              Add Security Alert
            </h3>
            <p className="mt-0.5 text-xs text-[#52555E]">
              Send alert data (JSON) into Sentinel
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3 py-1.5 text-xs font-medium text-[#52555E] hover:bg-[#F3F0EA] hover:text-[#141519]"
          >
            Cancel
          </button>
        </div>

        <div className="border-b border-[#E5E0D8] bg-[#FAF8F5] px-6 py-3">
          <div className="mb-1.5 text-xs font-medium text-[#52555E]">
            Load Sample Alert:
          </div>
          <div className="flex flex-wrap gap-2">
            {Object.keys(PRESETS).map((name) => (
              <button
                key={name}
                type="button"
                onClick={() => handlePreset(name)}
                className="rounded-md border border-[#CFC8BC] bg-white px-2.5 py-1 text-[11px] font-medium text-[#52555E] hover:bg-[#F3F0EA] hover:text-[#141519]"
              >
                {name}
              </button>
            ))}
          </div>
        </div>

        <div className="p-6">
          <textarea
            value={jsonPayload}
            onChange={(e) => setJsonPayload(e.target.value)}
            rows={14}
            className="w-full rounded-xl border border-[#CFC8BC] bg-[#FAF8F5] p-3 font-mono text-xs text-[#141519] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
            placeholder="Paste alert JSON data here..."
          />

          {message && (
            <div
              className={`mt-3 rounded-lg border p-2.5 text-xs ${
                message.error
                  ? "border-rose-200 bg-rose-50 text-rose-800"
                  : "border-emerald-200 bg-emerald-50 text-emerald-800"
              }`}
            >
              {message.text}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end space-x-3 border-t border-[#E5E0D8] bg-[#FAF8F5] px-6 py-3">
          <button
            onClick={onClose}
            className="rounded-lg border border-[#CFC8BC] bg-white px-4 py-1.5 text-xs font-medium text-[#52555E] hover:bg-[#F3F0EA] hover:text-[#141519]"
          >
            Cancel
          </button>
          <button
            onClick={handleSubmit}
            disabled={isSubmitting}
            className="rounded-lg bg-[#141519] px-4 py-1.5 text-xs font-medium text-[#FAF8F5] hover:bg-[#2C5E8A] disabled:opacity-50"
          >
            {isSubmitting ? "Adding..." : "Add Alert"}
          </button>
        </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
