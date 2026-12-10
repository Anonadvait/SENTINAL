"use client";

import { useEffect, useState } from "react";
import { fetchCurrentUser, fetchHealth, getStoredUser } from "@/lib/api";
import { HealthStatus, UserProfile } from "@/lib/types";

export default function SettingsPage() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);

  useEffect(() => {
    fetchHealth().then(setHealth);
    const cached = getStoredUser();
    if (cached) setProfile(cached);
    fetchCurrentUser().then((u) => {
      if (u) setProfile(u);
    });
  }, []);

  return (
    <div className="space-y-6 text-sm">
      <div className="border-b border-[#E5E0D8] pb-5">
        <h1 className="font-display text-2xl font-semibold tracking-tight text-[#141519]">
          Settings &amp; System Status
        </h1>
        <p className="mt-1 text-sm text-[#52555E]">
          Your account, data privacy, email access, and safety rules
        </p>
      </div>

      {/* Signed-in User Account Details */}
      <section className="rounded-xl border border-[#E5E0D8] bg-white">
        <div className="border-b border-[#E5E0D8] px-5 py-3.5 font-display text-sm font-semibold text-[#141519]">
          1. Your Saved Account
        </div>
        <div className="p-5 text-xs text-[#52555E]">
          {profile ? (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div>
                <span className="text-[#7B7E88]">Name: </span>
                <span className="font-medium text-[#141519]">{profile.full_name}</span>
              </div>
              <div>
                <span className="text-[#7B7E88]">Username: </span>
                <span className="font-mono text-[#141519]">
                  {profile.username || "—"}
                </span>
              </div>
              <div>
                <span className="text-[#7B7E88]">Gmail / Email: </span>
                <span className="font-mono text-[#141519]">{profile.email}</span>
              </div>
              <div>
                <span className="text-[#7B7E88]">Date of Birth: </span>
                <span className="font-mono text-[#141519]">
                  {profile.date_of_birth || "—"}
                </span>
              </div>
              <div>
                <span className="text-[#7B7E88]">Email Verified: </span>
                <span
                  className={
                    profile.email_verified
                      ? "font-medium text-emerald-700"
                      : "font-medium text-rose-700"
                  }
                >
                  {profile.email_verified
                    ? "Yes (locked to your account)"
                    : "No"}
                </span>
              </div>
              <div>
                <span className="text-[#7B7E88]">Role: </span>
                <span className="font-medium uppercase text-[#141519]">
                  {profile.role}
                </span>
              </div>
            </div>
          ) : (
            <div className="text-[#7B7E88]">Loading account details...</div>
          )}
        </div>
      </section>

      {/* Organization Profile */}
      <section className="rounded-xl border border-[#E5E0D8] bg-white">
        <div className="border-b border-[#E5E0D8] px-5 py-3.5 font-display text-sm font-semibold text-[#141519]">
          2. Organization &amp; Data Privacy
        </div>
        <div className="p-5 text-xs text-[#52555E]">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <span className="text-[#7B7E88]">Organization Name: </span>
              <span className="font-medium text-[#141519]">Sentinel SOC Operations</span>
            </div>
            <div>
              <span className="text-[#7B7E88]">Short Name: </span>
              <span className="font-mono text-[#141519]">sentinel-soc</span>
            </div>
            <div>
              <span className="text-[#7B7E88]">Organization ID: </span>
              <span className="font-mono text-[#141519]">00000000-0000-0000-0000-000000000001</span>
            </div>
            <div>
              <span className="text-[#7B7E88]">Data Separation: </span>
              <span className="font-medium text-emerald-700">
                Strict (only your team can see your data)
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* Email Integration Section */}
      <section className="rounded-xl border border-[#E5E0D8] bg-white">
        <div className="flex items-center justify-between border-b border-[#E5E0D8] px-5 py-3.5">
          <span className="font-display text-sm font-semibold text-[#141519]">
            3. Email Access
          </span>
          <span className="rounded border border-[#E5E0D8] bg-[#F3F0EA] px-2.5 py-0.5 text-[11px] font-medium text-[#52555E]">
            Off by default
          </span>
        </div>
        <div className="space-y-4 p-5 text-xs">
          <div className="rounded-lg border border-[#E5E0D8] bg-[#FAF8F5] p-4 text-[#52555E] leading-relaxed">
            <span className="font-semibold text-[#141519]">
              Sentinel Privacy Rule:
            </span>
            <p className="mt-1">
              Reading alerts from email is optional and turned off by default.
              Sentinel will never read or fetch your inbox unless you explicitly
              turn it on and approve it.
            </p>
          </div>
          <div className="flex items-center space-x-3 text-[#7B7E88]">
            <input
              type="checkbox"
              disabled
              checked={false}
              className="h-4 w-4 rounded border-[#CFC8BC] cursor-not-allowed"
            />
            <label>Allow automatic email alert reading (currently turned off)</label>
          </div>
        </div>
      </section>

      {/* Safety & Data Rules */}
      <section className="rounded-xl border border-[#E5E0D8] bg-white">
        <div className="border-b border-[#E5E0D8] px-5 py-3.5 font-display text-sm font-semibold text-[#141519]">
          4. Safety &amp; Data Rules
        </div>
        <div className="space-y-3 p-5 text-xs text-[#52555E]">
          <div>
            • <strong className="text-[#141519]">Keep Original Alerts:</strong> Original alert data is saved word-for-word and cannot be changed or overwritten.
          </div>
          <div>
            • <strong className="text-[#141519]">No Auto-Closing Alerts:</strong> Sentinel never marks an alert as safe or closes it on its own—a person always checks it.
          </div>
          <div>
            • <strong className="text-[#141519]">Duplicate Check:</strong> Sentinel creates a unique code for each alert so the exact same alert is not saved twice.
          </div>
          <div>
            • <strong className="text-[#141519]">Activity History:</strong> Every added alert and user decision is permanently saved in the activity log.
          </div>
        </div>
      </section>

      {/* System Health */}
      <section className="rounded-xl border border-[#E5E0D8] bg-white">
        <div className="border-b border-[#E5E0D8] px-5 py-3.5 font-display text-sm font-semibold text-[#141519]">
          5. System Health
        </div>
        <div className="p-5 text-xs">
          {health ? (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div>
                <span className="text-[#7B7E88]">System Status: </span>
                <span className={health.status === "healthy" ? "font-medium text-emerald-700" : "font-medium text-rose-700"}>
                  {health.status.toUpperCase()}
                </span>
              </div>
              <div>
                <span className="text-[#7B7E88]">Version: </span>
                <span className="font-mono text-[#141519]">{health.version}</span>
              </div>
              <div>
                <span className="text-[#7B7E88]">Database: </span>
                <span className="font-medium text-emerald-700">{health.database.toUpperCase()}</span>
              </div>
              <div>
                <span className="text-[#7B7E88]">Cache (Redis): </span>
                <span className="font-medium text-emerald-700">{health.redis.toUpperCase()}</span>
              </div>
            </div>
          ) : (
            <div className="text-[#7B7E88]">Checking system health...</div>
          )}
        </div>
      </section>
    </div>
  );
}
