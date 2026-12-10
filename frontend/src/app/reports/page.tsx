export default function ReportsPage() {
  return (
    <div className="space-y-6">
      <div className="border-b border-[#E5E0D8] pb-5">
        <h1 className="font-display text-2xl font-semibold tracking-tight text-[#141519]">
          Reports &amp; Activity History
        </h1>
        <p className="mt-1 text-sm text-[#52555E]">
          Activity logs and system records
        </p>
      </div>

      <div className="rounded-2xl border border-[#E5E0D8] bg-white p-10 text-center">
        <div className="text-xs font-medium text-[#2C5E8A]">
          Coming Soon
        </div>
        <h2 className="mt-2 font-display text-xl font-semibold text-[#141519]">
          Reports &amp; Summary Exports
        </h2>
        <p className="mx-auto mt-3 max-w-xl text-sm text-[#52555E] leading-relaxed">
          Downloadable reports will be added in a later update. Right now,
          Sentinel saves every alert and every user action so nothing is lost
          and everything can be reviewed later.
        </p>
        <div className="mt-6 inline-block rounded-lg border border-[#E5E0D8] bg-[#FAF8F5] px-4 py-2 text-xs text-[#52555E]">
          Saved automatically: All alerts and user activity logs
        </div>
      </div>
    </div>
  );
}
