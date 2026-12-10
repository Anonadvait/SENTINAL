interface MetricCardProps {
  label: string;
  value: number | string;
  subtext?: string;
}

export function MetricCard({ label, value, subtext }: MetricCardProps) {
  return (
    <div className="rounded-xl border border-[#E5E0D8] bg-white p-5">
      <div className="text-xs font-medium text-[#52555E]">
        {label}
      </div>
      <div className="mt-2 font-display text-3xl font-semibold tracking-tight text-[#141519]">
        {value}
      </div>
      {subtext && (
        <div className="mt-2 text-xs text-[#7B7E88]">
          {subtext}
        </div>
      )}
    </div>
  );
}
