import { useMemo, useState } from "react";
import { motion } from "framer-motion";
import { AlertOctagon, AlertTriangle, AlertCircle, CircleDot, Info } from "lucide-react";
import SIEMLogs from "../components/SIEMLogs";
import { useCommandCenter } from "../context/CommandCenterContext";

const SEVERITY_META = [
  { id: "Critical", label: "Critical", color: "#FB7185", icon: AlertOctagon },
  { id: "High", label: "High", color: "#FBBF24", icon: AlertTriangle },
  { id: "Medium", label: "Medium", color: "#22D3EE", icon: AlertCircle },
  { id: "Low", label: "Low", color: "#34D399", icon: CircleDot },
];

export default function Logs() {
  const { siemLogs } = useCommandCenter();
  const [severityFilter, setSeverityFilter] = useState("All");

  const counts = useMemo(() => {
    const map = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    siemLogs.forEach((l) => {
      if (map[l.severity] !== undefined) map[l.severity] += 1;
    });
    return map;
  }, [siemLogs]);

  const total = siemLogs.length || 1;

  return (
    <div className="space-y-6">
      <motion.header
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between"
      >
        <div>
          <h2 className="cyber-text-gradient text-2xl font-bold tracking-tight sm:text-3xl">
            SIEM Security Operations
          </h2>
          <p className="mt-1 text-sm text-[#94A3B8]">
            Centralized audit trail, anomaly correlation, and incident triage.
          </p>
        </div>

        <span className="inline-flex items-center gap-2 self-start rounded-full border border-[#22D3EE]/25 bg-[#22D3EE]/10 px-3 py-1.5 text-xs text-[#94A3B8]">
          <Info size={13} className="text-[#22D3EE]" aria-hidden="true" />
          Click any severity card below to filter the SIEM stream
        </span>
      </motion.header>

      {/* Interactive Severity Filter Cards */}
      <section aria-label="SIEM severity breakdown" className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <button
          type="button"
          onClick={() => setSeverityFilter("All")}
          className={`cyber-glass col-span-2 rounded-2xl p-4 text-left transition lg:col-span-1 ${
            severityFilter === "All"
              ? "border-[#8B5CF6]/50 ring-1 ring-[#8B5CF6]/40"
              : "hover:border-white/20"
          }`}
        >
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
            All Events
          </p>
          <p className="mt-1.5 font-mono text-2xl font-bold text-white tabular-nums">
            {siemLogs.length}
          </p>
          <p className="mt-2 text-[11px] text-[#64748B]">Click to show all</p>
        </button>

        {SEVERITY_META.map((s) => {
          const Icon = s.icon;
          const count = counts[s.id];
          const active = severityFilter === s.id;
          return (
            <button
              key={s.id}
              type="button"
              onClick={() => setSeverityFilter(active ? "All" : s.id)}
              className={`cyber-glass rounded-2xl p-4 text-left transition ${
                active ? "ring-1 ring-[#22D3EE]/50" : "hover:border-white/20"
              }`}
              style={active ? { borderColor: s.color } : undefined}
            >
              <div className="flex items-center justify-between">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                  {s.label}
                </p>
                <Icon size={15} style={{ color: s.color }} aria-hidden="true" />
              </div>
              <p className="mt-1.5 font-mono text-2xl font-bold tabular-nums" style={{ color: s.color }}>
                {count}
              </p>
              <div className="mt-2.5 h-1 overflow-hidden rounded-full bg-white/10" aria-hidden="true">
                <motion.div
                  className="h-full rounded-full"
                  style={{ backgroundColor: s.color }}
                  initial={{ width: 0 }}
                  animate={{ width: `${(count / total) * 100}%` }}
                  transition={{ duration: 0.6 }}
                />
              </div>
            </button>
          );
        })}
      </section>

      <SIEMLogs severityFilter={severityFilter} onSeverityChange={setSeverityFilter} />
    </div>
  );
}
