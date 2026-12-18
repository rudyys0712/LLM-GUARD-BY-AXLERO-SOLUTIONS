import { motion } from "framer-motion";
import { ArrowUpRight, ArrowDownRight, Activity } from "lucide-react";
import { AnimatedMetric } from "./CyberUI";

/**
 * StatCard — Cyber-glass KPI card with animated counter, neon accent halo, and trend pill.
 */
const ACCENT_MAP = {
  cyan: {
    iconBg: "from-[#22D3EE]/25 to-[#3B82F6]/15 border-[#22D3EE]/35 text-[#22D3EE]",
    glow: "bg-[#22D3EE]/15 group-hover:bg-[#22D3EE]/25",
    line: "from-[#22D3EE] via-[#3B82F6] to-transparent",
  },
  purple: {
    iconBg: "from-[#8B5CF6]/25 to-[#3B82F6]/15 border-[#8B5CF6]/35 text-[#C4B5FD]",
    glow: "bg-[#8B5CF6]/15 group-hover:bg-[#8B5CF6]/25",
    line: "from-[#8B5CF6] via-[#22D3EE] to-transparent",
  },
  emerald: {
    iconBg: "from-emerald-400/20 to-[#22D3EE]/15 border-emerald-400/35 text-emerald-300",
    glow: "bg-emerald-400/15 group-hover:bg-emerald-400/25",
    line: "from-emerald-400 via-[#22D3EE] to-transparent",
  },
  rose: {
    iconBg: "from-rose-500/20 to-[#8B5CF6]/15 border-rose-400/35 text-rose-300",
    glow: "bg-rose-500/15 group-hover:bg-rose-500/25",
    line: "from-rose-400 via-[#8B5CF6] to-transparent",
  },
};

export default function StatCard({
  title,
  value,
  change,
  icon: Icon = Activity,
  trend = "up",
  description,
  positiveTrend = "up",
  accent = "purple",
}) {
  const isUp = trend === "up";
  const isGood = trend === positiveTrend;
  const TrendIcon = isUp ? ArrowUpRight : ArrowDownRight;
  const theme = ACCENT_MAP[accent] || ACCENT_MAP.purple;

  const trendClasses = isGood
    ? "text-emerald-300 bg-emerald-400/10 border-emerald-400/25"
    : "text-rose-300 bg-rose-500/10 border-rose-500/25";

  const changeText =
    change === undefined || change === null
      ? null
      : typeof change === "string" && change.includes("%")
      ? change
      : `${change}%`;

  return (
    <motion.article
      initial={{ opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
      whileHover={{ y: -3 }}
      aria-label={`${title}: ${value}`}
      className="cyber-glass cyber-glass-hover group relative overflow-hidden rounded-2xl p-5 sm:p-6"
    >
      {/* Top gradient accent hairline */}
      <div
        aria-hidden="true"
        className={`pointer-events-none absolute inset-x-0 top-0 h-[2px] bg-gradient-to-r ${theme.line} opacity-70`}
      />

      {/* Ambient corner halo */}
      <div
        aria-hidden="true"
        className={`pointer-events-none absolute -right-10 -top-10 h-32 w-32 rounded-full blur-3xl transition-colors duration-300 ${theme.glow}`}
      />

      <div className="relative flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[11px] font-semibold uppercase tracking-[0.08em] leading-snug text-[#94A3B8]">
            {title}
          </p>
          <p className="mt-2.5 text-3xl font-bold tracking-tight text-[#F8FAFC] sm:text-[2rem]">
            <AnimatedMetric value={value} />
          </p>
        </div>

        <motion.div
          whileHover={{ rotate: 6, scale: 1.08 }}
          transition={{ type: "spring", stiffness: 320, damping: 18 }}
          className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border bg-gradient-to-br ${theme.iconBg}`}
        >
          <Icon className="h-5 w-5" aria-hidden="true" />
        </motion.div>
      </div>

      <div className="relative mt-4 flex flex-wrap items-center gap-2">
        {changeText && (
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-semibold ${trendClasses}`}
          >
            <TrendIcon className="h-3 w-3" aria-hidden="true" />
            <span className="sr-only">{isUp ? "Increased by" : "Decreased by"}</span>
            {changeText}
          </span>
        )}
        {description && (
          <span className="truncate text-xs text-[#94A3B8]">{description}</span>
        )}
      </div>
    </motion.article>
  );
}
