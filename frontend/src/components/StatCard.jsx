import React from "react";
import { motion } from "framer-motion";
import { ArrowUpRight, ArrowDownRight, Activity } from "lucide-react";

/**
 * StatCard - reusable dashboard statistic card.
 *
 * Props:
 *  - title:       string            Label shown above the value
 *  - value:       string | number   Large headline statistic
 *  - change:      string | number   Percentage change (e.g. 12.5 or "12.5%")
 *  - icon:        Lucide component  e.g. ShieldAlert (pass the component, not an element)
 *  - trend:       "up" | "down"     Direction of the change
 *  - description: string            Small caption under the value
 *  - positiveTrend: "up" | "down"   Which direction is "good" (default "up").
 *                   For metrics like "Blocked threats" you may want "down" to be green.
 */
const StatCard = ({
  title,
  value,
  change,
  icon: Icon = Activity,
  trend = "up",
  description,
  positiveTrend = "up",
}) => {
  const isUp = trend === "up";
  const isGood = trend === positiveTrend;
  const TrendIcon = isUp ? ArrowUpRight : ArrowDownRight;

  const trendClasses = isGood
    ? "text-emerald-400 bg-emerald-400/10 border-emerald-400/20"
    : "text-rose-400 bg-rose-400/10 border-rose-400/20";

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
      transition={{ duration: 0.4, ease: "easeOut" }}
      whileHover={{ y: -4 }}
      aria-label={`${title}: ${value}`}
      className="group relative overflow-hidden rounded-2xl border border-white/5 bg-[#111827] p-5 shadow-lg shadow-black/30 transition-colors hover:border-[#8B5CF6]/40 sm:p-6"
    >
      {/* Ambient glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -right-10 -top-10 h-32 w-32 rounded-full bg-[#8B5CF6]/10 blur-3xl transition-opacity duration-300 group-hover:bg-[#22D3EE]/15"
      />

      <div className="relative flex items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="truncate text-sm font-medium text-[#94A3B8]">{title}</p>
          <p className="mt-2 text-3xl font-bold tracking-tight text-[#F8FAFC] sm:text-4xl">
            {value}
          </p>
        </div>

        <motion.div
          whileHover={{ rotate: 6, scale: 1.08 }}
          transition={{ type: "spring", stiffness: 300, damping: 15 }}
          className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-[#8B5CF6]/20 bg-gradient-to-br from-[#8B5CF6]/20 to-[#22D3EE]/10 text-[#22D3EE]"
        >
          <Icon className="h-6 w-6" aria-hidden="true" />
        </motion.div>
      </div>

      <div className="relative mt-4 flex flex-wrap items-center gap-2">
        {changeText && (
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${trendClasses}`}
          >
            <TrendIcon className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="sr-only">{isUp ? "Increased by" : "Decreased by"}</span>
            {changeText}
          </span>
        )}
        {description && (
          <span className="text-xs text-[#94A3B8]">{description}</span>
        )}
      </div>
    </motion.article>
  );
};

export default StatCard;
