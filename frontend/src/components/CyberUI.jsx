import { useEffect, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { X, ChevronDown } from "lucide-react";

export const RISK_BADGE_STYLES = {
  Critical:
    "border-rose-500/35 bg-rose-500/12 text-rose-300 shadow-[0_0_16px_-4px_rgba(244,63,94,0.45)]",
  High:
    "border-amber-500/35 bg-amber-500/12 text-amber-300 shadow-[0_0_16px_-4px_rgba(245,158,11,0.35)]",
  Medium:
    "border-cyan-400/35 bg-cyan-400/12 text-cyan-300",
  Low:
    "border-emerald-400/30 bg-emerald-400/10 text-emerald-300",
};

export const STATUS_BADGE_STYLES = {
  Blocked: "border-[#8B5CF6]/40 bg-[#8B5CF6]/15 text-[#C4B5FD]",
  "Under Review": "border-[#22D3EE]/35 bg-[#22D3EE]/12 text-[#67E8F9]",
  Escalated: "border-rose-500/35 bg-rose-500/12 text-rose-300",
  Resolved: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  Open: "border-rose-500/35 bg-rose-500/12 text-rose-300",
  Investigating: "border-[#22D3EE]/35 bg-[#22D3EE]/12 text-[#67E8F9]",
  Active: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  Suspended: "border-rose-500/35 bg-rose-500/12 text-rose-300",
};

export function CyberBadge({ label, variantMap = RISK_BADGE_STYLES, pulse = false }) {
  const style =
    variantMap[label] || "border-slate-500/30 bg-slate-500/10 text-slate-300";

  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide ${style}`}
    >
      <span
        aria-hidden="true"
        className={`h-1.5 w-1.5 rounded-full bg-current ${pulse ? "animate-pulse" : ""}`}
      />
      {label}
    </span>
  );
}

/**
 * Animated number counter for telemetry KPIs (respects reduced motion)
 */
export function AnimatedMetric({ value, duration = 700 }) {
  const raw = String(value);
  const match = raw.match(/^([^0-9]*)([0-9,.]+)(.*)$/);
  const [display, setDisplay] = useState(raw);

  useEffect(() => {
    if (!match) {
      setDisplay(raw);
      return undefined;
    }

    const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced) {
      setDisplay(raw);
      return undefined;
    }

    const prefix = match[1];
    const numStr = match[2];
    const suffix = match[3];
    const hasDecimal = numStr.includes(".");
    const decimals = hasDecimal ? numStr.split(".")[1].length : 0;
    const target = Number(numStr.replace(/,/g, ""));

    if (!Number.isFinite(target)) {
      setDisplay(raw);
      return undefined;
    }

    let frame = null;
    const startTime = performance.now();

    const step = (now) => {
      const progress = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = target * eased;
      const formatted = current.toLocaleString("en-US", {
        minimumFractionDigits: decimals,
        maximumFractionDigits: decimals,
      });
      setDisplay(`${prefix}${formatted}${suffix}`);
      if (progress < 1) {
        frame = window.requestAnimationFrame(step);
      } else {
        setDisplay(raw);
      }
    };

    frame = window.requestAnimationFrame(step);
    return () => {
      if (frame !== null) window.cancelAnimationFrame(frame);
    };
  }, [raw, duration]);

  return <span className="tabular-nums">{display}</span>;
}

/**
 * Slide-over forensic inspection drawer
 */
export function CyberDrawer({ open, onClose, title, subtitle, badge, children }) {
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={onClose}
            aria-hidden="true"
            className="fixed inset-0 bg-[#020409]/75 backdrop-blur-sm"
          />
          <motion.aside
            role="dialog"
            aria-modal="true"
            aria-label={title}
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ type: "spring", stiffness: 360, damping: 34 }}
            className="cyber-glass relative z-10 flex h-full w-full max-w-xl flex-col border-l border-[#8B5CF6]/25 shadow-[-20px_0_60px_rgba(0,0,0,0.75)]"
          >
            <div className="flex items-start justify-between gap-4 border-b border-white/10 px-6 py-5">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h3 className="truncate text-lg font-semibold text-[#F8FAFC]">{title}</h3>
                  {badge}
                </div>
                {subtitle && (
                  <p className="mt-1 truncate font-mono text-xs text-[#94A3B8]">
                    {subtitle}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close inspector"
                className="rounded-lg border border-white/10 bg-white/5 p-2 text-[#94A3B8] transition hover:border-[#22D3EE]/40 hover:text-white"
              >
                <X size={16} />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  );
}

/**
 * Reusable Switch Toggle
 */
export function CyberToggle({ id, checked, onChange, label }) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative h-6 w-11 shrink-0 rounded-full border transition-all duration-300 focus-visible:ring-2 focus-visible:ring-[#22D3EE] ${
        checked
          ? "border-[#22D3EE]/50 bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] shadow-[0_0_16px_rgba(34,211,238,0.38)]"
          : "border-white/15 bg-white/5"
      }`}
    >
      <motion.span
        layout
        transition={{ type: "spring", stiffness: 520, damping: 32 }}
        className="absolute top-0.5 h-[18px] w-[18px] rounded-full bg-white shadow-md"
        style={{ left: checked ? "22px" : "2px" }}
      />
    </button>
  );
}

export function CyberSelect({ className = "", children, ...props }) {
  return (
    <div className={`relative ${className}`}>
      <select
        {...props}
        className="h-10 w-full appearance-none rounded-xl border border-white/10 bg-[#05070E]/90 py-2 pl-3 pr-9 text-xs font-medium leading-normal text-[#F8FAFC] outline-none transition hover:border-white/25 focus:border-[#22D3EE]"
      >
        {children}
      </select>
      <ChevronDown
        size={14}
        aria-hidden="true"
        className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-[#94A3B8]"
      />
    </div>
  );
}

export function formatShortTimestamp(iso, includeSeconds = false) {
  const d = new Date(iso);
  return d.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    ...(includeSeconds ? { second: "2-digit" } : {}),
  });
}
