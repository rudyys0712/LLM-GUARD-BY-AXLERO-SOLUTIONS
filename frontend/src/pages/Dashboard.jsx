import { useState } from "react";
import { motion } from "framer-motion";
import {
  ScanSearch,
  ShieldX,
  Users,
  Target,
  ShieldCheck,
  Activity,
  ChevronDown,
  ChevronUp,
  Info,
} from "lucide-react";

// Existing components (default exports assumed, verify against your files).
import StatCard from "../components/StatCard";
import BlockedPrompts from "../components/BlockedPrompts";
import SIEMLogs from "../components/SIEMLogs";
import RBACStatus from "../components/RBACStatus";
import SensitivityControl from "../components/SensitivityControl";

/* ------------------------------------------------------------------ */
/* DEMO DATA: temporary values, replace with API data later.           */
/* ------------------------------------------------------------------ */
const DEMO_STATS = [
  { id: "scanned", title: "Total Prompts Scanned", value: "128,450", change: "+12.4%", icon: ScanSearch },
  { id: "blocked", title: "Blocked Threats", value: "3,214", change: "+4.1%", icon: ShieldX },
  { id: "users", title: "Active Users", value: "482", change: "+8.9%", icon: Users },
  { id: "accuracy", title: "Detection Accuracy", value: "98.7%", change: "+0.3%", icon: Target },
];

const DEMO_ACTIVITY = [
  { id: 1, text: "Prompt injection blocked on /v1/chat", time: "2 min ago", color: "#F87171" },
  { id: 2, text: "PII redacted from outbound response", time: "9 min ago", color: "#F59E0B" },
  { id: 3, text: "Sensitivity changed to Medium by admin", time: "34 min ago", color: "#22D3EE" },
  { id: 4, text: "Jailbreak attempt flagged for review", time: "1 hr ago", color: "#8B5CF6" },
  { id: 5, text: "New analyst added to RBAC roster", time: "3 hrs ago", color: "#34D399" },
];

/*
 * PROP ADAPTER: the only place that decides which props StatCard receives.
 * I could not inspect StatCard.jsx. If its prop names differ (for example
 * `label` instead of `title`, or an icon element instead of a component),
 * edit this one function and nothing else.
 */
const toStatCardProps = (stat) => ({
  title: stat.title,
  value: stat.value,
  change: stat.change,
  icon: stat.icon,
});

const cardClass = "rounded-2xl border border-white/5 bg-[#111827] shadow-[0_8px_30px_rgba(0,0,0,0.35)]";

const fadeUp = (i = 0) => ({
  initial: { opacity: 0, y: 16 },
  animate: { opacity: 1, y: 0 },
  transition: { duration: 0.4, delay: i * 0.07 },
});

/* Wraps an existing component in a height-limited preview with expand/collapse. */
function PreviewSection({ id, title, subtitle, collapsedHeight = 420, children }) {
  const [open, setOpen] = useState(false);
  const contentId = `${id}-content`;
  return (
    <section aria-labelledby={`${id}-title`} className={`${cardClass} overflow-hidden`}>
      <div className="flex items-center justify-between gap-3 border-b border-white/5 px-5 py-4">
        <div>
          <h2 id={`${id}-title`} className="text-base font-semibold text-[#F8FAFC]">
            {title}
          </h2>
          {subtitle && <p className="text-xs text-[#94A3B8]">{subtitle}</p>}
        </div>
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          aria-controls={contentId}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 px-3 py-1.5 text-xs text-[#94A3B8] transition hover:bg-white/5 hover:text-[#F8FAFC] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#8B5CF6]"
        >
          {open ? (
            <>
              Collapse <ChevronUp size={14} aria-hidden="true" />
            </>
          ) : (
            <>
              Expand <ChevronDown size={14} aria-hidden="true" />
            </>
          )}
        </button>
      </div>
      <div className="relative">
        <div
          id={contentId}
          className="overflow-y-auto p-4 transition-[max-height] duration-500"
          style={{ maxHeight: open ? "none" : collapsedHeight }}
        >
          {children}
        </div>
        {!open && (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-0 bottom-0 h-16 bg-gradient-to-t from-[#111827] to-transparent"
          />
        )}
      </div>
    </section>
  );
}

export default function Dashboard() {
  return (
    <div className="space-y-6 bg-[#0B0F1A] text-[#F8FAFC]">
      {/* Heading + security status */}
      <motion.header {...fadeUp(0)} className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold">Security Overview</h1>
          <p className="mt-1 text-sm text-[#94A3B8]">Monitor your AI firewall and security activity.</p>
        </div>
        <div
          role="status"
          aria-label="Firewall status: protected"
          className="inline-flex items-center gap-2.5 self-start rounded-full border border-[#34D399]/30 bg-[#34D399]/10 px-4 py-2 text-sm font-medium text-[#34D399]"
        >
          <span className="relative flex h-2.5 w-2.5">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-[#34D399] opacity-60" />
            <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-[#34D399]" />
          </span>
          Firewall Active · Protected
        </div>
      </motion.header>

      {/* Demo notice */}
      <motion.p
        {...fadeUp(1)}
        className="flex items-center gap-2 rounded-xl border border-[#22D3EE]/20 bg-[#22D3EE]/5 px-4 py-2.5 text-xs text-[#94A3B8]"
      >
        <Info size={14} className="shrink-0 text-[#22D3EE]" aria-hidden="true" />
        Statistics shown are demo data and will be replaced with live firewall metrics.
      </motion.p>

      {/* Stats */}
      <section aria-label="Key statistics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {DEMO_STATS.map((stat, i) => (
          <motion.div key={stat.id} {...fadeUp(i + 2)}>
            <StatCard {...toStatCardProps(stat)} />
          </motion.div>
        ))}
      </section>

      {/* Activity + status */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <motion.section {...fadeUp(6)} aria-labelledby="activity-title" className={`${cardClass} p-5 xl:col-span-2`}>
          <div className="mb-4 flex items-center justify-between">
            <h2 id="activity-title" className="flex items-center gap-2 text-base font-semibold">
              <Activity size={18} className="text-[#8B5CF6]" aria-hidden="true" /> Recent Activity
            </h2>
            <span className="rounded-full bg-white/5 px-2.5 py-1 text-[10px] uppercase tracking-wider text-[#94A3B8]">Demo</span>
          </div>
          <ul className="space-y-1">
            {DEMO_ACTIVITY.map((a) => (
              <li key={a.id} className="flex items-center gap-3 rounded-xl px-2 py-2.5 transition hover:bg-white/[0.03]">
                <span className="h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: a.color }} aria-hidden="true" />
                <span className="flex-1 text-sm text-[#F8FAFC]">{a.text}</span>
                <span className="whitespace-nowrap text-xs text-[#94A3B8]">{a.time}</span>
              </li>
            ))}
          </ul>
        </motion.section>

        <motion.section {...fadeUp(7)} aria-labelledby="posture-title" className={`${cardClass} p-5`}>
          <h2 id="posture-title" className="mb-4 flex items-center gap-2 text-base font-semibold">
            <ShieldCheck size={18} className="text-[#22D3EE]" aria-hidden="true" /> Security Posture
          </h2>
          <div className="mb-4 flex items-end justify-between">
            <span className="text-4xl font-bold text-[#F8FAFC]">92</span>
            <span className="text-sm text-[#34D399]">Strong</span>
          </div>
          <div
            className="h-2 overflow-hidden rounded-full bg-white/5"
            role="progressbar"
            aria-label="Security posture score"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={92}
          >
            <motion.div
              className="h-full rounded-full"
              style={{ background: "linear-gradient(90deg,#8B5CF6,#22D3EE)" }}
              initial={{ width: 0 }}
              animate={{ width: "92%" }}
              transition={{ duration: 0.9, delay: 0.4 }}
            />
          </div>
          <p className="mt-4 text-xs leading-relaxed text-[#94A3B8]">
            Demo score. All detection engines are online and policies are in sync.
          </p>
        </motion.section>
      </div>

      {/* Reused components */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <motion.div {...fadeUp(8)}>
          <PreviewSection id="blocked" title="Recent Blocked Prompts" subtitle="Latest prompts stopped by the firewall">
            <BlockedPrompts />
          </PreviewSection>
        </motion.div>
        <motion.div {...fadeUp(9)}>
          <PreviewSection id="siem" title="Recent SIEM Activity" subtitle="Live security event stream">
            <SIEMLogs />
          </PreviewSection>
        </motion.div>
      </div>

      <motion.div {...fadeUp(10)}>
        <PreviewSection id="rbac" title="RBAC Overview" subtitle="Roles, users and permissions" collapsedHeight={480}>
          <RBACStatus />
        </PreviewSection>
      </motion.div>

      <motion.div {...fadeUp(11)}>
        <PreviewSection id="sensitivity" title="Firewall Sensitivity" subtitle="Detection level and categories" collapsedHeight={520}>
          <SensitivityControl />
        </PreviewSection>
      </motion.div>
    </div>
  );
}
