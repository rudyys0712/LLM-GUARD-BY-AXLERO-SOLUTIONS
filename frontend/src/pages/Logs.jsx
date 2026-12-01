import { useState, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { ListChecks, ShieldX, Info, AlertOctagon, AlertTriangle, AlertCircle, CircleDot } from "lucide-react";

// Existing components (default exports assumed, verify against your files).
import SIEMLogs from "../components/SIEMLogs";
import BlockedPrompts from "../components/BlockedPrompts";

/* ------------------------------------------------------------------ */
/* DEMO DATA: temporary summary values, replace with API data later.   */
/* ------------------------------------------------------------------ */
const DEMO_SEVERITY = [
  { id: "critical", label: "Critical", count: 14, color: "#F87171", icon: AlertOctagon },
  { id: "high", label: "High", count: 62, color: "#F59E0B", icon: AlertTriangle },
  { id: "medium", label: "Medium", count: 187, color: "#22D3EE", icon: AlertCircle },
  { id: "low", label: "Low", count: 341, color: "#94A3B8", icon: CircleDot },
];

const TABS = [
  { id: "all", label: "All Events", icon: ListChecks },
  { id: "blocked", label: "Blocked Prompts", icon: ShieldX },
];

const cardClass = "rounded-2xl border border-white/5 bg-[#111827] shadow-[0_8px_30px_rgba(0,0,0,0.35)]";

export default function Logs() {
  const [activeTab, setActiveTab] = useState("all");
  const tabRefs = useRef({});

  const total = DEMO_SEVERITY.reduce((sum, s) => sum + s.count, 0);

  // Arrow-key navigation between tabs (WAI-ARIA tabs pattern).
  const onTabKeyDown = (e, index) => {
    let next = null;
    if (e.key === "ArrowRight") next = (index + 1) % TABS.length;
    if (e.key === "ArrowLeft") next = (index - 1 + TABS.length) % TABS.length;
    if (e.key === "Home") next = 0;
    if (e.key === "End") next = TABS.length - 1;
    if (next === null) return;
    e.preventDefault();
    setActiveTab(TABS[next].id);
    tabRefs.current[TABS[next].id]?.focus();
  };

  return (
    <div className="space-y-6 bg-[#0B0F1A] text-[#F8FAFC]">
      <motion.header initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4 }}>
        <h1 className="text-2xl font-bold">Security Event Logs</h1>
        <p className="mt-1 text-sm text-[#94A3B8]">Monitor and investigate AI firewall security events.</p>
      </motion.header>

      {/* Summary */}
      <section aria-label="Event summary" className="space-y-3">
        <p className="flex items-center gap-2 text-xs text-[#94A3B8]">
          <Info size={14} className="shrink-0 text-[#22D3EE]" aria-hidden="true" />
          Summary counts are demo data and will be replaced with live event totals.
        </p>
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            className={`${cardClass} col-span-2 p-4 lg:col-span-1`}
          >
            <p className="text-xs text-[#94A3B8]">Total Events</p>
            <p className="mt-1 text-2xl font-bold">{total.toLocaleString()}</p>
          </motion.div>
          {DEMO_SEVERITY.map((s, i) => {
            const Icon = s.icon;
            return (
              <motion.div
                key={s.id}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: (i + 1) * 0.06 }}
                whileHover={{ y: -2 }}
                className={`${cardClass} p-4`}
              >
                <div className="flex items-center justify-between">
                  <p className="text-xs text-[#94A3B8]">{s.label}</p>
                  <Icon size={16} style={{ color: s.color }} aria-hidden="true" />
                </div>
                <p className="mt-1 text-2xl font-bold" style={{ color: s.color }}>
                  {s.count}
                </p>
                <div className="mt-2 h-1 overflow-hidden rounded-full bg-white/5" aria-hidden="true">
                  <motion.div
                    className="h-full rounded-full"
                    style={{ backgroundColor: s.color }}
                    initial={{ width: 0 }}
                    animate={{ width: `${(s.count / total) * 100}%` }}
                    transition={{ duration: 0.8, delay: 0.3 }}
                  />
                </div>
              </motion.div>
            );
          })}
        </div>
      </section>

      {/* Tabs */}
      <div className={`${cardClass} overflow-hidden`}>
        <div role="tablist" aria-label="Log views" className="flex gap-1 border-b border-white/5 p-2">
          {TABS.map((tab, i) => {
            const Icon = tab.icon;
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[tab.id] = el;
                }}
                id={`tab-${tab.id}`}
                role="tab"
                type="button"
                aria-selected={selected}
                aria-controls={`panel-${tab.id}`}
                tabIndex={selected ? 0 : -1}
                onClick={() => setActiveTab(tab.id)}
                onKeyDown={(e) => onTabKeyDown(e, i)}
                className={`relative inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-medium transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE] ${
                  selected ? "text-[#F8FAFC]" : "text-[#94A3B8] hover:text-[#F8FAFC]"
                }`}
              >
                {selected && (
                  <motion.span
                    layoutId="logs-tab-pill"
                    className="absolute inset-0 rounded-xl border border-[#8B5CF6]/40 bg-[#8B5CF6]/15"
                    transition={{ type: "spring", stiffness: 420, damping: 34 }}
                  />
                )}
                <span className="relative flex items-center gap-2">
                  <Icon size={16} aria-hidden="true" /> {tab.label}
                </span>
              </button>
            );
          })}
        </div>

        <div className="p-4">
          <AnimatePresence mode="wait">
            <motion.div
              key={activeTab}
              id={`panel-${activeTab}`}
              role="tabpanel"
              aria-labelledby={`tab-${activeTab}`}
              tabIndex={0}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              transition={{ duration: 0.22 }}
              className="focus:outline-none"
            >
              {activeTab === "all" ? <SIEMLogs /> : <BlockedPrompts />}
            </motion.div>
          </AnimatePresence>
        </div>
      </div>
    </div>
  );
}
