import { useState, useMemo, useRef, useEffect } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  ShieldAlert,
  Syringe,
  Unlock,
  DatabaseZap,
  Skull,
  Fingerprint,
  Save,
  RotateCcw,
  CheckCircle2,
  SlidersHorizontal,
  Gauge,
} from "lucide-react";

const LEVELS = [
  {
    key: "Low",
    color: "#34D399",
    description: "Minimal interference. Blocks only high-confidence, clearly malicious prompts. Best for trusted internal tools.",
  },
  {
    key: "Medium",
    color: "#22D3EE",
    description: "Balanced protection. Catches most common attacks with few false positives. Recommended for production.",
  },
  {
    key: "High",
    color: "#8B5CF6",
    description: "Strict inspection. Flags borderline and ambiguous prompts. Best for regulated or public-facing apps.",
  },
];

const CATEGORIES = [
  { id: "promptInjection", label: "Prompt Injection", icon: Syringe, desc: "Detects instructions that hijack model behavior." },
  { id: "jailbreak", label: "Jailbreak Attempts", icon: Unlock, desc: "Blocks attempts to bypass safety guardrails." },
  { id: "dataLeakage", label: "Data Leakage", icon: DatabaseZap, desc: "Prevents exposure of secrets and internal data." },
  { id: "toxic", label: "Toxic Content", icon: Skull, desc: "Filters hateful, abusive or harmful language." },
  { id: "pii", label: "PII Detection", icon: Fingerprint, desc: "Identifies emails, IDs, cards and personal data." },
];

const DEFAULTS = {
  level: 1,
  threshold: 70,
  categories: {
    promptInjection: true,
    jailbreak: true,
    dataLeakage: true,
    toxic: false,
    pii: true,
  },
};

const cardClass = "rounded-2xl border border-white/5 bg-[#111827] shadow-[0_8px_30px_rgba(0,0,0,0.35)]";

function Toggle({ id, checked, onChange, label }) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative h-6 w-11 shrink-0 rounded-full transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE] focus-visible:ring-offset-2 focus-visible:ring-offset-[#111827] ${
        checked ? "bg-[#8B5CF6]" : "bg-white/10"
      }`}
    >
      <motion.span
        layout
        transition={{ type: "spring", stiffness: 500, damping: 32 }}
        className="absolute top-0.5 h-5 w-5 rounded-full bg-white shadow"
        style={{ left: checked ? "22px" : "2px" }}
      />
    </button>
  );
}

export default function SensitivityControl() {
  const [saved, setSaved] = useState(DEFAULTS);
  const [level, setLevel] = useState(DEFAULTS.level);
  const [threshold, setThreshold] = useState(DEFAULTS.threshold);
  const [categories, setCategories] = useState(DEFAULTS.categories);
  const [showSuccess, setShowSuccess] = useState(false);
  const timerRef = useRef(null);

  useEffect(() => () => clearTimeout(timerRef.current), []);

  const current = LEVELS[level];
  const enabledCount = Object.values(categories).filter(Boolean).length;

  const dirty = useMemo(
    () =>
      level !== saved.level ||
      threshold !== saved.threshold ||
      CATEGORIES.some((c) => categories[c.id] !== saved.categories[c.id]),
    [level, threshold, categories, saved]
  );

  const toggleCategory = (id, value) => {
    setCategories((prev) => ({ ...prev, [id]: value }));
    setShowSuccess(false);
  };

  const handleSave = () => {
    setSaved({ level, threshold, categories });
    setShowSuccess(true);
    clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setShowSuccess(false), 3500);
  };

  const handleReset = () => {
    setLevel(DEFAULTS.level);
    setThreshold(DEFAULTS.threshold);
    setCategories(DEFAULTS.categories);
    setSaved(DEFAULTS);
    setShowSuccess(false);
  };

  const thresholdLabel = threshold >= 80 ? "Strict" : threshold >= 50 ? "Balanced" : "Lenient";

  return (
    <section aria-labelledby="sens-heading" className="space-y-6 bg-[#0B0F1A] text-[#F8FAFC]">
      <div className="flex flex-col gap-1">
        <h2 id="sens-heading" className="flex items-center gap-2 text-xl font-bold">
          <SlidersHorizontal size={22} className="text-[#8B5CF6]" aria-hidden="true" />
          Firewall Sensitivity
        </h2>
        <p className="text-sm text-[#94A3B8]">Tune how aggressively LLM-Guard inspects and blocks prompts.</p>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          {/* Sensitivity slider */}
          <motion.div initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} className={`${cardClass} p-6`}>
            <div className="mb-6 flex items-center justify-between">
              <h3 className="flex items-center gap-2 text-base font-semibold">
                <ShieldAlert size={18} className="text-[#22D3EE]" aria-hidden="true" /> Sensitivity Level
              </h3>
              <motion.span
                key={current.key}
                initial={{ scale: 0.85, opacity: 0 }}
                animate={{ scale: 1, opacity: 1 }}
                className="rounded-full px-3 py-1 text-sm font-semibold"
                style={{ color: current.color, backgroundColor: `${current.color}22` }}
                aria-live="polite"
              >
                {current.key}
              </motion.span>
            </div>

            <label htmlFor="sens-slider" className="sr-only">
              Sensitivity level
            </label>
            <input
              id="sens-slider"
              type="range"
              min={0}
              max={2}
              step={1}
              value={level}
              onChange={(e) => {
                setLevel(Number(e.target.value));
                setShowSuccess(false);
              }}
              aria-valuetext={current.key}
              className="h-2 w-full cursor-pointer appearance-none rounded-full outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE] focus-visible:ring-offset-2 focus-visible:ring-offset-[#111827] [&::-moz-range-thumb]:h-6 [&::-moz-range-thumb]:w-6 [&::-moz-range-thumb]:rounded-full [&::-moz-range-thumb]:border-0 [&::-moz-range-thumb]:bg-white [&::-webkit-slider-thumb]:h-6 [&::-webkit-slider-thumb]:w-6 [&::-webkit-slider-thumb]:appearance-none [&::-webkit-slider-thumb]:rounded-full [&::-webkit-slider-thumb]:bg-white [&::-webkit-slider-thumb]:shadow-[0_0_14px_rgba(139,92,246,0.8)]"
              style={{
                background: `linear-gradient(to right, #8B5CF6 0%, #22D3EE ${level * 50}%, rgba(255,255,255,0.1) ${level * 50}%)`,
              }}
            />

            <div className="mt-3 grid grid-cols-3 text-sm">
              {LEVELS.map((l, i) => (
                <button
                  key={l.key}
                  type="button"
                  onClick={() => {
                    setLevel(i);
                    setShowSuccess(false);
                  }}
                  className={`rounded-lg py-1 transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE] ${
                    i === 0 ? "text-left" : i === 1 ? "text-center" : "text-right"
                  } ${i === level ? "font-semibold text-[#F8FAFC]" : "text-[#94A3B8] hover:text-[#F8FAFC]"}`}
                >
                  {l.key}
                </button>
              ))}
            </div>

            <div className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-3">
              {LEVELS.map((l, i) => (
                <div
                  key={l.key}
                  className={`rounded-xl border p-3 text-xs leading-relaxed transition ${
                    i === level ? "bg-white/[0.04] text-[#F8FAFC]" : "border-white/5 text-[#94A3B8]"
                  }`}
                  style={i === level ? { borderColor: l.color } : undefined}
                >
                  <p className="mb-1 text-sm font-semibold" style={{ color: l.color }}>
                    {l.key}
                  </p>
                  {l.description}
                </div>
              ))}
            </div>
          </motion.div>

          {/* Categories */}
          <motion.div initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.08 }} className={`${cardClass} p-6`}>
            <h3 className="mb-1 text-base font-semibold">Threat Detection Categories</h3>
            <p className="mb-4 text-sm text-[#94A3B8]">Enable or disable individual detection engines.</p>
            <ul className="space-y-3">
              {CATEGORIES.map((c) => {
                const Icon = c.icon;
                const on = categories[c.id];
                return (
                  <li key={c.id} className="flex items-center justify-between gap-4 rounded-xl border border-white/5 bg-[#0B0F1A] p-4">
                    <div className="flex items-center gap-3">
                      <div
                        className="flex h-10 w-10 items-center justify-center rounded-lg transition"
                        style={{
                          color: on ? "#8B5CF6" : "#94A3B8",
                          backgroundColor: on ? "rgba(139,92,246,0.15)" : "rgba(148,163,184,0.1)",
                        }}
                      >
                        <Icon size={20} aria-hidden="true" />
                      </div>
                      <div>
                        <label htmlFor={`toggle-${c.id}`} className="block cursor-pointer text-sm font-medium text-[#F8FAFC]">
                          {c.label}
                        </label>
                        <p className="text-xs text-[#94A3B8]">{c.desc}</p>
                      </div>
                    </div>
                    <Toggle id={`toggle-${c.id}`} checked={on} onChange={(v) => toggleCategory(c.id, v)} label={`${c.label} detection`} />
                  </li>
                );
              })}
            </ul>
          </motion.div>

          {/* Threshold */}
          <motion.div initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.16 }} className={`${cardClass} p-6`}>
            <div className="mb-4 flex items-center justify-between">
              <h3 className="flex items-center gap-2 text-base font-semibold">
                <Gauge size={18} className="text-[#22D3EE]" aria-hidden="true" /> Detection Threshold
              </h3>
              <span className="text-sm font-semibold text-[#22D3EE]">
                {threshold}% · {thresholdLabel}
              </span>
            </div>
            <label htmlFor="threshold-slider" className="sr-only">
              Detection confidence threshold
            </label>
            <input
              id="threshold-slider"
              type="range"
              min={10}
              max={100}
              step={5}
              value={threshold}
              onChange={(e) => {
                setThreshold(Number(e.target.value));
                setShowSuccess(false);
              }}
              aria-valuetext={`${threshold} percent`}
              className="h-2 w-full cursor-pointer appearance-none rounded-full outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE] focus-visible:ring-offset-2 focus-visible:ring-offset-[#111827] [&::-moz-range-thumb]:h-5 [&::-moz-range-thumb]:w-5 [&::-moz-range-thumb]:rounded-full [&::-moz-range-thumb]:border-0 [&::-moz-range-thumb]:bg-white [&::-webkit-slider-thumb]:h-5 [&::-webkit-slider-thumb]:w-5 [&::-webkit-slider-thumb]:appearance-none [&::-webkit-slider-thumb]:rounded-full [&::-webkit-slider-thumb]:bg-white [&::-webkit-slider-thumb]:shadow-[0_0_12px_rgba(34,211,238,0.8)]"
              style={{
                background: `linear-gradient(to right, #22D3EE 0%, #8B5CF6 ${((threshold - 10) / 90) * 100}%, rgba(255,255,255,0.1) ${((threshold - 10) / 90) * 100}%)`,
              }}
            />
            <div className="mt-2 flex justify-between text-xs text-[#94A3B8]">
              <span>10% · more detections</span>
              <span>100% · only certain threats</span>
            </div>
            <p className="mt-3 text-xs text-[#94A3B8]">
              Prompts scoring above this confidence value are blocked by the firewall.
            </p>
          </motion.div>
        </div>

        {/* Summary */}
        <div className="xl:col-span-1">
          <motion.aside
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.24 }}
            aria-labelledby="summary-heading"
            className={`${cardClass} p-6 xl:sticky xl:top-6`}
          >
            <h3 id="summary-heading" className="mb-4 text-base font-semibold">
              Configuration Summary
            </h3>
            <dl className="space-y-3 text-sm">
              <div className="flex items-center justify-between">
                <dt className="text-[#94A3B8]">Sensitivity</dt>
                <dd className="font-semibold" style={{ color: current.color }}>
                  {current.key}
                </dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-[#94A3B8]">Threshold</dt>
                <dd className="font-semibold text-[#F8FAFC]">{threshold}%</dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-[#94A3B8]">Active detectors</dt>
                <dd className="font-semibold text-[#F8FAFC]">
                  {enabledCount} / {CATEGORIES.length}
                </dd>
              </div>
            </dl>

            <ul className="my-4 space-y-2 border-t border-white/5 pt-4">
              {CATEGORIES.map((c) => (
                <li key={c.id} className="flex items-center justify-between text-xs">
                  <span className="text-[#94A3B8]">{c.label}</span>
                  <span className={categories[c.id] ? "text-[#22D3EE]" : "text-[#94A3B8]/60"}>
                    {categories[c.id] ? "Enabled" : "Disabled"}
                  </span>
                </li>
              ))}
            </ul>

            <p className="mb-4 text-xs" style={{ color: dirty ? "#F59E0B" : "#94A3B8" }}>
              {dirty ? "You have unsaved changes." : "All changes saved."}
            </p>

            <div className="flex gap-3">
              <button
                type="button"
                onClick={handleSave}
                disabled={!dirty}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-[#8B5CF6] px-4 py-2.5 text-sm font-medium text-white shadow-[0_0_24px_rgba(139,92,246,0.45)] transition hover:bg-[#7C3AED] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE] disabled:cursor-not-allowed disabled:opacity-40 disabled:shadow-none"
              >
                <Save size={16} aria-hidden="true" /> Save Changes
              </button>
              <button
                type="button"
                onClick={handleReset}
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-white/10 px-4 py-2.5 text-sm text-[#94A3B8] transition hover:bg-white/5 hover:text-[#F8FAFC] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#8B5CF6]"
              >
                <RotateCcw size={16} aria-hidden="true" /> Reset
              </button>
            </div>

            <div role="status" aria-live="polite" className="mt-4">
              <AnimatePresence>
                {showSuccess && (
                  <motion.div
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: 8 }}
                    className="flex items-center gap-2 rounded-xl border border-[#34D399]/30 bg-[#34D399]/10 px-3 py-2.5 text-sm text-[#34D399]"
                  >
                    <CheckCircle2 size={16} aria-hidden="true" /> Firewall settings saved successfully.
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </motion.aside>
        </div>
      </div>
    </section>
  );
}
