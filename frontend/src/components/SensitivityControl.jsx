import { motion } from "framer-motion";
import { ShieldAlert, Gauge } from "lucide-react";

const LEVELS = [
  {
    key: "Low",
    color: "#34D399",
    description: "Minimal friction. Blocks only high-confidence malicious payloads for trusted internal sandboxes.",
  },
  {
    key: "Medium",
    color: "#22D3EE",
    description: "Balanced enterprise protection. Neutralizes common injection and jailbreak vectors with low false positives.",
  },
  {
    key: "High",
    color: "#8B5CF6",
    description: "Zero-trust inspection. Flags borderline and obfuscated prompts for regulated production environments.",
  },
];

export default function SensitivityControl({
  level = 1,
  threshold = 70,
  onLevelChange,
  onThresholdChange,
}) {
  const current = LEVELS[level] || LEVELS[1];
  const thresholdLabel =
    threshold >= 80 ? "Strict" : threshold >= 50 ? "Balanced" : "Lenient";

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
      {/* Sensitivity Profile */}
      <div className="cyber-glass rounded-2xl p-5 sm:p-6">
        <div className="mb-5 flex items-center justify-between gap-3">
          <h3 className="flex items-center gap-2 text-base font-semibold text-white">
            <ShieldAlert size={18} className="text-[#22D3EE]" aria-hidden="true" />
            Firewall Sensitivity Profile
          </h3>
          <motion.span
            key={current.key}
            initial={{ scale: 0.9, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            className="rounded-full border px-3 py-1 font-mono text-xs font-semibold"
            style={{
              color: current.color,
              borderColor: `${current.color}55`,
              backgroundColor: `${current.color}18`,
            }}
          >
            {current.key}
          </motion.span>
        </div>

        <input
          type="range"
          min={0}
          max={2}
          step={1}
          value={level}
          aria-label="Sensitivity profile level"
          aria-valuetext={current.key}
          onChange={(e) => onLevelChange?.(Number(e.target.value))}
          className="cyber-range w-full"
          style={{
            background: `linear-gradient(to right, #8B5CF6 0%, #22D3EE ${level * 50}%, rgba(255,255,255,0.12) ${level * 50}%)`,
          }}
        />

        <div className="mt-3 grid grid-cols-3 text-xs">
          {LEVELS.map((l, i) => (
            <button
              key={l.key}
              type="button"
              onClick={() => onLevelChange?.(i)}
              className={`py-1 font-medium transition ${
                i === 0 ? "text-left" : i === 1 ? "text-center" : "text-right"
              } ${i === level ? "text-white" : "text-[#64748B] hover:text-[#94A3B8]"}`}
            >
              {l.key}
            </button>
          ))}
        </div>

        <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          {LEVELS.map((l, i) => (
            <button
              key={l.key}
              type="button"
              onClick={() => onLevelChange?.(i)}
              className={`rounded-xl border p-3 text-left text-xs leading-relaxed transition ${
                i === level
                  ? "bg-white/[0.05] text-[#E2E8F0]"
                  : "border-white/[0.06] bg-[#05070E]/55 text-[#94A3B8] hover:border-white/15"
              }`}
              style={i === level ? { borderColor: l.color } : undefined}
            >
              <p className="mb-1 font-semibold" style={{ color: l.color }}>
                {l.key}
              </p>
              {l.description}
            </button>
          ))}
        </div>
      </div>

      {/* Confidence Threshold */}
      <div className="cyber-glass flex flex-col justify-between rounded-2xl p-5 sm:p-6">
        <div>
          <div className="mb-5 flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-base font-semibold text-white">
              <Gauge size={18} className="text-[#8B5CF6]" aria-hidden="true" />
              Block Confidence Gate
            </h3>
            <span className="rounded-full border border-[#22D3EE]/35 bg-[#22D3EE]/10 px-3 py-1 font-mono text-xs font-semibold text-[#67E8F9]">
              {threshold}% · {thresholdLabel}
            </span>
          </div>

          <input
            type="range"
            min={10}
            max={100}
            step={5}
            value={threshold}
            aria-label="Block confidence threshold"
            aria-valuetext={`${threshold} percent`}
            onChange={(e) => onThresholdChange?.(Number(e.target.value))}
            className="cyber-range w-full"
            style={{
              background: `linear-gradient(to right, #22D3EE 0%, #8B5CF6 ${((threshold - 10) / 90) * 100}%, rgba(255,255,255,0.12) ${((threshold - 10) / 90) * 100}%)`,
            }}
          />

          <div className="mt-2.5 flex justify-between font-mono text-[11px] text-[#64748B]">
            <span>10% · Aggressive Flagging</span>
            <span>100% · Certain Threats Only</span>
          </div>
        </div>

        <div className="mt-6 rounded-xl border border-white/[0.07] bg-[#05070E]/60 p-4 text-xs text-[#94A3B8]">
          <p className="font-semibold text-[#F8FAFC]">Policy Enforcement Rule</p>
          <p className="mt-1 leading-relaxed">
            Any inbound prompt or model output scoring above{" "}
            <span className="font-mono font-semibold text-[#22D3EE]">{threshold}%</span>{" "}
            risk confidence under the{" "}
            <span className="font-semibold" style={{ color: current.color }}>
              {current.key}
            </span>{" "}
            profile is intercepted prior to model execution.
          </p>
        </div>
      </div>
    </div>
  );
}
