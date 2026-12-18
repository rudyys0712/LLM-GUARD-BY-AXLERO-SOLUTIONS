import { useMemo, useState } from "react";
import { motion } from "framer-motion";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from "recharts";
import {
  ScanSearch,
  ShieldX,
  Users,
  Target,
  ShieldCheck,
  Activity,
  ArrowRight,
  SlidersHorizontal,
  Info,
  Cpu,
  Zap,
  Lock,
} from "lucide-react";
import StatCard from "../components/StatCard";
import { CyberBadge, RISK_BADGE_STYLES, STATUS_BADGE_STYLES } from "../components/CyberUI";
import { useCommandCenter } from "../context/CommandCenterContext";

/* -------------------------------------------------------------------------- */
/* Demo Telemetry Series (explicitly labeled as simulated demo data)          */
/* -------------------------------------------------------------------------- */

const TRAFFIC_SERIES = {
  "24H": [
    { label: "00:00", scanned: 4200, blocked: 98 },
    { label: "04:00", scanned: 3150, blocked: 74 },
    { label: "08:00", scanned: 6890, blocked: 184 },
    { label: "12:00", scanned: 9420, blocked: 268 },
    { label: "16:00", scanned: 11340, blocked: 312 },
    { label: "20:00", scanned: 8760, blocked: 205 },
    { label: "Now", scanned: 7940, blocked: 179 },
  ],
  "7D": [
    { label: "Mon", scanned: 18400, blocked: 420 },
    { label: "Tue", scanned: 21300, blocked: 510 },
    { label: "Wed", scanned: 19800, blocked: 445 },
    { label: "Thu", scanned: 24900, blocked: 612 },
    { label: "Fri", scanned: 26200, blocked: 589 },
    { label: "Sat", scanned: 14100, blocked: 298 },
    { label: "Sun", scanned: 15800, blocked: 340 },
  ],
  "30D": [
    { label: "Wk 1", scanned: 98400, blocked: 2210 },
    { label: "Wk 2", scanned: 112600, blocked: 2640 },
    { label: "Wk 3", scanned: 121900, blocked: 2980 },
    { label: "Wk 4", scanned: 128450, blocked: 3214 },
  ],
};

const THREAT_VECTORS = [
  { name: "Prompt Injection", count: 1240, color: "#8B5CF6" },
  { name: "Jailbreak", count: 845, color: "#22D3EE" },
  { name: "PII Leakage", count: 612, color: "#3B82F6" },
  { name: "Data Exfil", count: 342, color: "#F59E0B" },
  { name: "Toxic / Other", count: 175, color: "#F43F5E" },
];

const DEMO_ACTIVITY = [
  { id: 1, text: "Prompt injection blocked on /v1/chat/completions", time: "2 min ago", severity: "Critical", color: "#F43F5E" },
  { id: 2, text: "PII redacted from outbound response payload", time: "9 min ago", severity: "High", color: "#F59E0B" },
  { id: 3, text: "Gateway sensitivity verified at Medium (70%)", time: "34 min ago", severity: "Medium", color: "#22D3EE" },
  { id: 4, text: "Jailbreak signature RULE-JB-004 triggered", time: "1 hr ago", severity: "High", color: "#8B5CF6" },
  { id: 5, text: "Firewall ruleset v2.14 active across edge nodes", time: "3 hrs ago", severity: "Low", color: "#34D399" },
];

function CyberTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="cyber-glass rounded-xl border border-[#22D3EE]/30 px-3.5 py-2.5 shadow-xl">
      <p className="mb-1.5 font-mono text-[11px] font-semibold text-[#22D3EE]">{label}</p>
      <div className="space-y-1">
        {payload.map((entry) => (
          <div key={entry.dataKey} className="flex items-center justify-between gap-4 text-xs">
            <span className="flex items-center gap-1.5 text-[#94A3B8]">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: entry.color }}
              />
              {entry.name}
            </span>
            <span className="font-mono font-semibold text-[#F8FAFC] tabular-nums">
              {Number(entry.value).toLocaleString()}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

function PostureGauge({ score, firewallActive }) {
  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  return (
    <div className="relative flex items-center justify-center py-2">
      <svg className="h-40 w-40 -rotate-90" viewBox="0 0 144 144" aria-hidden="true">
        <defs>
          <linearGradient id="posture-ring" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#8B5CF6" />
            <stop offset="50%" stopColor="#3B82F6" />
            <stop offset="100%" stopColor="#22D3EE" />
          </linearGradient>
        </defs>
        <circle
          cx="72"
          cy="72"
          r={radius}
          fill="none"
          stroke="rgba(255,255,255,0.07)"
          strokeWidth="10"
        />
        <motion.circle
          cx="72"
          cy="72"
          r={radius}
          fill="none"
          stroke={firewallActive ? "url(#posture-ring)" : "#F43F5E"}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset }}
          transition={{ duration: 1, ease: [0.22, 1, 0.36, 1] }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="font-mono text-4xl font-bold tracking-tight text-white tabular-nums">
          {score}
        </span>
        <span className="mt-0.5 text-[11px] font-semibold uppercase tracking-widest text-[#22D3EE]">
          {firewallActive ? (score >= 85 ? "Optimal" : "Hardened") : "Standby"}
        </span>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const {
    blockedPrompts,
    siemLogs,
    firewallActive,
    firewallSettings,
    postureScore,
    setActivePage,
    navigateToPrompt,
  } = useCommandCenter();

  const [timeframe, setTimeframe] = useState("24H");

  const activeDetectors = useMemo(
    () => Object.values(firewallSettings.detection).filter((d) => d.enabled).length,
    [firewallSettings.detection]
  );

  const criticalCount = useMemo(
    () => blockedPrompts.filter((p) => p.risk === "Critical").length,
    [blockedPrompts]
  );

  const stats = [
    {
      id: "scanned",
      title: "Prompts Inspected",
      value: timeframe === "24H" ? "51,700" : timeframe === "7D" ? "140,500" : "461,350",
      change: "+12.4%",
      trend: "up",
      positiveTrend: "up",
      description: "vs prior window",
      icon: ScanSearch,
      accent: "cyan",
    },
    {
      id: "blocked",
      title: "Threats Intercepted",
      value: timeframe === "24H" ? "1,320" : timeframe === "7D" ? "3,214" : "11,044",
      change: "-6.2%",
      trend: "down",
      positiveTrend: "down",
      description: `${criticalCount} critical in queue`,
      icon: ShieldX,
      accent: "purple",
    },
    {
      id: "accuracy",
      title: "Detection Precision",
      value: "98.7%",
      change: "+0.3%",
      trend: "up",
      positiveTrend: "up",
      description: "14ms avg latency",
      icon: Target,
      accent: "emerald",
    },
    {
      id: "identities",
      title: "Protected Identities",
      value: "482",
      change: "+8.9%",
      trend: "up",
      positiveTrend: "up",
      description: `${siemLogs.filter((l) => l.status === "Open").length} open SIEM alerts`,
      icon: Users,
      accent: "rose",
    },
  ];

  const recentBlocked = blockedPrompts.slice(0, 4);

  return (
    <div className="space-y-6">
      {/* Hero Command Header */}
      <motion.section
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.35 }}
        className="cyber-glass relative overflow-hidden rounded-2xl p-5 sm:p-6"
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-16 -top-24 h-64 w-64 rounded-full bg-gradient-to-br from-[#8B5CF6]/20 to-[#22D3EE]/15 blur-3xl"
        />

        <div className="relative flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="mb-2 inline-flex items-center gap-2 rounded-full border border-[#22D3EE]/25 bg-[#22D3EE]/10 px-3 py-1 font-mono text-[11px] font-semibold text-[#67E8F9]">
              <Zap size={12} aria-hidden="true" />
              GENERATIVE AI PROMPT FIREWALL · TELEMETRY DECK
            </div>
            <h2 className="cyber-text-gradient text-2xl font-bold tracking-tight sm:text-3xl">
              Security Command Overview
            </h2>
            <p className="mt-1 max-w-2xl text-sm text-[#94A3B8]">
              Real-time inspection across LLM gateways, prompt injection shields, PII redaction, and RBAC policy enforcement.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Timeframe Selector */}
            <div
              role="group"
              aria-label="Chart timeframe"
              className="flex rounded-xl border border-white/10 bg-[#05070E]/70 p-1"
            >
              {["24H", "7D", "30D"].map((tf) => (
                <button
                  key={tf}
                  type="button"
                  onClick={() => setTimeframe(tf)}
                  className={`rounded-lg px-3 py-1.5 font-mono text-xs font-semibold transition ${
                    timeframe === tf
                      ? "bg-gradient-to-r from-[#8B5CF6] to-[#3B82F6] text-white shadow-[0_0_16px_rgba(139,92,246,0.45)]"
                      : "text-[#94A3B8] hover:text-white"
                  }`}
                >
                  {tf}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setActivePage("firewall-settings")}
              className="inline-flex items-center gap-2 rounded-xl border border-white/10 bg-white/[0.04] px-3.5 py-2 text-xs font-semibold text-[#F8FAFC] transition hover:border-[#22D3EE]/40 hover:bg-[#22D3EE]/10"
            >
              <SlidersHorizontal size={14} className="text-[#22D3EE]" />
              Tune Firewall
            </button>
          </div>
        </div>

        {/* Honest Demo Telemetry Notice */}
        <div className="relative mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#05070E]/55 px-3.5 py-2 text-xs text-[#94A3B8]">
          <span className="flex items-center gap-2">
            <Info size={14} className="shrink-0 text-[#22D3EE]" aria-hidden="true" />
            Simulated telemetry dataset active. Interactive triage and policy controls update local console state.
          </span>
          <span className="font-mono text-[11px] text-[#64748B]">
            {activeDetectors}/5 engines armed
          </span>
        </div>
      </motion.section>

      {/* KPI Row */}
      <section aria-label="Key telemetry metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {stats.map((stat) => (
          <StatCard key={stat.id} {...stat} />
        ))}
      </section>

      {/* Charts + Security Posture */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Traffic vs Blocked Area Chart */}
        <motion.section
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.08 }}
          aria-labelledby="traffic-chart-title"
          className="cyber-glass rounded-2xl p-5 sm:p-6 xl:col-span-8"
        >
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 id="traffic-chart-title" className="text-base font-semibold text-white">
                Inspection Volume & Threat Interceptions
              </h3>
              <p className="text-xs text-[#94A3B8]">
                Prompts scanned vs. malicious payloads neutralized ({timeframe} window)
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs">
              <span className="flex items-center gap-1.5 text-[#94A3B8]">
                <span className="h-2.5 w-2.5 rounded-full bg-[#22D3EE]" /> Scanned
              </span>
              <span className="flex items-center gap-1.5 text-[#94A3B8]">
                <span className="h-2.5 w-2.5 rounded-full bg-[#8B5CF6]" /> Blocked
              </span>
            </div>
          </div>

          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={TRAFFIC_SERIES[timeframe]} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="grad-scanned" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22D3EE" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#22D3EE" stopOpacity={0.0} />
                  </linearGradient>
                  <linearGradient id="grad-blocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#8B5CF6" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#8B5CF6" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="rgba(148,163,184,0.08)" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="label"
                  stroke="#64748B"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  yAxisId="left"
                  stroke="#64748B"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={(v) => (v >= 1000 ? `${Math.round(v / 1000)}k` : v)}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  stroke="#8B5CF6"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip content={<CyberTooltip />} />
                <Area
                  yAxisId="left"
                  type="monotone"
                  dataKey="scanned"
                  name="Prompts Scanned"
                  stroke="#22D3EE"
                  strokeWidth={2.2}
                  fill="url(#grad-scanned)"
                />
                <Area
                  yAxisId="right"
                  type="monotone"
                  dataKey="blocked"
                  name="Blocked Threats"
                  stroke="#8B5CF6"
                  strokeWidth={2.2}
                  fill="url(#grad-blocked)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </motion.section>

        {/* Security Posture Radial Card */}
        <motion.section
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.14 }}
          aria-labelledby="posture-title"
          className="cyber-glass flex flex-col justify-between rounded-2xl p-5 sm:p-6 xl:col-span-4"
        >
          <div>
            <div className="flex items-center justify-between">
              <h3 id="posture-title" className="flex items-center gap-2 text-base font-semibold text-white">
                <ShieldCheck size={18} className="text-[#22D3EE]" aria-hidden="true" />
                Defense Posture
              </h3>
              <span
                className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                  firewallActive
                    ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
                    : "border-rose-500/30 bg-rose-500/10 text-rose-300"
                }`}
              >
                {firewallActive ? "Protected" : "Degraded"}
              </span>
            </div>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Calculated from active detectors, MFA status, and sensitivity policy.
            </p>
          </div>

          <PostureGauge score={postureScore} firewallActive={firewallActive} />

          <div className="space-y-2 border-t border-white/10 pt-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-[#94A3B8]">
                <Cpu size={13} className="text-[#8B5CF6]" /> Active Engines
              </span>
              <span className="font-mono font-semibold text-white">{activeDetectors} / 5</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-[#94A3B8]">
                <Lock size={13} className="text-[#22D3EE]" /> Confidence Gate
              </span>
              <span className="font-mono font-semibold text-white">
                {firewallSettings.sensitivity.threshold}%
              </span>
            </div>
          </div>
        </motion.section>
      </div>

      {/* Attack Vectors + Live Signal Feed */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Attack Vector Bar Chart */}
        <motion.section
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.18 }}
          aria-labelledby="vectors-title"
          className="cyber-glass rounded-2xl p-5 sm:p-6 xl:col-span-5"
        >
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 id="vectors-title" className="text-base font-semibold text-white">
                Threat Vector Breakdown
              </h3>
              <p className="text-xs text-[#94A3B8]">Intercepted classifications (demo distribution)</p>
            </div>
          </div>

          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={THREAT_VECTORS}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 10, bottom: 4 }}
              >
                <CartesianGrid stroke="rgba(148,163,184,0.06)" horizontal={false} />
                <XAxis type="number" stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={106}
                  stroke="#94A3B8"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip content={<CyberTooltip />} cursor={{ fill: "rgba(255,255,255,0.03)" }} />
                <Bar dataKey="count" name="Incidents" radius={[0, 6, 6, 0]} barSize={16}>
                  {THREAT_VECTORS.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </motion.section>

        {/* Live Telemetry Activity + Recent Intercepted Prompts */}
        <motion.section
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.22 }}
          aria-labelledby="recent-interceptions-title"
          className="cyber-glass rounded-2xl p-5 sm:p-6 xl:col-span-7"
        >
          <div className="mb-4 flex items-center justify-between gap-3">
            <div>
              <h3 id="recent-interceptions-title" className="flex items-center gap-2 text-base font-semibold text-white">
                <Activity size={17} className="text-[#8B5CF6]" aria-hidden="true" />
                Recent Threat Interceptions
              </h3>
              <p className="text-xs text-[#94A3B8]">
                Click any intercepted payload to inspect forensics
              </p>
            </div>
            <button
              type="button"
              onClick={() => setActivePage("blocked-prompts")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#8B5CF6]/30 bg-[#8B5CF6]/10 px-3 py-1.5 text-xs font-semibold text-[#C4B5FD] transition hover:bg-[#8B5CF6]/20"
            >
              View All <ArrowRight size={13} />
            </button>
          </div>

          <div className="space-y-2.5">
            {recentBlocked.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => navigateToPrompt(item.id)}
                className="flex w-full flex-col gap-2 rounded-xl border border-white/[0.06] bg-[#05070E]/55 p-3.5 text-left transition hover:border-[#22D3EE]/35 hover:bg-white/[0.04] sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-[#22D3EE]">
                      {item.id}
                    </span>
                    <span className="text-xs font-semibold text-white">{item.threat}</span>
                    <span className="font-mono text-[11px] text-[#64748B]">@{item.user}</span>
                  </div>
                  <p className="mt-1 truncate text-xs text-[#94A3B8]">{item.preview}</p>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <CyberBadge label={item.risk} variantMap={RISK_BADGE_STYLES} />
                  <CyberBadge label={item.status} variantMap={STATUS_BADGE_STYLES} />
                </div>
              </button>
            ))}
          </div>

          <div className="mt-5 border-t border-white/[0.07] pt-4">
            <div className="mb-2.5 flex items-center justify-between">
              <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                Gateway Activity Stream
              </p>
              <button
                type="button"
                onClick={() => setActivePage("siem-logs")}
                className="text-xs font-medium text-[#22D3EE] hover:underline"
              >
                Open SIEM Console →
              </button>
            </div>
            <ul className="space-y-1.5">
              {DEMO_ACTIVITY.slice(0, 3).map((a) => (
                <li key={a.id} className="flex items-center justify-between gap-3 text-xs">
                  <span className="flex min-w-0 items-center gap-2 text-[#94A3B8]">
                    <span
                      className="h-1.5 w-1.5 shrink-0 rounded-full"
                      style={{ backgroundColor: a.color }}
                    />
                    <span className="truncate">{a.text}</span>
                  </span>
                  <span className="shrink-0 font-mono text-[11px] text-[#64748B]">
                    {a.time}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </motion.section>
      </div>
    </div>
  );
}
