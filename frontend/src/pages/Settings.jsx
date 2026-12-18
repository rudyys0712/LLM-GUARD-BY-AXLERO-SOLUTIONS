import { useState, useMemo, useEffect, useCallback } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Shield,
  ShieldCheck,
  Activity,
  Ban,
  Syringe,
  Unlock,
  DatabaseZap,
  Fingerprint,
  Skull,
  Bell,
  Mail,
  Smartphone,
  MessageSquare,
  AlertTriangle,
  CalendarClock,
  FileText,
  KeyRound,
  Timer,
  Lock,
  Save,
  RotateCcw,
  CheckCircle2,
  X,
  Settings as SettingsIcon,
  Cpu,
  UserCheck,
  Eye,
  EyeOff,
} from "lucide-react";
import SensitivityControl from "../components/SensitivityControl";
import { CyberToggle } from "../components/CyberUI";
import {
  useCommandCenter,
  DEFAULT_FIREWALL_SETTINGS,
} from "../context/CommandCenterContext";

const GENERAL_ITEMS = [
  {
    key: "firewall",
    icon: ShieldCheck,
    title: "LLM Prompt Firewall",
    desc: "Inspect every prompt and response traversing your AI gateway.",
  },
  {
    key: "realtimeMonitoring",
    icon: Activity,
    title: "Real-time Telemetry Stream",
    desc: "Stream live traffic, latency and threat signals to the command deck.",
  },
  {
    key: "autoBlock",
    icon: Ban,
    title: "Autonomous Threat Blocking",
    desc: "Automatically drop payloads exceeding the active confidence gate.",
  },
];

const DETECTION_ITEMS = [
  {
    key: "promptInjection",
    icon: Syringe,
    title: "Prompt Injection",
    desc: "Detects hidden override directives in user or RAG context.",
  },
  {
    key: "jailbreak",
    icon: Unlock,
    title: "Jailbreak Attempts",
    desc: "Flags persona spoofing and guardrail bypass patterns.",
  },
  {
    key: "dataLeakage",
    icon: DatabaseZap,
    title: "Secret & Data Exfiltration",
    desc: "Blocks API keys, tokens, and internal credentials from leaking.",
  },
  {
    key: "pii",
    icon: Fingerprint,
    title: "PII Redaction Shield",
    desc: "Identifies SSNs, payment cards, emails, and personal records.",
  },
  {
    key: "toxicContent",
    icon: Skull,
    title: "Toxic Content Filter",
    desc: "Screens for harassment, hate speech, and unsafe output.",
  },
];

const NOTIFICATION_ITEMS = [
  { key: "email", icon: Mail, title: "Email Alerts", desc: "Critical digests sent to SecOps inbox." },
  { key: "push", icon: Smartphone, title: "Push Alerts", desc: "Instant desktop & mobile telemetry pings." },
  { key: "sms", icon: MessageSquare, title: "SMS Escalation", desc: "Urgent carrier alerts for Severity 1 events." },
  { key: "slack", icon: Bell, title: "Slack Webhook", desc: "Stream incidents to #soc-llm-alerts." },
  { key: "criticalOnly", icon: AlertTriangle, title: "Critical Only", desc: "Suppress medium/low severity noise." },
  { key: "dailyDigest", icon: CalendarClock, title: "Daily Digest", desc: "24-hour threat posture summary." },
  { key: "weeklyReport", icon: FileText, title: "Weekly Report", desc: "Executive attack trend telemetry." },
];

const SENSITIVITY = ["Low", "Medium", "High"];
const MFA_METHODS = ["Authenticator App", "SMS Code", "Hardware Key"];
const TIMEOUTS = [15, 30, 60, 120, 240];
const EXPIRY = [30, 60, 90, 180, 0];

function SectionCard({ icon: Icon, title, subtitle, children, accent = "purple", className = "" }) {
  const accentColor = accent === "cyan" ? "#22D3EE" : "#8B5CF6";
  return (
    <section className={`cyber-glass relative overflow-hidden rounded-2xl p-5 sm:p-6 ${className}`}>
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -right-20 -top-20 h-44 w-44 rounded-full opacity-20 blur-3xl"
        style={{ background: accentColor }}
      />
      <header className="relative mb-5 flex items-center gap-3">
        <div
          className="flex h-10 w-10 items-center justify-center rounded-xl border"
          style={{
            borderColor: `${accentColor}55`,
            background: `${accentColor}1F`,
            color: accentColor,
          }}
        >
          <Icon size={19} />
        </div>
        <div>
          <h3 className="text-base font-bold text-white">{title}</h3>
          <p className="text-xs text-[#94A3B8]">{subtitle}</p>
        </div>
      </header>
      <div className="relative space-y-3">{children}</div>
    </section>
  );
}

function Row({ icon: Icon, title, desc, checked, onChange, children, active }) {
  const isOn = active ?? checked;
  return (
    <div
      className={`rounded-xl border p-3.5 transition-colors sm:p-4 ${
        isOn
          ? "border-[#8B5CF6]/30 bg-[#8B5CF6]/[0.07]"
          : "border-white/[0.06] bg-[#05070E]/55"
      }`}
    >
      <div className="flex items-center gap-3">
        {Icon && (
          <Icon
            size={18}
            className={`shrink-0 transition-colors ${isOn ? "text-[#22D3EE]" : "text-[#64748B]"}`}
          />
        )}
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold text-[#F8FAFC]">{title}</p>
          {desc && <p className="mt-0.5 text-xs text-[#94A3B8]">{desc}</p>}
        </div>
        {onChange && <CyberToggle checked={checked} onChange={onChange} label={title} />}
      </div>
      {children && <div className="pt-3">{children}</div>}
    </div>
  );
}

function Segmented({ options, value, onChange, format = (v) => v, name }) {
  return (
    <div
      role="radiogroup"
      aria-label={name}
      className="flex flex-wrap gap-1 rounded-xl border border-white/10 bg-[#05070E]/80 p-1"
    >
      {options.map((opt) => {
        const selected = opt === value;
        return (
          <button
            key={opt}
            type="button"
            role="radio"
            aria-checked={selected}
            onClick={() => onChange(opt)}
            className={`relative flex-1 whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-semibold transition-colors ${
              selected ? "text-white" : "text-[#94A3B8] hover:text-white"
            }`}
          >
            {selected && (
              <motion.span
                layoutId={`seg-${name}`}
                className="absolute inset-0 rounded-lg bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE]/80"
                transition={{ type: "spring", stiffness: 400, damping: 32 }}
              />
            )}
            <span className="relative">{format(opt)}</span>
          </button>
        );
      })}
    </div>
  );
}

export default function Settings() {
  const { firewallSettings, setFirewallSettings, apiKey, setApiKey } = useCommandCenter();

  const [draft, setDraft] = useState(firewallSettings);
  const [apiKeyDraft, setApiKeyDraft] = useState(apiKey);
  const [showKey, setShowKey] = useState(false);
  const [showToast, setShowToast] = useState(false);
  const [saving, setSaving] = useState(false);

  // Keep draft synced if Topbar toggles firewall state externally
  useEffect(() => {
    setDraft(firewallSettings);
  }, [firewallSettings]);

  useEffect(() => {
    setApiKeyDraft(apiKey);
  }, [apiKey]);

  const isDirty = useMemo(
    () =>
      JSON.stringify(draft) !== JSON.stringify(firewallSettings) ||
      apiKeyDraft.trim() !== apiKey,
    [draft, firewallSettings, apiKeyDraft, apiKey]
  );

  useEffect(() => {
    if (!showToast) return undefined;
    const t = setTimeout(() => setShowToast(false), 3200);
    return () => clearTimeout(t);
  }, [showToast]);

  const setGeneral = (key, value) =>
    setDraft((s) => ({ ...s, general: { ...s.general, [key]: value } }));

  const setSensitivity = (patch) =>
    setDraft((s) => ({ ...s, sensitivity: { ...s.sensitivity, ...patch } }));

  const setDetection = (key, patch) =>
    setDraft((s) => ({
      ...s,
      detection: { ...s.detection, [key]: { ...s.detection[key], ...patch } },
    }));

  const setNotification = (key, value) =>
    setDraft((s) => ({ ...s, notifications: { ...s.notifications, [key]: value } }));

  const setSecurity = (patch) =>
    setDraft((s) => ({ ...s, security: { ...s.security, ...patch } }));

  const setPassword = (patch) =>
    setDraft((s) => ({
      ...s,
      security: { ...s.security, password: { ...s.security.password, ...patch } },
    }));

  const handleSave = useCallback(() => {
    setSaving(true);
    setTimeout(() => {
      setFirewallSettings(draft);
      setApiKey(apiKeyDraft);
      setSaving(false);
      setShowToast(true);
    }, 350);
  }, [draft, apiKeyDraft, setFirewallSettings, setApiKey]);

  const handleReset = () => {
    setDraft(DEFAULT_FIREWALL_SETTINGS);
    setFirewallSettings(DEFAULT_FIREWALL_SETTINGS);
    setShowToast(false);
  };

  const enabledDetectors = Object.values(draft.detection).filter((d) => d.enabled).length;
  const pw = draft.security.password;

  return (
    <div className="space-y-6 pb-20">
      {/* Header */}
      <motion.header
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between"
      >
        <div className="flex items-center gap-4">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-[#8B5CF6]/40 bg-gradient-to-br from-[#8B5CF6] to-[#22D3EE] shadow-[0_0_28px_rgba(139,92,246,0.5)]">
            <SettingsIcon className="text-white" size={22} />
          </div>
          <div>
            <h2 className="cyber-text-gradient text-2xl font-bold tracking-tight sm:text-3xl">
              Firewall Policy & Configuration
            </h2>
            <p className="text-sm text-[#94A3B8]">
              Configure detection engines, sensitivity thresholds, alerting, and gateway auth.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#22D3EE]/30 bg-[#22D3EE]/10 px-3 py-1 font-mono text-[#67E8F9]">
            <Cpu size={12} /> {enabledDetectors}/5 engines armed
          </span>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono ${
              isDirty
                ? "border-amber-400/35 bg-amber-400/10 text-amber-300"
                : "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                isDirty ? "animate-pulse bg-amber-300" : "bg-emerald-400"
              }`}
            />
            {isDirty ? "Pending Changes" : "Policy Synced"}
          </span>
        </div>
      </motion.header>

      {/* Sensitivity & Confidence Controls */}
      <SensitivityControl
        level={draft.sensitivity.level}
        threshold={draft.sensitivity.threshold}
        onLevelChange={(level) => setSensitivity({ level })}
        onThresholdChange={(threshold) => setSensitivity({ threshold })}
      />

      {/* Core Controls + Alerting & Incident Routing */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="xl:col-span-5">
          <SectionCard
            icon={Shield}
            title="Core Gateway Controls"
            subtitle="Master switches for LLM traffic inspection"
            className="flex h-full flex-col"
          >
            {GENERAL_ITEMS.map(({ key, icon, title, desc }) => (
              <Row
                key={key}
                icon={icon}
                title={title}
                desc={desc}
                checked={draft.general[key]}
                onChange={(v) => setGeneral(key, v)}
              />
            ))}
            <div className="mt-auto rounded-xl border border-white/[0.06] bg-[#05070E]/55 p-3.5 text-xs text-[#94A3B8]">
              <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#22D3EE]">
                Gateway Runtime Mode
              </p>
              <p className="mt-1 leading-relaxed">
                {draft.general.firewall
                  ? "Inline prompt firewall is inspecting inbound & outbound payloads."
                  : "Firewall paused — telemetry logging only."}
              </p>
            </div>
          </SectionCard>
        </div>

        <div className="xl:col-span-7">
          <SectionCard
            icon={Bell}
            title="Alerting & Incident Routing"
            subtitle="Configure how SecOps receives threat notifications"
            accent="cyan"
            className="h-full"
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {NOTIFICATION_ITEMS.map(({ key, icon, title, desc }) => (
                <Row
                  key={key}
                  icon={icon}
                  title={title}
                  desc={desc}
                  checked={draft.notifications[key]}
                  onChange={(v) => setNotification(key, v)}
                />
              ))}
            </div>
          </SectionCard>
        </div>
      </div>

      {/* AI Detection Engines */}
      <SectionCard
        icon={Cpu}
        title="AI Detection Modules"
        subtitle="Enable individual classifiers and tune per-vector sensitivity"
        accent="cyan"
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {DETECTION_ITEMS.map(({ key, icon, title, desc }) => {
            const d = draft.detection[key];
            return (
              <Row
                key={key}
                icon={icon}
                title={title}
                desc={desc}
                checked={d.enabled}
                onChange={(v) => setDetection(key, { enabled: v })}
              >
                {d.enabled && (
                  <div>
                    <p className="mb-1.5 font-mono text-[10px] uppercase tracking-wider text-[#64748B]">
                      Module Sensitivity
                    </p>
                    <Segmented
                      name={`sens-${key}`}
                      options={SENSITIVITY}
                      value={d.sensitivity}
                      onChange={(v) => setDetection(key, { sensitivity: v })}
                    />
                  </div>
                )}
              </Row>
            );
          })}
        </div>
      </SectionCard>

      {/* Security, Access & X-API-Key */}
      <SectionCard
        icon={Lock}
        title="Security, Session & API Authentication"
        subtitle="MFA enforcement, session limits, password policy, and X-API-Key"
      >
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <Row
            icon={UserCheck}
            title="Multi-Factor Authentication"
            desc="Require a hardware or TOTP factor at login."
            checked={draft.security.mfaEnabled}
            onChange={(v) => setSecurity({ mfaEnabled: v })}
          >
            {draft.security.mfaEnabled && (
              <div>
                <p className="mb-1.5 font-mono text-[10px] uppercase tracking-wider text-[#64748B]">
                  Verification Factor
                </p>
                <Segmented
                  name="mfa-method"
                  options={MFA_METHODS}
                  value={draft.security.mfaMethod}
                  onChange={(v) => setSecurity({ mfaMethod: v })}
                />
              </div>
            )}
          </Row>

          <Row
            icon={Timer}
            title="Idle Session Timeout"
            desc="Automatically terminate inactive operator sessions."
            active
          >
            <div className="space-y-3">
              <Segmented
                name="timeout"
                options={TIMEOUTS}
                value={draft.security.sessionTimeout}
                onChange={(v) => setSecurity({ sessionTimeout: v })}
                format={(m) => (m >= 60 ? `${m / 60}h` : `${m}m`)}
              />

              <div className="pt-2">
                <label
                  htmlFor="settings-api-key"
                  className="mb-1.5 flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-[#94A3B8]"
                >
                  <span>Gateway X-API-Key</span>
                  <span className="text-[#22D3EE]">
                    {apiKeyDraft.trim() ? "Set" : "Empty"}
                  </span>
                </label>
                <div className="relative">
                  <input
                    id="settings-api-key"
                    type={showKey ? "text" : "password"}
                    value={apiKeyDraft}
                    onChange={(e) => setApiKeyDraft(e.target.value)}
                    placeholder="llmg_live_••••••••••••"
                    className="h-9 w-full rounded-xl border border-white/10 bg-[#05070E]/85 pl-3 pr-9 font-mono text-xs text-white placeholder-[#64748B] outline-none focus:border-[#22D3EE]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((v) => !v)}
                    aria-label={showKey ? "Hide API key" : "Show API key"}
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-[#94A3B8] hover:text-white"
                  >
                    {showKey ? <EyeOff size={14} /> : <Eye size={14} />}
                  </button>
                </div>
              </div>
            </div>
          </Row>

          <Row
            icon={KeyRound}
            title="Password Complexity Policy"
            desc={`Minimum ${pw.minLength} characters enforced.`}
            active
          >
            <div className="space-y-3">
              <div>
                <div className="mb-1 flex justify-between font-mono text-[10px] uppercase tracking-wider text-[#64748B]">
                  <span>Min Length</span>
                  <span className="text-[#22D3EE]">{pw.minLength} chars</span>
                </div>
                <input
                  type="range"
                  min={8}
                  max={32}
                  value={pw.minLength}
                  onChange={(e) => setPassword({ minLength: Number(e.target.value) })}
                  aria-label="Minimum password length"
                  className="cyber-range w-full"
                  style={{
                    background: `linear-gradient(to right, #8B5CF6 0%, #22D3EE ${((pw.minLength - 8) / 24) * 100}%, rgba(255,255,255,0.12) ${((pw.minLength - 8) / 24) * 100}%)`,
                  }}
                />
              </div>

              {[
                ["requireUppercase", "Require uppercase"],
                ["requireNumbers", "Require numbers"],
                ["requireSymbols", "Require symbols"],
              ].map(([k, label]) => (
                <div key={k} className="flex items-center justify-between">
                  <span className="text-xs text-[#CBD5E1]">{label}</span>
                  <CyberToggle
                    checked={pw[k]}
                    onChange={(v) => setPassword({ [k]: v })}
                    label={label}
                  />
                </div>
              ))}

              <div>
                <p className="mb-1.5 font-mono text-[10px] uppercase tracking-wider text-[#64748B]">
                  Rotation Interval
                </p>
                <Segmented
                  name="expiry"
                  options={EXPIRY}
                  value={pw.expiryDays}
                  onChange={(v) => setPassword({ expiryDays: v })}
                  format={(d) => (d === 0 ? "Never" : `${d}d`)}
                />
              </div>
            </div>
          </Row>
        </div>
      </SectionCard>

      {/* Sticky Bottom Action Bar */}
      <div className="cyber-glass sticky bottom-4 z-20 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#8B5CF6]/30 px-5 py-3.5 shadow-[0_12px_40px_rgba(0,0,0,0.75)]">
        <p className="text-xs font-medium text-[#94A3B8]">
          {isDirty
            ? "Unsaved firewall policy modifications ready to apply."
            : "All firewall policies and authentication settings are synchronized."}
        </p>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-2 rounded-xl border border-white/10 bg-white/[0.04] px-4 py-2 text-xs font-semibold text-[#CBD5E1] transition hover:border-[#22D3EE]/40 hover:text-white"
          >
            <RotateCcw size={14} /> Reset Defaults
          </button>

          <button
            type="button"
            onClick={handleSave}
            disabled={saving || !isDirty}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] px-5 py-2 text-xs font-semibold text-white shadow-[0_0_24px_rgba(139,92,246,0.45)] transition hover:brightness-110 disabled:opacity-40 disabled:shadow-none"
          >
            <Save size={14} />
            {saving ? "Applying…" : "Apply Policy"}
          </button>
        </div>
      </div>

      {/* Save Toast */}
      <AnimatePresence>
        {showToast && (
          <motion.div
            role="status"
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 16 }}
            className="cyber-glass fixed bottom-20 right-6 z-50 flex items-center gap-3 rounded-xl border border-[#22D3EE]/40 px-4 py-3 shadow-2xl"
          >
            <CheckCircle2 className="text-[#22D3EE]" size={18} />
            <div>
              <p className="text-xs font-semibold text-white">Policy Applied</p>
              <p className="text-[11px] text-[#94A3B8]">
                LLM-Guard configuration updated.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowToast(false)}
              aria-label="Dismiss"
              className="ml-2 text-[#64748B] hover:text-white"
            >
              <X size={14} />
            </button>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
