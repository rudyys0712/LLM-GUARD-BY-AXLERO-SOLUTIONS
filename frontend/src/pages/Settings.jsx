import React, { useState, useMemo, useEffect, useCallback } from "react";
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
} from "lucide-react";

/* ------------------------------------------------------------------ */
/* Temporary demo data (no backend calls)                              */
/* ------------------------------------------------------------------ */

const DEFAULT_SETTINGS = {
  general: {
    firewall: true,
    realtimeMonitoring: true,
    autoBlock: false,
  },
  detection: {
    promptInjection: { enabled: true, sensitivity: "High" },
    jailbreak: { enabled: true, sensitivity: "High" },
    dataLeakage: { enabled: true, sensitivity: "Medium" },
    pii: { enabled: true, sensitivity: "Medium" },
    toxicContent: { enabled: false, sensitivity: "Low" },
  },
  notifications: {
    email: true,
    push: true,
    sms: false,
    slack: false,
    criticalOnly: false,
    dailyDigest: true,
    weeklyReport: false,
  },
  security: {
    mfaEnabled: true,
    mfaMethod: "Authenticator App",
    sessionTimeout: 30,
    password: {
      minLength: 12,
      requireUppercase: true,
      requireNumbers: true,
      requireSymbols: false,
      expiryDays: 90,
    },
  },
};

const GENERAL_ITEMS = [
  {
    key: "firewall",
    icon: ShieldCheck,
    title: "LLM Firewall",
    desc: "Inspect every prompt and response passing through your AI gateway.",
  },
  {
    key: "realtimeMonitoring",
    icon: Activity,
    title: "Real-time Monitoring",
    desc: "Stream live traffic, latency and threat telemetry to the dashboard.",
  },
  {
    key: "autoBlock",
    icon: Ban,
    title: "Auto Threat Blocking",
    desc: "Automatically block requests that exceed your risk threshold.",
  },
];

const DETECTION_ITEMS = [
  {
    key: "promptInjection",
    icon: Syringe,
    title: "Prompt Injection",
    desc: "Detects instructions hidden in user or retrieved content.",
  },
  {
    key: "jailbreak",
    icon: Unlock,
    title: "Jailbreak Attempts",
    desc: "Flags role-play and override tricks that bypass safety rules.",
  },
  {
    key: "dataLeakage",
    icon: DatabaseZap,
    title: "Data Leakage",
    desc: "Prevents secrets, keys and internal data from leaving the model.",
  },
  {
    key: "pii",
    icon: Fingerprint,
    title: "PII Detection",
    desc: "Finds names, emails, phone numbers and IDs in prompts and outputs.",
  },
  {
    key: "toxicContent",
    icon: Skull,
    title: "Toxic Content",
    desc: "Screens for hate, harassment, and harmful language.",
  },
];

const NOTIFICATION_ITEMS = [
  { key: "email", icon: Mail, title: "Email Alerts", desc: "Threat alerts sent to your inbox." },
  { key: "push", icon: Smartphone, title: "Push Notifications", desc: "Instant alerts on your devices." },
  { key: "sms", icon: MessageSquare, title: "SMS Alerts", desc: "Text messages for urgent incidents." },
  { key: "slack", icon: Bell, title: "Slack Integration", desc: "Post incidents to your security channel." },
  { key: "criticalOnly", icon: AlertTriangle, title: "Critical Only", desc: "Only notify for high-severity threats." },
  { key: "dailyDigest", icon: CalendarClock, title: "Daily Digest", desc: "A summary of the last 24 hours." },
  { key: "weeklyReport", icon: FileText, title: "Weekly Report", desc: "Trends and top attack vectors each week." },
];

const SENSITIVITY = ["Low", "Medium", "High"];
const MFA_METHODS = ["Authenticator App", "SMS Code", "Hardware Key"];
const TIMEOUTS = [15, 30, 60, 120, 240];
const EXPIRY = [30, 60, 90, 180, 0];

/* ------------------------------------------------------------------ */
/* Animation variants                                                  */
/* ------------------------------------------------------------------ */

const container = {
  hidden: {},
  show: { transition: { staggerChildren: 0.08 } },
};
const rise = {
  hidden: { opacity: 0, y: 16 },
  show: { opacity: 1, y: 0, transition: { duration: 0.4, ease: "easeOut" } },
};

/* ------------------------------------------------------------------ */
/* Reusable UI pieces                                                  */
/* ------------------------------------------------------------------ */

function Toggle({ checked, onChange, label }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative h-6 w-11 shrink-0 rounded-full border transition-colors duration-300 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60 ${
        checked
          ? "border-[#8B5CF6]/60 bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] shadow-[0_0_14px_rgba(139,92,246,0.45)]"
          : "border-white/10 bg-white/5"
      }`}
    >
      <motion.span
        layout
        transition={{ type: "spring", stiffness: 500, damping: 32 }}
        className={`absolute top-0.5 h-4.5 w-4.5 rounded-full bg-white shadow ${
          checked ? "right-0.5" : "left-0.5"
        }`}
        style={{ height: 18, width: 18 }}
      />
    </button>
  );
}

function SectionCard({ icon: Icon, title, subtitle, children, accent = "purple" }) {
  const accentColor = accent === "cyan" ? "#22D3EE" : "#8B5CF6";
  return (
    <motion.section
      variants={rise}
      className="relative overflow-hidden rounded-2xl border border-white/10 bg-[#0d0d15]/90 p-5 shadow-[0_8px_40px_rgba(0,0,0,0.5)] backdrop-blur sm:p-6"
    >
      <div
        className="pointer-events-none absolute -right-20 -top-20 h-48 w-48 rounded-full opacity-20 blur-3xl"
        style={{ background: accentColor }}
      />
      <header className="relative mb-5 flex items-center gap-3">
        <div
          className="flex h-10 w-10 items-center justify-center rounded-xl border"
          style={{
            borderColor: `${accentColor}55`,
            background: `${accentColor}1f`,
            color: accentColor,
          }}
        >
          <Icon size={20} />
        </div>
        <div>
          <h2 className="text-base font-semibold text-white sm:text-lg">{title}</h2>
          <p className="text-xs text-slate-400 sm:text-sm">{subtitle}</p>
        </div>
      </header>
      <div className="relative space-y-3">{children}</div>
    </motion.section>
  );
}

function Row({ icon: Icon, title, desc, checked, onChange, children, active }) {
  return (
    <motion.div
      layout
      whileHover={{ scale: 1.005 }}
      className={`rounded-xl border p-3.5 transition-colors sm:p-4 ${
        (active ?? checked)
          ? "border-[#8B5CF6]/25 bg-[#8B5CF6]/[0.06]"
          : "border-white/5 bg-white/[0.02]"
      }`}
    >
      <div className="flex items-center gap-3">
        {Icon && (
          <Icon
            size={18}
            className={`shrink-0 transition-colors ${
              (active ?? checked) ? "text-[#22D3EE]" : "text-slate-500"
            }`}
          />
        )}
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium text-slate-100">{title}</p>
          {desc && <p className="mt-0.5 text-xs text-slate-400">{desc}</p>}
        </div>
        {onChange && <Toggle checked={checked} onChange={onChange} label={title} />}
      </div>
      <AnimatePresence initial={false}>
        {children && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.25 }}
            className="overflow-hidden"
          >
            <div className="pt-3">{children}</div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}

function Segmented({ options, value, onChange, format = (v) => v, name }) {
  return (
    <div
      role="radiogroup"
      aria-label={name}
      className="flex flex-wrap gap-1 rounded-lg border border-white/10 bg-black/30 p-1"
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
            className={`relative flex-1 whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              selected ? "text-white" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            {selected && (
              <motion.span
                layoutId={`seg-${name}`}
                className="absolute inset-0 rounded-md bg-gradient-to-r from-[#8B5CF6]/80 to-[#22D3EE]/60"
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

function Toast({ show, onClose }) {
  return (
    <AnimatePresence>
      {show && (
        <motion.div
          role="status"
          initial={{ opacity: 0, y: -24, scale: 0.95 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          exit={{ opacity: 0, y: -24, scale: 0.95 }}
          transition={{ type: "spring", stiffness: 380, damping: 28 }}
          className="fixed right-4 top-4 z-50 flex max-w-[calc(100vw-2rem)] items-center gap-3 rounded-xl border border-[#22D3EE]/40 bg-[#0b1217]/95 px-4 py-3 shadow-[0_0_30px_rgba(34,211,238,0.25)] backdrop-blur sm:right-6 sm:top-6"
        >
          <CheckCircle2 className="text-[#22D3EE]" size={22} />
          <div>
            <p className="text-sm font-semibold text-white">Settings saved</p>
            <p className="text-xs text-slate-400">Your security configuration is now active.</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Dismiss notification"
            className="ml-2 text-slate-500 transition hover:text-white"
          >
            <X size={16} />
          </button>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

/* ------------------------------------------------------------------ */
/* Main component                                                      */
/* ------------------------------------------------------------------ */

export default function Settings() {
  const [settings, setSettings] = useState(DEFAULT_SETTINGS);
  const [savedSettings, setSavedSettings] = useState(DEFAULT_SETTINGS);
  const [showToast, setShowToast] = useState(false);
  const [saving, setSaving] = useState(false);

  const isDirty = useMemo(
    () => JSON.stringify(settings) !== JSON.stringify(savedSettings),
    [settings, savedSettings]
  );

  // Auto-hide toast
  useEffect(() => {
    if (!showToast) return undefined;
    const t = setTimeout(() => setShowToast(false), 3500);
    return () => clearTimeout(t);
  }, [showToast]);

  const setGeneral = (key, value) =>
    setSettings((s) => ({ ...s, general: { ...s.general, [key]: value } }));

  const setDetection = (key, patch) =>
    setSettings((s) => ({
      ...s,
      detection: { ...s.detection, [key]: { ...s.detection[key], ...patch } },
    }));

  const setNotification = (key, value) =>
    setSettings((s) => ({ ...s, notifications: { ...s.notifications, [key]: value } }));

  const setSecurity = (patch) =>
    setSettings((s) => ({ ...s, security: { ...s.security, ...patch } }));

  const setPassword = (patch) =>
    setSettings((s) => ({
      ...s,
      security: { ...s.security, password: { ...s.security.password, ...patch } },
    }));

  const handleSave = useCallback(() => {
    setSaving(true);
    // Simulated save (demo only, no API call)
    setTimeout(() => {
      setSavedSettings(settings);
      setSaving(false);
      setShowToast(true);
    }, 700);
  }, [settings]);

  const handleReset = () => {
    setSettings(DEFAULT_SETTINGS);
    setShowToast(false);
  };

  const enabledDetectors = Object.values(settings.detection).filter((d) => d.enabled).length;
  const pw = settings.security.password;

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#06060b] text-slate-200">
      {/* Ambient background */}
      <div className="pointer-events-none absolute inset-0">
        <div className="absolute -left-40 -top-40 h-[28rem] w-[28rem] rounded-full bg-[#8B5CF6]/20 blur-[120px]" />
        <div className="absolute -bottom-40 -right-40 h-[28rem] w-[28rem] rounded-full bg-[#22D3EE]/10 blur-[120px]" />
        <div
          className="absolute inset-0 opacity-[0.04]"
          style={{
            backgroundImage:
              "linear-gradient(#fff 1px, transparent 1px), linear-gradient(90deg, #fff 1px, transparent 1px)",
            backgroundSize: "44px 44px",
          }}
        />
      </div>

      <Toast show={showToast} onClose={() => setShowToast(false)} />

      <div className="relative mx-auto max-w-6xl px-4 pb-32 pt-8 sm:px-6 lg:px-8 lg:pt-12">
        {/* Header */}
        <motion.header
          initial={{ opacity: 0, y: -12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45 }}
          className="mb-8 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between"
        >
          <div className="flex items-center gap-4">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-[#8B5CF6] to-[#22D3EE] shadow-[0_0_30px_rgba(139,92,246,0.5)]">
              <SettingsIcon className="text-white" size={24} />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">Settings</h1>
              <p className="text-sm text-slate-400">
                Configure LLM-Guard protection, alerts and access controls.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#22D3EE]/30 bg-[#22D3EE]/10 px-3 py-1 text-[#22D3EE]">
              <Cpu size={12} /> {enabledDetectors}/5 detectors active
            </span>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 ${
                isDirty
                  ? "border-amber-400/30 bg-amber-400/10 text-amber-300"
                  : "border-white/10 bg-white/5 text-slate-400"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${isDirty ? "animate-pulse bg-amber-300" : "bg-emerald-400"}`}
              />
              {isDirty ? "Unsaved changes" : "All changes saved"}
            </span>
          </div>
        </motion.header>

        <motion.div
          variants={container}
          initial="hidden"
          animate="show"
          className="grid grid-cols-1 gap-5 lg:grid-cols-2"
        >
          {/* General */}
          <SectionCard
            icon={Shield}
            title="General Settings"
            subtitle="Core protection for your LLM traffic"
          >
            {GENERAL_ITEMS.map(({ key, icon, title, desc }) => (
              <Row
                key={key}
                icon={icon}
                title={title}
                desc={desc}
                checked={settings.general[key]}
                onChange={(v) => setGeneral(key, v)}
              />
            ))}
          </SectionCard>

          {/* Notifications */}
          <SectionCard
            icon={Bell}
            title="Notification Preferences"
            subtitle="Choose how you want to be alerted"
            accent="cyan"
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {NOTIFICATION_ITEMS.map(({ key, icon, title, desc }) => (
                <Row
                  key={key}
                  icon={icon}
                  title={title}
                  desc={desc}
                  checked={settings.notifications[key]}
                  onChange={(v) => setNotification(key, v)}
                />
              ))}
            </div>
          </SectionCard>

          {/* AI Detection (full width) */}
          <div className="lg:col-span-2">
            <SectionCard
              icon={Cpu}
              title="AI Detection"
              subtitle="Enable detectors and tune their sensitivity"
              accent="cyan"
            >
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                {DETECTION_ITEMS.map(({ key, icon, title, desc }) => {
                  const d = settings.detection[key];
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
                          <p className="mb-1.5 text-[11px] uppercase tracking-wider text-slate-500">
                            Sensitivity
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
          </div>

          {/* Security & Access (full width) */}
          <div className="lg:col-span-2">
            <SectionCard
              icon={Lock}
              title="Security & Access"
              subtitle="Authentication, sessions and password rules"
            >
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                {/* MFA */}
                <Row
                  icon={UserCheck}
                  title="Multi-Factor Authentication"
                  desc="Require a second factor at sign-in."
                  checked={settings.security.mfaEnabled}
                  onChange={(v) => setSecurity({ mfaEnabled: v })}
                >
                  {settings.security.mfaEnabled && (
                    <div>
                      <p className="mb-1.5 text-[11px] uppercase tracking-wider text-slate-500">Method</p>
                      <Segmented
                        name="mfa-method"
                        options={MFA_METHODS}
                        value={settings.security.mfaMethod}
                        onChange={(v) => setSecurity({ mfaMethod: v })}
                      />
                    </div>
                  )}
                </Row>

                {/* Session timeout */}
                <Row
                  icon={Timer}
                  title="Session Timeout"
                  desc="Sign out inactive users automatically."
                  active
                >
                  <Segmented
                    name="timeout"
                    options={TIMEOUTS}
                    value={settings.security.sessionTimeout}
                    onChange={(v) => setSecurity({ sessionTimeout: v })}
                    format={(m) => (m >= 60 ? `${m / 60}h` : `${m}m`)}
                  />
                </Row>

                {/* Password policy */}
                <Row
                  icon={KeyRound}
                  title="Password Policy"
                  desc={`Minimum ${pw.minLength} characters required.`}
                  active
                >
                  <div className="space-y-3">
                    <div>
                      <div className="mb-1 flex justify-between text-[11px] uppercase tracking-wider text-slate-500">
                        <span>Min length</span>
                        <span className="font-mono text-[#22D3EE]">{pw.minLength}</span>
                      </div>
                      <input
                        type="range"
                        min={8}
                        max={32}
                        value={pw.minLength}
                        onChange={(e) => setPassword({ minLength: Number(e.target.value) })}
                        aria-label="Minimum password length"
                        className="h-1.5 w-full cursor-pointer appearance-none rounded-full bg-white/10 accent-[#8B5CF6]"
                      />
                    </div>

                    {[
                      ["requireUppercase", "Require uppercase"],
                      ["requireNumbers", "Require numbers"],
                      ["requireSymbols", "Require symbols"],
                    ].map(([k, label]) => (
                      <div key={k} className="flex items-center justify-between">
                        <span className="text-xs text-slate-300">{label}</span>
                        <Toggle checked={pw[k]} onChange={(v) => setPassword({ [k]: v })} label={label} />
                      </div>
                    ))}

                    <div>
                      <p className="mb-1.5 text-[11px] uppercase tracking-wider text-slate-500">
                        Password expiry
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
          </div>
        </motion.div>
      </div>

      {/* Sticky action bar */}
      <motion.div
        initial={{ y: 80, opacity: 0 }}
        animate={{ y: 0, opacity: 1 }}
        transition={{ delay: 0.4, type: "spring", stiffness: 260, damping: 26 }}
        className="fixed inset-x-0 bottom-0 z-40 border-t border-white/10 bg-[#07070d]/85 backdrop-blur-xl"
      >
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
          <p className="hidden text-sm text-slate-400 sm:block">
            {isDirty ? "You have unsaved changes." : "Everything is up to date."}
          </p>
          <div className="flex w-full gap-3 sm:w-auto">
            <motion.button
              type="button"
              whileTap={{ scale: 0.96 }}
              onClick={handleReset}
              className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl border border-white/10 bg-white/5 px-5 py-2.5 text-sm font-medium text-slate-200 transition hover:border-[#22D3EE]/40 hover:bg-white/10 sm:flex-none"
            >
              <RotateCcw size={16} /> Reset
            </motion.button>
            <motion.button
              type="button"
              whileHover={{ scale: isDirty ? 1.03 : 1 }}
              whileTap={{ scale: 0.96 }}
              onClick={handleSave}
              disabled={saving || !isDirty}
              className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] px-6 py-2.5 text-sm font-semibold text-white shadow-[0_0_24px_rgba(139,92,246,0.45)] transition disabled:cursor-not-allowed disabled:opacity-40 disabled:shadow-none sm:flex-none"
            >
              {saving ? (
                <>
                  <motion.span
                    animate={{ rotate: 360 }}
                    transition={{ repeat: Infinity, duration: 0.8, ease: "linear" }}
                    className="inline-block h-4 w-4 rounded-full border-2 border-white/30 border-t-white"
                  />
                  Saving…
                </>
              ) : (
                <>
                  <Save size={16} /> Save Changes
                </>
              )}
            </motion.button>
          </div>
        </div>
      </motion.div>
    </div>
  );
}
