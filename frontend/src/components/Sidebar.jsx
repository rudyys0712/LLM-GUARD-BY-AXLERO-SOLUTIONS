import { useEffect, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  LayoutDashboard,
  ShieldAlert,
  ScrollText,
  Users,
  Settings2,
  ShieldCheck,
  KeyRound,
  PanelLeftClose,
  PanelLeftOpen,
  Menu,
  X,
  Activity,
} from "lucide-react";

export const NAV_ITEMS = [
  { id: "overview", label: "Command Center", icon: LayoutDashboard, badgeKey: null },
  { id: "blocked-prompts", label: "Blocked Prompts", icon: ShieldAlert, badgeKey: "blocked" },
  { id: "siem-logs", label: "SIEM Logs", icon: ScrollText, badgeKey: "siem" },
  { id: "rbac", label: "RBAC Management", icon: Users, badgeKey: null },
  { id: "firewall-settings", label: "Firewall Settings", icon: Settings2, badgeKey: null },
];

const getInitials = (name = "") =>
  name
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join("") || "AS";

function NavButton({ item, active, collapsed, badgeCount, onSelect }) {
  const Icon = item.icon;

  return (
    <li>
      <button
        type="button"
        onClick={() => onSelect(item.id)}
        aria-current={active ? "page" : undefined}
        aria-label={item.label}
        title={collapsed ? item.label : undefined}
        className={[
          "group relative flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium",
          "transition-all duration-200 focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60",
          collapsed ? "lg:justify-center lg:px-0" : "",
          active
            ? "bg-gradient-to-r from-[#8B5CF6]/18 via-[#8B5CF6]/10 to-[#22D3EE]/8 text-[#F8FAFC] shadow-[0_0_28px_-8px_rgba(139,92,246,0.65)] ring-1 ring-[#8B5CF6]/30"
            : "text-[#94A3B8] hover:bg-white/[0.04] hover:text-[#F8FAFC]",
        ].join(" ")}
      >
        {active && (
          <motion.span
            layoutId="sidebar-active-indicator"
            className="absolute inset-y-1.5 left-0 w-[3px] rounded-full bg-gradient-to-b from-[#22D3EE] via-[#8B5CF6] to-[#3B82F6] shadow-[0_0_12px_rgba(34,211,238,0.85)]"
            transition={{ type: "spring", stiffness: 380, damping: 32 }}
          />
        )}

        <span
          className={[
            "flex h-8 w-8 shrink-0 items-center justify-center rounded-lg transition-all duration-200",
            active
              ? "bg-[#22D3EE]/12 text-[#22D3EE] shadow-[0_0_14px_rgba(34,211,238,0.35)]"
              : "text-[#94A3B8] group-hover:scale-105 group-hover:bg-white/[0.04] group-hover:text-[#22D3EE]",
          ].join(" ")}
        >
          <Icon size={18} strokeWidth={1.9} aria-hidden="true" />
        </span>

        <span
          className={[
            "min-w-0 flex-1 truncate text-left transition-transform duration-200 group-hover:translate-x-0.5",
            collapsed ? "lg:hidden" : "",
          ].join(" ")}
        >
          {item.label}
        </span>

        {!collapsed && typeof badgeCount === "number" && badgeCount > 0 && (
          <span
            className={[
              "rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold tabular-nums",
              active
                ? "border-[#22D3EE]/35 bg-[#22D3EE]/15 text-[#67E8F9]"
                : "border-white/10 bg-white/5 text-[#94A3B8] group-hover:border-[#8B5CF6]/30 group-hover:text-[#C4B5FD]",
            ].join(" ")}
          >
            {badgeCount}
          </span>
        )}
      </button>
    </li>
  );
}

export default function Sidebar({
  activeItem = "overview",
  onNavigate,
  items = NAV_ITEMS,
  user = { name: "Aarav Sharma" },
  role = "Security Admin",
  firewallActive = true,
  apiKeyConfigured = false,
  badges = {},
  onOpenAuthModal,
  collapsed: collapsedProp,
  onCollapsedChange,
  mobileOpen: mobileOpenProp,
  onMobileOpenChange,
}) {
  const [collapsedState, setCollapsedState] = useState(false);
  const [mobileOpenState, setMobileOpenState] = useState(false);

  const collapsed = collapsedProp ?? collapsedState;
  const mobileOpen = mobileOpenProp ?? mobileOpenState;
  const ownsHamburger = mobileOpenProp === undefined;

  const setCollapsed = (value) => {
    if (collapsedProp === undefined) setCollapsedState(value);
    onCollapsedChange?.(value);
  };

  const setMobileOpen = (value) => {
    if (mobileOpenProp === undefined) setMobileOpenState(value);
    onMobileOpenChange?.(value);
  };

  useEffect(() => {
    if (!mobileOpen) return undefined;
    const onKey = (e) => e.key === "Escape" && setMobileOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mobileOpen]);

  const handleSelect = (id) => {
    onNavigate?.(id);
    setMobileOpen(false);
  };

  const displayName = user?.name || "Aarav Sharma";

  return (
    <>
      {ownsHamburger && (
        <button
          type="button"
          onClick={() => setMobileOpen(true)}
          aria-label="Open navigation menu"
          aria-expanded={mobileOpen}
          className="cyber-glass fixed left-3 top-3 z-40 flex h-10 w-10 items-center justify-center rounded-xl text-[#F8FAFC] transition hover:border-[#22D3EE]/50 hover:text-[#22D3EE] lg:hidden"
        >
          <Menu size={19} aria-hidden="true" />
        </button>
      )}

      <AnimatePresence>
        {mobileOpen && (
          <motion.div
            key="sidebar-overlay"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
            className="fixed inset-0 z-40 bg-[#020409]/70 backdrop-blur-sm lg:hidden"
          />
        )}
      </AnimatePresence>

      <aside
        aria-label="Primary sidebar"
        className={[
          "fixed inset-y-0 left-0 z-50 flex w-64 flex-col",
          "border-r border-white/[0.08] bg-[#060A15]/90 text-[#F8FAFC] backdrop-blur-2xl",
          "shadow-[12px_0_48px_rgba(0,0,0,0.65)] transition-all duration-300 ease-out",
          "lg:sticky lg:top-0 lg:z-30 lg:h-screen lg:shrink-0 lg:translate-x-0",
          collapsed ? "lg:w-[78px]" : "lg:w-64",
          mobileOpen ? "translate-x-0" : "-translate-x-full",
        ].join(" ")}
      >
        {/* Subtle neon edge hairline */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 right-0 w-px bg-gradient-to-b from-[#8B5CF6]/40 via-[#22D3EE]/20 to-transparent"
        />

        {/* Brand */}
        <div
          className={[
            "flex h-16 shrink-0 items-center gap-3 border-b border-white/[0.07] px-4",
            collapsed ? "lg:justify-center lg:px-0" : "",
          ].join(" ")}
        >
          <div className="relative flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#8B5CF6]/45 bg-gradient-to-br from-[#8B5CF6]/25 via-[#3B82F6]/15 to-[#22D3EE]/20 shadow-[0_0_24px_-4px_rgba(139,92,246,0.7)]">
            <ShieldCheck size={20} className="text-[#22D3EE]" aria-hidden="true" />
            <span
              aria-hidden="true"
              className={`absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full border-2 border-[#060A15] ${
                firewallActive ? "bg-emerald-400" : "bg-rose-400"
              }`}
            />
          </div>

          <div className={["min-w-0 flex-1", collapsed ? "lg:hidden" : ""].join(" ")}>
            <div className="flex items-center gap-2">
              <p className="truncate text-[15px] font-bold tracking-tight text-white">
                LLM-Guard
              </p>
              <span className="rounded border border-[#22D3EE]/30 bg-[#22D3EE]/10 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-widest text-[#22D3EE]">
                v2.4
              </span>
            </div>
            <p className="truncate text-[10px] font-medium uppercase tracking-[0.18em] text-[#94A3B8]">
              AI Prompt Firewall
            </p>
          </div>

          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation menu"
            className="rounded-lg p-1.5 text-[#94A3B8] transition hover:bg-white/5 hover:text-white lg:hidden"
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        {/* Navigation */}
        <nav aria-label="Main navigation" className="flex-1 overflow-y-auto px-3 py-5">
          <div
            className={[
              "mb-3 flex items-center justify-between px-3",
              collapsed ? "lg:hidden" : "",
            ].join(" ")}
          >
            <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-[#64748B]">
              Defense Modules
            </p>
            <Activity size={12} className="text-[#22D3EE]/70" aria-hidden="true" />
          </div>

          <ul className="space-y-1.5">
            {items.map((item) => (
              <NavButton
                key={item.id}
                item={item}
                active={item.id === activeItem}
                collapsed={collapsed}
                badgeCount={item.badgeKey ? badges[item.badgeKey] : undefined}
                onSelect={handleSelect}
              />
            ))}
          </ul>

          {/* Engine Telemetry Mini-Card */}
          {!collapsed && (
            <div className="mt-6 rounded-xl border border-white/[0.07] bg-white/[0.025] p-3.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-[#94A3B8]">Firewall Shield</span>
                <span
                  className={`font-mono text-[11px] font-semibold ${
                    firewallActive ? "text-emerald-400" : "text-rose-400"
                  }`}
                >
                  {firewallActive ? "ARMED" : "STANDBY"}
                </span>
              </div>
              <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-white/5">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    firewallActive
                      ? "w-full bg-gradient-to-r from-[#8B5CF6] via-[#3B82F6] to-[#22D3EE]"
                      : "w-1/4 bg-rose-500/70"
                  }`}
                />
              </div>
              <button
                type="button"
                onClick={onOpenAuthModal}
                className="mt-3 flex w-full items-center justify-between rounded-lg border border-white/10 bg-[#05070E]/60 px-2.5 py-1.5 text-[11px] text-[#94A3B8] transition hover:border-[#22D3EE]/40 hover:text-[#F8FAFC]"
              >
                <span className="flex items-center gap-1.5">
                  <KeyRound size={12} className="text-[#22D3EE]" aria-hidden="true" />
                  X-API-Key
                </span>
                <span
                  className={`font-mono text-[10px] font-semibold ${
                    apiKeyConfigured ? "text-[#22D3EE]" : "text-amber-300"
                  }`}
                >
                  {apiKeyConfigured ? "CONFIGURED" : "SET KEY"}
                </span>
              </button>
            </div>
          )}
        </nav>

        {/* Collapse toggle (desktop only) */}
        <div className="hidden px-3 pb-2 lg:block">
          <button
            type="button"
            onClick={() => setCollapsed(!collapsed)}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-pressed={collapsed}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className={[
              "flex w-full items-center gap-3 rounded-xl px-3 py-2 text-xs font-medium text-[#94A3B8]",
              "transition-colors hover:bg-white/[0.04] hover:text-[#F8FAFC]",
              collapsed ? "justify-center px-0" : "",
            ].join(" ")}
          >
            {collapsed ? (
              <PanelLeftOpen size={17} aria-hidden="true" />
            ) : (
              <>
                <PanelLeftClose size={17} aria-hidden="true" />
                <span>Collapse Rail</span>
              </>
            )}
          </button>
        </div>

        {/* Operator profile */}
        <div className="border-t border-white/[0.07] p-3">
          <button
            type="button"
            onClick={onOpenAuthModal}
            className={[
              "flex w-full items-center gap-3 rounded-xl border border-white/[0.06] bg-white/[0.03] p-2.5 text-left transition hover:border-[#8B5CF6]/40 hover:bg-white/[0.05]",
              collapsed ? "lg:justify-center lg:border-0 lg:bg-transparent lg:p-0" : "",
            ].join(" ")}
          >
            <div
              aria-hidden="true"
              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#8B5CF6]/45 bg-gradient-to-br from-[#8B5CF6]/25 to-[#22D3EE]/20 text-xs font-bold text-[#F8FAFC] shadow-[0_0_16px_-4px_rgba(139,92,246,0.6)]"
            >
              {getInitials(displayName)}
            </div>

            <div className={["min-w-0 flex-1", collapsed ? "lg:hidden" : ""].join(" ")}>
              <p className="truncate text-sm font-semibold text-[#F8FAFC]">{displayName}</p>
              <p className="truncate font-mono text-[11px] text-[#22D3EE]">{role}</p>
            </div>
          </button>
        </div>
      </aside>
    </>
  );
}
