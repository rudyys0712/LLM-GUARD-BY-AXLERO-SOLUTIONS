import { useEffect, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  LayoutDashboard,
  ShieldAlert,
  ScrollText,
  Users,
  Settings2,
  ShieldCheck,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Menu,
  X,
} from "lucide-react";

/**
 * Navigation configuration (static structure, not data).
 * Exported so App/Topbar can resolve an id -> label for titles & breadcrumbs.
 */
export const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "blocked-prompts", label: "Blocked Prompts", icon: ShieldAlert },
  { id: "siem-logs", label: "SIEM Logs", icon: ScrollText },
  { id: "rbac", label: "RBAC Management", icon: Users },
  { id: "firewall-settings", label: "Firewall Settings", icon: Settings2 },
];

const getInitials = (name = "") =>
  name
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join("") || "U";

function NavButton({ item, active, collapsed, onSelect }) {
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
          "group relative flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium",
          "outline-none transition-all duration-200",
          "focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60",
          collapsed ? "lg:justify-center lg:px-0" : "",
          active
            ? "bg-[#8B5CF6]/10 text-[#F8FAFC] shadow-[0_0_24px_-6px_rgba(139,92,246,0.55)]"
            : "text-[#94A3B8] hover:bg-white/[0.04] hover:text-[#F8FAFC]",
        ].join(" ")}
      >
        {active && (
          <motion.span
            layoutId="sidebar-active-indicator"
            className="absolute inset-y-1.5 left-0 w-[3px] rounded-full bg-gradient-to-b from-[#8B5CF6] to-[#22D3EE]"
            transition={{ type: "spring", stiffness: 380, damping: 32 }}
          />
        )}
        <Icon
          size={19}
          strokeWidth={1.9}
          aria-hidden="true"
          className={[
            "shrink-0 transition-all duration-200",
            active
              ? "text-[#22D3EE] drop-shadow-[0_0_6px_rgba(34,211,238,0.55)]"
              : "group-hover:scale-110 group-hover:text-[#22D3EE]",
          ].join(" ")}
        />
        <span
          className={[
            "truncate transition-transform duration-200 group-hover:translate-x-0.5",
            collapsed ? "lg:hidden" : "",
          ].join(" ")}
        >
          {item.label}
        </span>
      </button>
    </li>
  );
}

/**
 * Sidebar
 *
 * Props:
 * - activeItem?: string                    id of the active nav item (default "overview")
 * - onNavigate?: (id: string) => void      called when a nav item is clicked
 * - items?: Array<{id,label,icon}>         override navigation items (default NAV_ITEMS)
 * - user?: { name?: string, avatarUrl?: string }
 * - role?: string                          role label (default "Security Admin")
 * - onLogout?: () => void
 * - collapsed?: boolean                    controlled collapsed state (optional)
 * - onCollapsedChange?: (bool) => void
 * - mobileOpen?: boolean                   controlled mobile drawer state (optional)
 * - onMobileOpenChange?: (bool) => void
 *   If `mobileOpen` is omitted the sidebar renders its own hamburger button.
 */
export default function Sidebar({
  activeItem = "overview",
  onNavigate,
  items = NAV_ITEMS,
  user,
  role = "Security Admin",
  onLogout,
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

  // Close mobile drawer with Escape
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

  const displayName = user?.name || "User";

  return (
    <>
      {/* Mobile hamburger (only when not controlled by the parent) */}
      {ownsHamburger && (
        <button
          type="button"
          onClick={() => setMobileOpen(true)}
          aria-label="Open navigation menu"
          aria-expanded={mobileOpen}
          className="fixed left-3 top-3 z-40 flex h-10 w-10 items-center justify-center rounded-lg border border-[rgba(148,163,184,0.15)] bg-[#111827] text-[#F8FAFC] transition-colors hover:border-[#8B5CF6]/50 hover:text-[#22D3EE] focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60 lg:hidden"
        >
          <Menu size={20} aria-hidden="true" />
        </button>
      )}

      {/* Mobile overlay */}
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
            className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm lg:hidden"
          />
        )}
      </AnimatePresence>

      <aside
        aria-label="Primary sidebar"
        className={[
          "fixed inset-y-0 left-0 z-50 flex w-64 flex-col",
          "border-r border-[rgba(148,163,184,0.15)] bg-[#0B0F1A] text-[#F8FAFC]",
          "transition-all duration-300 ease-out",
          "lg:sticky lg:top-0 lg:z-30 lg:h-screen lg:shrink-0 lg:translate-x-0",
          collapsed ? "lg:w-[76px]" : "lg:w-64",
          mobileOpen ? "translate-x-0" : "-translate-x-full",
        ].join(" ")}
      >
        {/* Brand */}
        <div
          className={[
            "flex h-16 shrink-0 items-center gap-3 border-b border-[rgba(148,163,184,0.15)] px-5",
            collapsed ? "lg:justify-center lg:px-0" : "",
          ].join(" ")}
        >
          <div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 shadow-[0_0_18px_-4px_rgba(139,92,246,0.6)]">
            <ShieldCheck size={20} className="text-[#22D3EE]" aria-hidden="true" />
          </div>
          <div className={["min-w-0 flex-1", collapsed ? "lg:hidden" : ""].join(" ")}>
            <p className="truncate text-[15px] font-semibold leading-tight tracking-tight">
              LLM-Guard
            </p>
            <p className="truncate text-[11px] uppercase tracking-wider text-[#94A3B8]">
              Prompt Firewall
            </p>
          </div>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation menu"
            className="rounded-md p-1.5 text-[#94A3B8] transition-colors hover:bg-white/5 hover:text-[#F8FAFC] focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60 lg:hidden"
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        {/* Navigation */}
        <nav aria-label="Main navigation" className="flex-1 overflow-y-auto px-3 py-5">
          <p
            className={[
              "mb-2 px-3 text-[11px] font-medium uppercase tracking-wider text-[#94A3B8]/70",
              collapsed ? "lg:hidden" : "",
            ].join(" ")}
          >
            Security Console
          </p>
          <ul className="space-y-1">
            {items.map((item) => (
              <NavButton
                key={item.id}
                item={item}
                active={item.id === activeItem}
                collapsed={collapsed}
                onSelect={handleSelect}
              />
            ))}
          </ul>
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
              "flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm text-[#94A3B8]",
              "transition-colors hover:bg-white/[0.04] hover:text-[#F8FAFC]",
              "focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60",
              collapsed ? "justify-center px-0" : "",
            ].join(" ")}
          >
            {collapsed ? (
              <PanelLeftOpen size={18} aria-hidden="true" />
            ) : (
              <>
                <PanelLeftClose size={18} aria-hidden="true" />
                <span>Collapse</span>
              </>
            )}
          </button>
        </div>

        {/* Profile + logout */}
        <div className="border-t border-[rgba(148,163,184,0.15)] p-3">
          <div
            className={[
              "flex items-center gap-3 rounded-lg bg-[#111827] p-2.5",
              collapsed ? "lg:flex-col lg:bg-transparent lg:p-0" : "",
            ].join(" ")}
          >
            {user?.avatarUrl ? (
              <img
                src={user.avatarUrl}
                alt={`${displayName} avatar`}
                className="h-9 w-9 shrink-0 rounded-full border border-[rgba(148,163,184,0.15)] object-cover"
              />
            ) : (
              <div
                aria-hidden="true"
                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 text-xs font-semibold text-[#F8FAFC]"
              >
                {getInitials(displayName)}
              </div>
            )}

            <div className={["min-w-0 flex-1", collapsed ? "lg:hidden" : ""].join(" ")}>
              <p className="truncate text-sm font-medium">{displayName}</p>
              <p className="truncate text-xs text-[#22D3EE]">{role}</p>
            </div>

            <button
              type="button"
              onClick={onLogout}
              aria-label="Log out"
              title="Log out"
              className="rounded-md p-2 text-[#94A3B8] transition-all duration-200 hover:bg-red-500/10 hover:text-red-400 focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60"
            >
              <LogOut size={17} aria-hidden="true" />
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
