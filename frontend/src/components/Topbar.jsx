import { useState, useRef, useEffect, useMemo } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Search,
  Bell,
  ChevronRight,
  ShieldCheck,
  ShieldAlert,
  X,
  KeyRound,
  Check,
  Terminal,
  ArrowUpRight,
} from "lucide-react";
import { useCommandCenter } from "../context/CommandCenterContext";
import { formatShortTimestamp } from "./CyberUI";

const getInitials = (name = "") =>
  name
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join("") || "AS";

export default function Topbar({
  title = "Command Center",
  breadcrumbs = ["LLM-Guard"],
  user = { name: "Aarav Sharma" },
  onOpenAuthModal,
}) {
  const {
    globalSearch,
    setGlobalSearch,
    firewallActive,
    toggleFirewallActive,
    blockedPrompts,
    siemLogs,
    alerts,
    unreadCount,
    markAllAlertsRead,
    navigateToPrompt,
    navigateToLog,
    apiKey,
  } = useCommandCenter();

  const [mobileSearchOpen, setMobileSearchOpen] = useState(false);
  const [searchFocused, setSearchFocused] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);

  const searchWrapRef = useRef(null);
  const searchInputRef = useRef(null);
  const notifRef = useRef(null);

  // Ctrl+K / Cmd+K shortcut to focus global command search
  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.key === "Escape") {
        setSearchFocused(false);
        setNotifOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Close popovers on outside click
  useEffect(() => {
    const onDown = (e) => {
      if (searchWrapRef.current && !searchWrapRef.current.contains(e.target)) {
        setSearchFocused(false);
      }
      if (notifRef.current && !notifRef.current.contains(e.target)) {
        setNotifOpen(false);
      }
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, []);

  const searchResults = useMemo(() => {
    const q = globalSearch.trim().toLowerCase();
    if (!q) return [];
    const promptHits = blockedPrompts
      .filter((p) =>
        [p.id, p.user, p.threat, p.preview].some((v) => v.toLowerCase().includes(q))
      )
      .slice(0, 3)
      .map((p) => ({
        kind: "Blocked Prompt",
        id: p.id,
        title: `${p.id} · ${p.threat}`,
        subtitle: `${p.user} — ${p.preview}`,
        onSelect: () => {
          navigateToPrompt(p.id);
          setSearchFocused(false);
        },
      }));

    const logHits = siemLogs
      .filter((l) =>
        [l.id, l.source, l.type, l.description].some((v) => v.toLowerCase().includes(q))
      )
      .slice(0, 3)
      .map((l) => ({
        kind: "SIEM Event",
        id: l.id,
        title: `${l.id} · ${l.type}`,
        subtitle: `${l.source} — ${l.description}`,
        onSelect: () => {
          navigateToLog(l.id);
          setSearchFocused(false);
        },
      }));

    return [...promptHits, ...logHits];
  }, [globalSearch, blockedPrompts, siemLogs, navigateToPrompt, navigateToLog]);

  const trail = [...breadcrumbs, title];
  const displayName = user?.name || "Aarav Sharma";
  const hasUnread = unreadCount > 0;

  return (
    <header className="sticky top-0 z-20 border-b border-white/[0.08] bg-[#060A15]/75 backdrop-blur-xl">
      <div className="flex h-16 items-center gap-3 pl-16 pr-3 sm:pr-5 md:gap-4 lg:pl-6 lg:pr-7">
        {/* Breadcrumb + Title */}
        <div className="min-w-0 flex-1 lg:flex-none">
          <nav aria-label="Breadcrumb" className="hidden sm:block">
            <ol className="flex items-center gap-1 font-mono text-[11px] text-[#64748B]">
              {trail.map((crumb, i) => {
                const isLast = i === trail.length - 1;
                return (
                  <li key={`${crumb}-${i}`} className="flex items-center gap-1">
                    {i > 0 && <ChevronRight size={11} aria-hidden="true" />}
                    <span
                      aria-current={isLast ? "page" : undefined}
                      className={isLast ? "text-[#22D3EE]" : "text-[#94A3B8]"}
                    >
                      {crumb}
                    </span>
                  </li>
                );
              })}
            </ol>
          </nav>
          <h1 className="truncate text-base font-bold tracking-tight text-[#F8FAFC] sm:text-lg">
            {title}
          </h1>
        </div>

        {/* Desktop Command Search */}
        <div ref={searchWrapRef} className="relative mx-auto hidden min-w-0 flex-1 max-w-xs md:block xl:max-w-md">
          <div className="relative">
            <Search
              size={15}
              aria-hidden="true"
              className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-[#64748B]"
            />
            <input
              ref={searchInputRef}
              type="search"
              value={globalSearch}
              onFocus={() => setSearchFocused(true)}
              onChange={(e) => {
                setGlobalSearch(e.target.value);
                setSearchFocused(true);
              }}
              placeholder="Search threat IDs, users, SIEM events…"
              aria-label="Global command search"
              className="h-10 w-full rounded-xl border border-white/10 bg-[#0B1120]/85 pl-10 pr-16 text-sm text-[#F8FAFC] placeholder-[#64748B] outline-none transition-all hover:border-white/20 focus:border-[#22D3EE]/60 focus:shadow-[0_0_0_3px_rgba(34,211,238,0.12)]"
            />
            <kbd className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md border border-white/10 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
              Ctrl K
            </kbd>
          </div>

          <AnimatePresence>
            {searchFocused && globalSearch.trim().length > 0 && (
              <motion.div
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: 6 }}
                transition={{ duration: 0.15 }}
                className="cyber-glass absolute left-0 right-0 top-12 z-40 overflow-hidden rounded-2xl border border-[#8B5CF6]/30 shadow-2xl"
              >
                <div className="flex items-center justify-between border-b border-white/10 px-4 py-2 text-[11px] font-medium text-[#94A3B8]">
                  <span className="flex items-center gap-1.5">
                    <Terminal size={12} className="text-[#22D3EE]" /> Quick Telemetry Jump
                  </span>
                  <span className="font-mono">{searchResults.length} hits</span>
                </div>
                {searchResults.length === 0 ? (
                  <p className="px-4 py-6 text-center text-xs text-[#94A3B8]">
                    No prompts or SIEM events matched "{globalSearch}".
                  </p>
                ) : (
                  <ul className="max-h-72 divide-y divide-white/5 overflow-y-auto">
                    {searchResults.map((hit) => (
                      <li key={`${hit.kind}-${hit.id}`}>
                        <button
                          type="button"
                          onClick={hit.onSelect}
                          className="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition hover:bg-[#8B5CF6]/10"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="rounded border border-[#22D3EE]/30 bg-[#22D3EE]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#22D3EE]">
                                {hit.kind}
                              </span>
                              <span className="truncate text-xs font-semibold text-[#F8FAFC]">
                                {hit.title}
                              </span>
                            </div>
                            <p className="mt-0.5 truncate text-xs text-[#94A3B8]">
                              {hit.subtitle}
                            </p>
                          </div>
                          <ArrowUpRight size={14} className="shrink-0 text-[#94A3B8]" />
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Right Controls */}
        <div className="ml-auto flex items-center gap-2 sm:gap-2.5">
          {/* Mobile Search Trigger */}
          <button
            type="button"
            onClick={() => setMobileSearchOpen((v) => !v)}
            aria-label={mobileSearchOpen ? "Close search" : "Open search"}
            className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/10 bg-[#0B1120]/80 text-[#94A3B8] transition hover:border-[#22D3EE]/40 hover:text-[#22D3EE] md:hidden"
          >
            {mobileSearchOpen ? <X size={17} /> : <Search size={17} />}
          </button>

          {/* Interactive Firewall Status Pill */}
          <button
            type="button"
            onClick={toggleFirewallActive}
            title="Click to toggle firewall protection state"
            aria-label={firewallActive ? "Firewall Active (click to pause)" : "Firewall Paused (click to arm)"}
            className={[
              "flex h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-xl border px-3 text-xs font-semibold transition-all",
              firewallActive
                ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300 shadow-[0_0_20px_-6px_rgba(52,211,153,0.55)] hover:bg-emerald-400/15"
                : "border-rose-500/35 bg-rose-500/10 text-rose-300 hover:bg-rose-500/15",
            ].join(" ")}
          >
            <span className="relative flex h-2 w-2" aria-hidden="true">
              {firewallActive && (
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
              )}
              <span
                className={`relative inline-flex h-2 w-2 rounded-full ${
                  firewallActive ? "bg-emerald-400" : "bg-rose-400"
                }`}
              />
            </span>
            {firewallActive ? (
              <ShieldCheck size={15} aria-hidden="true" className="hidden sm:block" />
            ) : (
              <ShieldAlert size={15} aria-hidden="true" className="hidden sm:block" />
            )}
            <span className="hidden sm:inline">
              {firewallActive ? "Firewall Armed" : "Firewall Paused"}
            </span>
          </button>

          {/* X-API-Key Indicator Button */}
          <button
            type="button"
            onClick={onOpenAuthModal}
            aria-label="Configure X-API-Key"
            className={[
              "hidden h-10 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border px-3 font-mono text-xs transition sm:inline-flex",
              apiKey
                ? "border-[#22D3EE]/35 bg-[#22D3EE]/10 text-[#67E8F9] hover:bg-[#22D3EE]/15"
                : "border-white/10 bg-[#0B1120]/80 text-[#94A3B8] hover:border-[#8B5CF6]/40 hover:text-[#F8FAFC]",
            ].join(" ")}
          >
            <KeyRound size={14} aria-hidden="true" />
            <span className="hidden xl:inline">{apiKey ? "API Key Active" : "X-API-Key"}</span>
          </button>

          {/* Notifications Popover */}
          <div ref={notifRef} className="relative">
            <motion.button
              type="button"
              whileTap={{ scale: 0.94 }}
              onClick={() => setNotifOpen((v) => !v)}
              aria-label={hasUnread ? `Threat notifications, ${unreadCount} unread` : "Threat notifications"}
              aria-expanded={notifOpen}
              className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-white/10 bg-[#0B1120]/80 text-[#94A3B8] transition hover:border-[#8B5CF6]/50 hover:text-white"
            >
              <Bell size={17} aria-hidden="true" />
              {hasUnread && (
                <span
                  aria-hidden="true"
                  className="absolute right-2 top-2 h-2.5 w-2.5 rounded-full border-2 border-[#0B1120] bg-[#8B5CF6] shadow-[0_0_10px_rgba(139,92,246,0.95)]"
                />
              )}
            </motion.button>

            <AnimatePresence>
              {notifOpen && (
                <motion.div
                  initial={{ opacity: 0, y: 8, scale: 0.97 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  exit={{ opacity: 0, y: 8, scale: 0.97 }}
                  transition={{ duration: 0.16 }}
                  className="cyber-glass absolute right-0 top-12 z-40 w-80 overflow-hidden rounded-2xl border border-[#8B5CF6]/30 shadow-2xl sm:w-96"
                >
                  <div className="flex items-center justify-between border-b border-white/10 px-4 py-3">
                    <div>
                      <p className="text-sm font-semibold text-white">Threat Alerts</p>
                      <p className="text-[11px] text-[#94A3B8]">
                        {unreadCount} unread high-priority signals
                      </p>
                    </div>
                    {hasUnread && (
                      <button
                        type="button"
                        onClick={markAllAlertsRead}
                        className="inline-flex items-center gap-1 rounded-lg border border-[#22D3EE]/30 bg-[#22D3EE]/10 px-2.5 py-1 text-[11px] font-medium text-[#22D3EE] transition hover:bg-[#22D3EE]/20"
                      >
                        <Check size={12} /> Mark read
                      </button>
                    )}
                  </div>
                  <ul className="max-h-80 divide-y divide-white/5 overflow-y-auto">
                    {alerts.map((a) => (
                      <li key={a.id}>
                        <button
                          type="button"
                          onClick={() => {
                            navigateToLog(a.id);
                            setNotifOpen(false);
                          }}
                          className="flex w-full items-start gap-3 px-4 py-3 text-left transition hover:bg-white/[0.04]"
                        >
                          <span
                            className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${
                              a.read ? "bg-[#64748B]" : "bg-[#22D3EE] shadow-[0_0_8px_#22D3EE]"
                            }`}
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate text-xs font-semibold text-[#F8FAFC]">
                                {a.title}
                              </span>
                              <span className="shrink-0 font-mono text-[10px] text-[#64748B]">
                                {formatShortTimestamp(a.timestamp)}
                              </span>
                            </div>
                            <p className="mt-0.5 line-clamp-2 text-xs text-[#94A3B8]">
                              {a.detail}
                            </p>
                          </div>
                        </button>
                      </li>
                    ))}
                  </ul>
                </motion.div>
              )}
            </AnimatePresence>
          </div>

          {/* Operator Avatar */}
          <button
            type="button"
            onClick={onOpenAuthModal}
            aria-label={`Operator settings for ${displayName}`}
            className="flex h-10 items-center gap-2 rounded-xl border border-white/10 bg-[#0B1120]/80 pl-1.5 pr-1.5 transition hover:border-[#8B5CF6]/45 lg:pr-3"
          >
            <span
              aria-hidden="true"
              className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-[#8B5CF6] to-[#22D3EE] text-[11px] font-bold text-white"
            >
              {getInitials(displayName)}
            </span>
            <span className="hidden max-w-[110px] truncate text-xs font-semibold text-[#F8FAFC] lg:inline">
              {displayName}
            </span>
          </button>
        </div>
      </div>

      {/* Mobile Search Bar */}
      <AnimatePresence>
        {mobileSearchOpen && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: "auto" }}
            exit={{ opacity: 0, height: 0 }}
            className="overflow-hidden border-t border-white/10 px-4 py-3 md:hidden"
          >
            <div className="relative">
              <Search
                size={15}
                className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[#64748B]"
              />
              <input
                type="search"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search threat IDs, users, SIEM events…"
                className="h-10 w-full rounded-xl border border-white/10 bg-[#0B1120] pl-9 pr-3 text-sm text-[#F8FAFC] placeholder-[#64748B] outline-none focus:border-[#22D3EE]"
              />
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}
