import { useState } from "react";
import { motion } from "framer-motion";
import { Search, Bell, ChevronRight, ShieldCheck, ShieldAlert, X } from "lucide-react";

const getInitials = (name = "") =>
  name
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join("") || "U";

/**
 * Topbar
 *
 * Props:
 * - title?: string                         page title (default "Overview")
 * - breadcrumbs?: string[]                 crumbs before the current page
 *                                          (default ["LLM-Guard"]); `title` is appended as the final crumb
 * - searchValue?: string                   controlled search value (optional)
 * - onSearchChange?: (value: string) => void
 * - onSearchSubmit?: (value: string) => void
 * - searchPlaceholder?: string
 * - unreadCount?: number                   number of unread notifications (0 hides the indicator)
 * - onNotificationsClick?: () => void
 * - firewallActive?: boolean               firewall status (default true)
 * - user?: { name?: string, avatarUrl?: string }
 * - onProfileClick?: () => void
 *
 * Note: on mobile the Sidebar renders a fixed hamburger at the top-left, so this
 * bar reserves left padding (pl-16) below the lg breakpoint to avoid overlap.
 */
export default function Topbar({
  title = "Overview",
  breadcrumbs = ["LLM-Guard"],
  searchValue,
  onSearchChange,
  onSearchSubmit,
  searchPlaceholder = "Search prompts, logs, users…",
  unreadCount = 0,
  onNotificationsClick,
  firewallActive = true,
  user,
  onProfileClick,
}) {
  const [internalSearch, setInternalSearch] = useState("");
  const [mobileSearchOpen, setMobileSearchOpen] = useState(false);

  const searchControlled = searchValue !== undefined;
  const search = searchControlled ? searchValue : internalSearch;

  const handleSearchChange = (e) => {
    if (!searchControlled) setInternalSearch(e.target.value);
    onSearchChange?.(e.target.value);
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    onSearchSubmit?.(search);
  };

  const trail = [...breadcrumbs, title];
  const displayName = user?.name || "User";
  const hasUnread = unreadCount > 0;

  const searchForm = (idSuffix) => (
    <form role="search" onSubmit={handleSubmit} className="relative w-full">
      <label htmlFor={`global-search-${idSuffix}`} className="sr-only">
        Search
      </label>
      <Search
        size={16}
        aria-hidden="true"
        className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[#94A3B8]"
      />
      <input
        id={`global-search-${idSuffix}`}
        type="search"
        value={search}
        onChange={handleSearchChange}
        placeholder={searchPlaceholder}
        autoComplete="off"
        className="h-10 w-full rounded-lg border border-[rgba(148,163,184,0.15)] bg-[#111827] pl-9 pr-3 text-sm text-[#F8FAFC] placeholder:text-[#94A3B8]/70 outline-none transition-all duration-200 hover:border-[rgba(148,163,184,0.3)] focus:border-[#22D3EE]/60 focus:shadow-[0_0_0_3px_rgba(34,211,238,0.12)]"
      />
    </form>
  );

  return (
    <header className="sticky top-0 z-20 border-b border-[rgba(148,163,184,0.15)] bg-[#0B0F1A]/90 backdrop-blur-md">
      <div className="flex h-16 items-center gap-3 pl-16 pr-3 sm:pr-4 md:gap-4 md:pr-6 lg:pl-6">
        {/* Breadcrumb + title */}
        <div className="min-w-0 flex-1 lg:flex-none">
          <nav aria-label="Breadcrumb" className="hidden sm:block">
            <ol className="flex items-center gap-1 text-xs text-[#94A3B8]">
              {trail.map((crumb, i) => {
                const isLast = i === trail.length - 1;
                return (
                  <li key={`${crumb}-${i}`} className="flex items-center gap-1">
                    {i > 0 && (
                      <ChevronRight size={12} aria-hidden="true" className="text-[#94A3B8]/50" />
                    )}
                    <span
                      aria-current={isLast ? "page" : undefined}
                      className={isLast ? "font-medium text-[#22D3EE]" : "transition-colors hover:text-[#F8FAFC]"}
                    >
                      {crumb}
                    </span>
                  </li>
                );
              })}
            </ol>
          </nav>
          <h1 className="truncate text-base font-semibold leading-tight tracking-tight text-[#F8FAFC] sm:text-lg">
            {title}
          </h1>
        </div>

        {/* Desktop / tablet search */}
        <div className="mx-auto hidden w-full max-w-md md:block">{searchForm("desktop")}</div>

        {/* Right cluster */}
        <div className="ml-auto flex items-center gap-2 sm:gap-3">
          {/* Mobile search toggle */}
          <button
            type="button"
            onClick={() => setMobileSearchOpen((v) => !v)}
            aria-label={mobileSearchOpen ? "Close search" : "Open search"}
            aria-expanded={mobileSearchOpen}
            className="flex h-10 w-10 items-center justify-center rounded-lg border border-[rgba(148,163,184,0.15)] bg-[#111827] text-[#94A3B8] transition-all duration-200 hover:border-[#22D3EE]/40 hover:text-[#22D3EE] focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60 md:hidden"
          >
            {mobileSearchOpen ? <X size={18} aria-hidden="true" /> : <Search size={18} aria-hidden="true" />}
          </button>

          {/* Firewall status */}
          <div
            role="status"
            aria-label={firewallActive ? "Firewall Active" : "Firewall Inactive"}
            className={[
              "flex h-10 items-center gap-2 rounded-lg border px-2.5 text-xs font-medium sm:px-3",
              firewallActive
                ? "border-[#22D3EE]/25 bg-[#22D3EE]/[0.06] text-[#22D3EE]"
                : "border-red-500/30 bg-red-500/10 text-red-400",
            ].join(" ")}
          >
            <span className="relative flex h-2 w-2" aria-hidden="true">
              {firewallActive && (
                <motion.span
                  className="absolute inline-flex h-full w-full rounded-full bg-[#22D3EE]"
                  animate={{ scale: [1, 2.2], opacity: [0.6, 0] }}
                  transition={{ duration: 1.8, repeat: Infinity, ease: "easeOut" }}
                />
              )}
              <span
                className={[
                  "relative inline-flex h-2 w-2 rounded-full",
                  firewallActive ? "bg-[#22D3EE]" : "bg-red-400",
                ].join(" ")}
              />
            </span>
            {firewallActive ? (
              <ShieldCheck size={15} aria-hidden="true" className="hidden sm:block" />
            ) : (
              <ShieldAlert size={15} aria-hidden="true" className="hidden sm:block" />
            )}
            <span className="hidden sm:inline">{firewallActive ? "Firewall Active" : "Firewall Inactive"}</span>
          </div>

          {/* Notifications */}
          <motion.button
            type="button"
            onClick={onNotificationsClick}
            whileTap={{ scale: 0.94 }}
            aria-label={hasUnread ? `Notifications, ${unreadCount} unread` : "Notifications"}
            className="relative flex h-10 w-10 items-center justify-center rounded-lg border border-[rgba(148,163,184,0.15)] bg-[#111827] text-[#94A3B8] transition-all duration-200 hover:border-[#8B5CF6]/50 hover:text-[#F8FAFC] focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60"
          >
            <Bell size={18} aria-hidden="true" />
            {hasUnread && (
              <span
                aria-hidden="true"
                className="absolute right-2 top-2 h-2.5 w-2.5 rounded-full border-2 border-[#111827] bg-[#8B5CF6] shadow-[0_0_8px_rgba(139,92,246,0.9)]"
              />
            )}
          </motion.button>

          {/* Profile */}
          <button
            type="button"
            onClick={onProfileClick}
            aria-label={`Open profile for ${displayName}`}
            className="flex h-10 items-center gap-2 rounded-lg border border-transparent pl-1 pr-1 text-left transition-all duration-200 hover:border-[rgba(148,163,184,0.15)] hover:bg-white/[0.04] focus-visible:ring-2 focus-visible:ring-[#22D3EE]/60 lg:pr-3"
          >
            {user?.avatarUrl ? (
              <img
                src={user.avatarUrl}
                alt=""
                className="h-8 w-8 rounded-full border border-[rgba(148,163,184,0.15)] object-cover"
              />
            ) : (
              <span
                aria-hidden="true"
                className="flex h-8 w-8 items-center justify-center rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 text-xs font-semibold text-[#F8FAFC]"
              >
                {getInitials(displayName)}
              </span>
            )}
            <span className="hidden max-w-[120px] truncate text-sm font-medium text-[#F8FAFC] lg:inline">
              {displayName}
            </span>
          </button>
        </div>
      </div>

      {/* Mobile search row */}
      {mobileSearchOpen && (
        <motion.div
          initial={{ opacity: 0, height: 0 }}
          animate={{ opacity: 1, height: "auto" }}
          transition={{ duration: 0.2 }}
          className="overflow-hidden border-t border-[rgba(148,163,184,0.15)] px-3 py-3 sm:px-4 md:hidden"
        >
          {searchForm("mobile")}
        </motion.div>
      )}
    </header>
  );
}
