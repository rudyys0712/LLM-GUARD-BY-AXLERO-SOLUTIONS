import React, { useMemo, useState, useEffect, useRef, useCallback } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Search,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Radio,
  ScrollText,
  SearchX,
} from "lucide-react";

/* ------------------------------------------------------------------ */
/* TEMPORARY DEMO DATA - replace with SIEM API data when backend is    */
/* wired. Do not rely on these values in production.                   */
/* ------------------------------------------------------------------ */
const DEMO_SIEM_LOGS = [
  { id: "EVT-90231", timestamp: "2026-11-29T10:31:04Z", source: "prompt-gateway-01", type: "Injection Attempt", severity: "Critical", description: "Multiple instruction-override patterns detected from a single session.", status: "Open" },
  { id: "EVT-90230", timestamp: "2026-11-29T10:28:47Z", source: "auth-service", type: "Failed Login", severity: "Medium", description: "5 consecutive failed login attempts for user admin@corp.", status: "Investigating" },
  { id: "EVT-90229", timestamp: "2026-11-29T10:22:19Z", source: "dlp-scanner", type: "PII Detected", severity: "High", description: "Credit card pattern found in outbound prompt payload.", status: "Open" },
  { id: "EVT-90228", timestamp: "2026-11-29T10:15:33Z", source: "api-gateway", type: "Rate Limit", severity: "Low", description: "Client 10.14.2.77 exceeded the request threshold of 100/min.", status: "Resolved" },
  { id: "EVT-90227", timestamp: "2026-11-29T10:09:58Z", source: "model-proxy", type: "Jailbreak Attempt", severity: "High", description: "Known jailbreak template matched against signature DB.", status: "Investigating" },
  { id: "EVT-90226", timestamp: "2026-11-29T09:58:12Z", source: "policy-engine", type: "Policy Update", severity: "Low", description: "Firewall ruleset v2.14 deployed successfully.", status: "Resolved" },
  { id: "EVT-90225", timestamp: "2026-11-29T09:47:40Z", source: "prompt-gateway-02", type: "Data Exfiltration", severity: "Critical", description: "Prompt requested export of internal configuration secrets.", status: "Open" },
  { id: "EVT-90224", timestamp: "2026-11-29T09:33:26Z", source: "auth-service", type: "Privilege Change", severity: "Medium", description: "User role elevated to Analyst by an administrator.", status: "Resolved" },
  { id: "EVT-90223", timestamp: "2026-11-29T09:21:05Z", source: "dlp-scanner", type: "Secret Exposure", severity: "High", description: "API key pattern detected in user prompt and redacted.", status: "Investigating" },
  { id: "EVT-90222", timestamp: "2026-11-29T09:10:51Z", source: "api-gateway", type: "Anomalous Traffic", severity: "Medium", description: "Unusual spike in requests from a new geographic region.", status: "Open" },
  { id: "EVT-90221", timestamp: "2026-11-29T08:55:18Z", source: "model-proxy", type: "Health Check", severity: "Low", description: "Upstream LLM provider latency returned to normal.", status: "Resolved" },
  { id: "EVT-90220", timestamp: "2026-11-29T08:42:37Z", source: "prompt-gateway-01", type: "Toxic Content", severity: "Low", description: "Prompt flagged for abusive language and logged.", status: "Resolved" },
];
/* ------------------------------------------------------------------ */

const PAGE_SIZE = 6;
const SEVERITIES = ["Critical", "High", "Medium", "Low"];

const SEVERITY_STYLES = {
  Critical: "bg-rose-500/10 text-rose-400 border-rose-500/30",
  High: "bg-orange-500/10 text-orange-400 border-orange-500/30",
  Medium: "bg-amber-500/10 text-amber-300 border-amber-500/30",
  Low: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
};

const STATUS_STYLES = {
  Open: "bg-rose-500/10 text-rose-400 border-rose-500/30",
  Investigating: "bg-[#22D3EE]/10 text-[#22D3EE] border-[#22D3EE]/30",
  Resolved: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
};

const formatTimestamp = (iso) =>
  new Date(iso).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });

const Badge = ({ label, className }) => (
  <span
    className={`inline-flex items-center whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-semibold ${className}`}
  >
    {label}
  </span>
);

const SIEMLogs = () => {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("All");
  const [page, setPage] = useState(1);
  const [refreshing, setRefreshing] = useState(false);
  const timerRef = useRef(null);

  // Visual-only refresh: spins the icon briefly, no data is fetched.
  const handleRefresh = useCallback(() => {
    if (refreshing) return;
    setRefreshing(true);
    timerRef.current = setTimeout(() => setRefreshing(false), 1200);
  }, [refreshing]);

  useEffect(() => () => clearTimeout(timerRef.current), []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return DEMO_SIEM_LOGS.filter((log) => {
      const matchesQuery =
        !q ||
        [log.id, log.source, log.type, log.description].some((v) =>
          v.toLowerCase().includes(q)
        );
      return matchesQuery && (severity === "All" || log.severity === severity);
    });
  }, [query, severity]);

  useEffect(() => {
    setPage(1);
  }, [query, severity]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * PAGE_SIZE;
  const rows = filtered.slice(start, start + PAGE_SIZE);

  return (
    <motion.section
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: "easeOut" }}
      aria-labelledby="siem-logs-title"
      className="overflow-hidden rounded-2xl border border-white/5 bg-[#111827] shadow-lg shadow-black/30"
    >
      {/* Header */}
      <header className="flex flex-col gap-4 border-b border-white/5 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#22D3EE]/20 bg-gradient-to-br from-[#22D3EE]/15 to-[#8B5CF6]/20 text-[#22D3EE]">
              <ScrollText className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h2
                id="siem-logs-title"
                className="text-lg font-semibold text-[#F8FAFC]"
              >
                SIEM Security Logs
              </h2>
              <p className="text-sm text-[#94A3B8]">
                Centralized security events across the prompt firewall
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {/* Live monitoring indicator (visual only) */}
            <div
              role="status"
              aria-label="Live monitoring active"
              className="flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-400"
            >
              <span className="relative flex h-2 w-2" aria-hidden="true">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />
              </span>
              <Radio className="h-3.5 w-3.5" aria-hidden="true" />
              Live Monitoring
            </div>

            <motion.button
              type="button"
              whileHover={{ scale: 1.04 }}
              whileTap={{ scale: 0.95 }}
              onClick={handleRefresh}
              disabled={refreshing}
              aria-label={refreshing ? "Refreshing logs" : "Refresh logs"}
              className="inline-flex items-center gap-2 rounded-xl border border-[#8B5CF6]/30 bg-[#8B5CF6]/10 px-3.5 py-2 text-sm font-semibold text-[#A78BFA] transition hover:bg-[#8B5CF6]/20 focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/40 disabled:cursor-wait disabled:opacity-80"
            >
              <RefreshCw
                className={`h-4 w-4 ${refreshing ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {refreshing ? "Refreshing" : "Refresh"}
            </motion.button>
          </div>
        </div>

        {/* Controls */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <label htmlFor="siem-search" className="sr-only">
              Search security logs
            </label>
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#94A3B8]"
              aria-hidden="true"
            />
            <input
              id="siem-search"
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by event ID, source, type or description..."
              className="w-full rounded-xl border border-white/10 bg-[#0B0F1A] py-2 pl-9 pr-3 text-sm text-[#F8FAFC] placeholder-[#94A3B8]/70 outline-none transition focus:border-[#8B5CF6] focus:ring-2 focus:ring-[#8B5CF6]/30"
            />
          </div>
          <label htmlFor="siem-severity" className="sr-only">
            Filter by severity
          </label>
          <select
            id="siem-severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="w-full rounded-xl border border-white/10 bg-[#0B0F1A] px-3 py-2 text-sm text-[#F8FAFC] outline-none transition focus:border-[#8B5CF6] focus:ring-2 focus:ring-[#8B5CF6]/30 sm:w-auto"
          >
            <option value="All">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
      </header>

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full min-w-[960px] text-left text-sm">
          <caption className="sr-only">SIEM security event log</caption>
          <thead>
            <tr className="border-b border-white/5 bg-[#0B0F1A]/40 text-xs uppercase tracking-wider text-[#94A3B8]">
              {[
                "Event ID",
                "Timestamp",
                "Source",
                "Event Type",
                "Severity",
                "Description",
                "Status",
              ].map((h) => (
                <th key={h} scope="col" className="px-5 py-3 font-semibold">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            <AnimatePresence mode="popLayout">
              {rows.map((log, i) => (
                <motion.tr
                  key={`${log.id}-${refreshing ? "r" : "s"}`}
                  layout
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: refreshing ? 0.5 : 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.25, delay: i * 0.04 }}
                  className="border-b border-white/5 transition-colors last:border-0 hover:bg-[#22D3EE]/5"
                >
                  <td className="whitespace-nowrap px-5 py-4 font-mono text-xs text-[#22D3EE]">
                    {log.id}
                  </td>
                  <td className="whitespace-nowrap px-5 py-4 text-[#94A3B8]">
                    <time dateTime={log.timestamp}>
                      {formatTimestamp(log.timestamp)}
                    </time>
                  </td>
                  <td className="whitespace-nowrap px-5 py-4 font-mono text-xs text-[#F8FAFC]">
                    {log.source}
                  </td>
                  <td className="whitespace-nowrap px-5 py-4 text-[#F8FAFC]">
                    {log.type}
                  </td>
                  <td className="px-5 py-4">
                    <Badge
                      label={log.severity}
                      className={SEVERITY_STYLES[log.severity]}
                    />
                  </td>
                  <td className="max-w-sm px-5 py-4 text-[#94A3B8]">
                    <span className="block truncate" title={log.description}>
                      {log.description}
                    </span>
                  </td>
                  <td className="px-5 py-4">
                    <Badge
                      label={log.status}
                      className={STATUS_STYLES[log.status]}
                    />
                  </td>
                </motion.tr>
              ))}
            </AnimatePresence>
          </tbody>
        </table>

        {rows.length === 0 && (
          <motion.div
            initial={{ opacity: 0, scale: 0.96 }}
            animate={{ opacity: 1, scale: 1 }}
            role="status"
            className="flex flex-col items-center justify-center px-6 py-16 text-center"
          >
            <div className="mb-4 flex h-16 w-16 items-center justify-center rounded-2xl border border-[#22D3EE]/20 bg-gradient-to-br from-[#22D3EE]/15 to-[#8B5CF6]/20 text-[#22D3EE]">
              <SearchX className="h-8 w-8" aria-hidden="true" />
            </div>
            <h3 className="text-base font-semibold text-[#F8FAFC]">
              No log events found
            </h3>
            <p className="mt-1 max-w-sm text-sm text-[#94A3B8]">
              No events match your search or severity filter.
            </p>
          </motion.div>
        )}
      </div>

      {/* Pagination */}
      <footer className="flex flex-col items-center justify-between gap-3 border-t border-white/5 p-4 sm:flex-row sm:px-6">
        <p className="text-sm text-[#94A3B8]" aria-live="polite">
          {filtered.length === 0
            ? "Showing 0 events"
            : `Showing ${start + 1}-${Math.min(
                start + PAGE_SIZE,
                filtered.length
              )} of ${filtered.length} events`}
        </p>
        <nav aria-label="SIEM logs pagination" className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            disabled={safePage === 1}
            aria-label="Previous page"
            className="rounded-lg border border-white/10 p-2 text-[#94A3B8] transition hover:border-[#8B5CF6]/40 hover:text-[#F8FAFC] disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronLeft className="h-4 w-4" aria-hidden="true" />
          </button>
          {Array.from({ length: totalPages }, (_, i) => i + 1).map((n) => (
            <button
              key={n}
              type="button"
              onClick={() => setPage(n)}
              aria-label={`Page ${n}`}
              aria-current={n === safePage ? "page" : undefined}
              className={`h-9 min-w-[2.25rem] rounded-lg border px-2 text-sm font-medium transition ${
                n === safePage
                  ? "border-[#8B5CF6] bg-[#8B5CF6] text-white shadow-lg shadow-[#8B5CF6]/30"
                  : "border-white/10 text-[#94A3B8] hover:border-[#8B5CF6]/40 hover:text-[#F8FAFC]"
              }`}
            >
              {n}
            </button>
          ))}
          <button
            type="button"
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            disabled={safePage === totalPages}
            aria-label="Next page"
            className="rounded-lg border border-white/10 p-2 text-[#94A3B8] transition hover:border-[#8B5CF6]/40 hover:text-[#F8FAFC] disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronRight className="h-4 w-4" aria-hidden="true" />
          </button>
        </nav>
      </footer>
    </motion.section>
  );
};

export default SIEMLogs;
