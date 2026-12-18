import { useMemo, useState, useEffect, useRef, useCallback } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Search,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Radio,
  ScrollText,
  SearchX,
  Download,
  Pause,
  Play,
  Eye,
  Server,
  Shield,
  Clock,
} from "lucide-react";
import { useCommandCenter } from "../context/CommandCenterContext";
import {
  CyberBadge,
  CyberDrawer,
  CyberSelect,
  RISK_BADGE_STYLES,
  STATUS_BADGE_STYLES,
  formatShortTimestamp,
} from "./CyberUI";

const PAGE_SIZE = 6;
const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const LOG_STATUSES = ["Open", "Investigating", "Resolved"];

export default function SIEMLogs({ severityFilter: controlledSeverity, onSeverityChange }) {
  const {
    siemLogs,
    updateSiemLogStatus,
    selectedLogId,
    setSelectedLogId,
  } = useCommandCenter();

  const [query, setQuery] = useState("");
  const [internalSeverity, setInternalSeverity] = useState("All");
  const [sourceFilter, setSourceFilter] = useState("All");
  const [page, setPage] = useState(1);
  const [refreshing, setRefreshing] = useState(false);
  const [monitoringLive, setMonitoringLive] = useState(true);
  const timerRef = useRef(null);

  const severity = controlledSeverity ?? internalSeverity;
  const setSeverity = onSeverityChange ?? setInternalSeverity;

  const sources = useMemo(
    () => Array.from(new Set(siemLogs.map((l) => l.source))),
    [siemLogs]
  );

  const inspectedLog = useMemo(
    () => siemLogs.find((l) => l.id === selectedLogId) || null,
    [siemLogs, selectedLogId]
  );

  const handleRefresh = useCallback(() => {
    if (refreshing) return;
    setRefreshing(true);
    timerRef.current = setTimeout(() => setRefreshing(false), 900);
  }, [refreshing]);

  useEffect(() => () => clearTimeout(timerRef.current), []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return siemLogs.filter((log) => {
      const matchesQuery =
        !q ||
        [log.id, log.source, log.type, log.description, log.actor, log.rule].some((v) =>
          v.toLowerCase().includes(q)
        );
      return (
        matchesQuery &&
        (severity === "All" || log.severity === severity) &&
        (sourceFilter === "All" || log.source === sourceFilter)
      );
    });
  }, [siemLogs, query, severity, sourceFilter]);

  useEffect(() => {
    setPage(1);
  }, [query, severity, sourceFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * PAGE_SIZE;
  const rows = filtered.slice(start, start + PAGE_SIZE);

  const exportLogsJson = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `llm-guard-siem-logs-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <motion.section
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.35 }}
        aria-labelledby="siem-logs-title"
        className="cyber-glass overflow-hidden rounded-2xl"
      >
        {/* Header */}
        <header className="flex flex-col gap-4 border-b border-white/10 p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#22D3EE]/35 bg-gradient-to-br from-[#22D3EE]/20 to-[#8B5CF6]/20 text-[#22D3EE]">
                <ScrollText className="h-5 w-5" aria-hidden="true" />
              </div>
              <div>
                <h2 id="siem-logs-title" className="text-lg font-bold text-[#F8FAFC]">
                  SIEM Telemetry Stream
                </h2>
                <p className="text-xs text-[#94A3B8]">
                  Correlated security events across gateways, DLP scanners, and auth nodes
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={() => setMonitoringLive((v) => !v)}
                className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-semibold transition ${
                  monitoringLive
                    ? "border-emerald-400/35 bg-emerald-400/10 text-emerald-300"
                    : "border-white/10 bg-white/5 text-[#94A3B8]"
                }`}
              >
                <span className="relative flex h-2 w-2" aria-hidden="true">
                  {monitoringLive && (
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                  )}
                  <span
                    className={`relative inline-flex h-2 w-2 rounded-full ${
                      monitoringLive ? "bg-emerald-400" : "bg-[#64748B]"
                    }`}
                  />
                </span>
                <Radio className="h-3.5 w-3.5" aria-hidden="true" />
                {monitoringLive ? "Stream Active" : "Stream Paused"}
                {monitoringLive ? <Pause size={12} /> : <Play size={12} />}
              </button>

              <button
                type="button"
                onClick={exportLogsJson}
                className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/[0.04] px-3 py-2 text-xs font-semibold text-[#F8FAFC] transition hover:border-[#22D3EE]/40 hover:bg-[#22D3EE]/10"
              >
                <Download size={14} className="text-[#22D3EE]" /> Export JSON
              </button>

              <motion.button
                type="button"
                whileTap={{ scale: 0.96 }}
                onClick={handleRefresh}
                disabled={refreshing}
                aria-label={refreshing ? "Refreshing logs" : "Refresh logs"}
                className="inline-flex items-center gap-2 rounded-xl border border-[#8B5CF6]/35 bg-[#8B5CF6]/15 px-3.5 py-2 text-xs font-semibold text-[#C4B5FD] transition hover:bg-[#8B5CF6]/25 disabled:opacity-70"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                {refreshing ? "Syncing…" : "Sync View"}
              </motion.button>
            </div>
          </div>

          {/* Search + Filters */}
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <label htmlFor="siem-search" className="sr-only">
                Search security logs
              </label>
              <Search
                className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748B]"
                aria-hidden="true"
              />
              <input
                id="siem-search"
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search event ID, source node, rule, actor, or description…"
                className="h-10 w-full rounded-xl border border-white/10 bg-[#05070E]/80 pl-10 pr-3 text-sm text-[#F8FAFC] placeholder-[#64748B] outline-none transition focus:border-[#22D3EE]"
              />
            </div>

            <CyberSelect
              aria-label="Filter by source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="w-full sm:w-auto"
            >
              <option value="All">All sources</option>
              {sources.map((src) => (
                <option key={src} value={src}>
                  {src}
                </option>
              ))}
            </CyberSelect>

            <CyberSelect
              aria-label="Filter by severity"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="w-full sm:w-auto"
            >
              <option value="All">All severities</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </CyberSelect>
          </div>
        </header>

        {/* Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <caption className="sr-only">SIEM security event log</caption>
            <thead>
              <tr className="border-b border-white/10 bg-[#05070E]/60 font-mono text-[11px] uppercase tracking-wider text-[#94A3B8]">
                <th scope="col" className="px-3 py-3 font-semibold">Event</th>
                <th scope="col" className="px-3 py-3 font-semibold">Source & Type</th>
                <th scope="col" className="px-3 py-3 font-semibold">Severity</th>
                <th scope="col" className="hidden px-3 py-3 font-semibold lg:table-cell">Description</th>
                <th scope="col" className="px-3 py-3 font-semibold">Status</th>
                <th scope="col" className="px-3 py-3 text-right font-semibold">Inspect</th>
              </tr>
            </thead>
            <tbody>
              <AnimatePresence mode="popLayout">
                {rows.map((log, i) => (
                  <motion.tr
                    key={`${log.id}-${refreshing ? "r" : "s"}`}
                    layout
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: refreshing ? 0.45 : 1, y: 0 }}
                    exit={{ opacity: 0, y: -6 }}
                    transition={{ duration: 0.2, delay: i * 0.03 }}
                    onClick={() => setSelectedLogId(log.id)}
                    className="cursor-pointer border-b border-white/[0.06] transition-colors last:border-0 hover:bg-[#22D3EE]/[0.06]"
                  >
                    <td className="whitespace-nowrap px-3 py-3">
                      <p className="font-mono text-xs font-semibold text-[#22D3EE]">{log.id}</p>
                      <p className="mt-0.5 font-mono text-[10px] text-[#64748B]">
                        <time dateTime={log.timestamp}>{formatShortTimestamp(log.timestamp, true)}</time>
                      </p>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <p className="text-xs font-semibold text-[#F8FAFC]">{log.type}</p>
                      <p className="font-mono text-[10px] text-[#94A3B8]">{log.source}</p>
                    </td>
                    <td className="px-3 py-3">
                      <CyberBadge
                        label={log.severity}
                        variantMap={RISK_BADGE_STYLES}
                        pulse={log.severity === "Critical"}
                      />
                    </td>
                    <td className="hidden max-w-[230px] px-3 py-3 text-xs text-[#94A3B8] lg:table-cell 2xl:max-w-[320px]">
                      <span className="block truncate" title={log.description}>
                        {log.description}
                      </span>
                    </td>
                    <td className="px-3 py-3">
                      <CyberBadge label={log.status} variantMap={STATUS_BADGE_STYLES} />
                    </td>
                    <td className="px-3 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        onClick={() => setSelectedLogId(log.id)}
                        aria-label={`Inspect event ${log.id}`}
                        className="inline-flex items-center gap-1 whitespace-nowrap rounded-lg border border-white/10 bg-white/[0.04] px-2.5 py-1.5 text-xs font-semibold text-[#94A3B8] transition hover:border-[#22D3EE]/40 hover:text-white"
                      >
                        <Eye size={13} /> Details
                      </button>
                    </td>
                  </motion.tr>
                ))}
              </AnimatePresence>
            </tbody>
          </table>

          {rows.length === 0 && (
            <div className="flex flex-col items-center justify-center px-6 py-16 text-center" role="status">
              <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-[#22D3EE]/25 bg-[#22D3EE]/10 text-[#22D3EE]">
                <SearchX className="h-7 w-7" aria-hidden="true" />
              </div>
              <h3 className="text-base font-semibold text-[#F8FAFC]">No log events matched</h3>
              <p className="mt-1 max-w-sm text-xs text-[#94A3B8]">
                Try clearing your severity or source filters.
              </p>
            </div>
          )}
        </div>

        {/* Pagination */}
        <footer className="flex flex-col items-center justify-between gap-3 border-t border-white/10 p-4 sm:flex-row sm:px-6">
          <p className="font-mono text-xs text-[#94A3B8]" aria-live="polite">
            {filtered.length === 0
              ? "0 events"
              : `Showing ${start + 1}–${Math.min(start + PAGE_SIZE, filtered.length)} of ${filtered.length} events`}
          </p>
          <nav aria-label="SIEM logs pagination" className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={safePage === 1}
              aria-label="Previous page"
              className="rounded-lg border border-white/10 p-2 text-[#94A3B8] transition hover:border-[#22D3EE]/40 hover:text-white disabled:opacity-40"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
            {Array.from({ length: totalPages }, (_, i) => i + 1).map((n) => (
              <button
                key={n}
                type="button"
                onClick={() => setPage(n)}
                aria-current={n === safePage ? "page" : undefined}
                className={`h-8 min-w-[2rem] rounded-lg border px-2 font-mono text-xs font-semibold transition ${
                  n === safePage
                    ? "border-[#8B5CF6] bg-[#8B5CF6] text-white shadow-[0_0_16px_rgba(139,92,246,0.5)]"
                    : "border-white/10 text-[#94A3B8] hover:border-[#8B5CF6]/40 hover:text-white"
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
              className="rounded-lg border border-white/10 p-2 text-[#94A3B8] transition hover:border-[#22D3EE]/40 hover:text-white disabled:opacity-40"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </nav>
        </footer>
      </motion.section>

      {/* SIEM Event Inspector Drawer */}
      <CyberDrawer
        open={Boolean(inspectedLog)}
        onClose={() => setSelectedLogId(null)}
        title={inspectedLog ? `${inspectedLog.id} · ${inspectedLog.type}` : ""}
        subtitle={inspectedLog ? `${inspectedLog.source} · ${inspectedLog.rule}` : ""}
        badge={
          inspectedLog ? (
            <CyberBadge label={inspectedLog.severity} variantMap={RISK_BADGE_STYLES} />
          ) : null
        }
      >
        {inspectedLog && (
          <div className="space-y-5">
            <div className="grid grid-cols-2 gap-3">
              {[
                { icon: Server, label: "Source Node", value: inspectedLog.source },
                { icon: Shield, label: "Signature Rule", value: inspectedLog.rule },
                { icon: Clock, label: "UTC Timestamp", value: inspectedLog.timestamp },
                { icon: Eye, label: "Actor / Origin", value: `${inspectedLog.actor} (${inspectedLog.ip})` },
              ].map(({ icon: Icon, label, value }) => (
                <div
                  key={label}
                  className="rounded-xl border border-white/[0.08] bg-[#05070E]/70 p-3"
                >
                  <p className="flex items-center gap-1.5 text-[11px] text-[#64748B]">
                    <Icon size={12} className="text-[#22D3EE]" /> {label}
                  </p>
                  <p className="mt-1 truncate font-mono text-xs font-semibold text-[#F8FAFC]">
                    {value}
                  </p>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-white/10 bg-[#05070E]/80 p-4">
              <p className="mb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#22D3EE]">
                Event Narrative
              </p>
              <p className="text-sm leading-relaxed text-[#E2E8F0]">
                {inspectedLog.description}
              </p>
            </div>

            <div className="rounded-xl border border-white/10 bg-[#05070E]/90 p-4">
              <p className="mb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                Structured Telemetry Record
              </p>
              <pre className="overflow-x-auto font-mono text-[11px] leading-relaxed text-[#67E8F9]">
                {JSON.stringify(inspectedLog, null, 2)}
              </pre>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-4">
              <p className="mb-2.5 text-xs font-semibold text-[#F8FAFC]">
                Triage Status
              </p>
              <div className="grid grid-cols-3 gap-2">
                {LOG_STATUSES.map((st) => {
                  const active = inspectedLog.status === st;
                  return (
                    <button
                      key={st}
                      type="button"
                      onClick={() => updateSiemLogStatus(inspectedLog.id, st)}
                      className={`rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                        active
                          ? "border-[#22D3EE]/50 bg-[#22D3EE]/15 text-[#67E8F9]"
                          : "border-white/10 bg-[#05070E]/60 text-[#94A3B8] hover:border-white/25 hover:text-white"
                      }`}
                    >
                      {st}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}
      </CyberDrawer>
    </>
  );
}
