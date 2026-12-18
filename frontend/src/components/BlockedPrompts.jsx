import { useMemo, useState, useEffect } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Search,
  ShieldAlert,
  Eye,
  ChevronLeft,
  ChevronRight,
  Filter,
  SearchX,
  Copy,
  Check,
  Terminal,
  Cpu,
  Clock,
  Globe,
  AlertOctagon,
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
const RISK_LEVELS = ["Critical", "High", "Medium", "Low"];
const STATUSES = ["Blocked", "Under Review", "Escalated", "Resolved"];

function HighlightedPrompt({ text, pattern }) {
  if (!pattern || !text.includes(pattern)) {
    return <span>{text}</span>;
  }
  const idx = text.indexOf(pattern);
  const before = text.slice(0, idx);
  const after = text.slice(idx + pattern.length);
  return (
    <>
      <span>{before}</span>
      <mark className="rounded bg-rose-500/25 px-1 py-0.5 text-rose-200 ring-1 ring-rose-500/40">
        {pattern}
      </mark>
      <span>{after}</span>
    </>
  );
}

export default function BlockedPrompts({ onViewDetails }) {
  const {
    blockedPrompts,
    updateBlockedPromptStatus,
    selectedPromptId,
    setSelectedPromptId,
  } = useCommandCenter();

  const [query, setQuery] = useState("");
  const [risk, setRisk] = useState("All");
  const [status, setStatus] = useState("All");
  const [threatFilter, setThreatFilter] = useState("All");
  const [page, setPage] = useState(1);
  const [copiedId, setCopiedId] = useState(null);

  const threatTypes = useMemo(
    () => Array.from(new Set(blockedPrompts.map((p) => p.threat))),
    [blockedPrompts]
  );

  const inspectedPrompt = useMemo(
    () => blockedPrompts.find((p) => p.id === selectedPromptId) || null,
    [blockedPrompts, selectedPromptId]
  );

  const summary = useMemo(
    () => ({
      total: blockedPrompts.length,
      critical: blockedPrompts.filter((p) => p.risk === "Critical").length,
      review: blockedPrompts.filter((p) => p.status === "Under Review").length,
      escalated: blockedPrompts.filter((p) => p.status === "Escalated").length,
    }),
    [blockedPrompts]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return blockedPrompts.filter((row) => {
      const matchesQuery =
        !q ||
        [row.id, row.user, row.preview, row.threat, row.model, row.ruleId].some((v) =>
          v.toLowerCase().includes(q)
        );
      return (
        matchesQuery &&
        (risk === "All" || row.risk === risk) &&
        (status === "All" || row.status === status) &&
        (threatFilter === "All" || row.threat === threatFilter)
      );
    });
  }, [blockedPrompts, query, risk, status, threatFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));

  useEffect(() => {
    setPage(1);
  }, [query, risk, status, threatFilter]);

  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * PAGE_SIZE;
  const rows = filtered.slice(start, start + PAGE_SIZE);

  const clearFilters = () => {
    setQuery("");
    setRisk("All");
    setStatus("All");
    setThreatFilter("All");
  };

  const openInspector = (row) => {
    setSelectedPromptId(row.id);
    onViewDetails?.(row);
  };

  const handleCopyJson = async (prompt) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(prompt, null, 2));
      setCopiedId(prompt.id);
      setTimeout(() => setCopiedId(null), 2000);
    } catch {
      // Clipboard blocked in restricted context
    }
  };

  const selectClasses = "w-full sm:w-auto";

  return (
    <div className="space-y-6">
      {/* Header + Mini KPI Strip */}
      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        className="grid grid-cols-2 gap-4 lg:grid-cols-4"
      >
        {[
          { label: "Total Intercepted", val: summary.total, tone: "text-[#F8FAFC]", border: "border-white/10" },
          { label: "Critical Threats", val: summary.critical, tone: "text-rose-300", border: "border-rose-500/25" },
          { label: "Under Review", val: summary.review, tone: "text-[#67E8F9]", border: "border-[#22D3EE]/25" },
          { label: "Escalated Cases", val: summary.escalated, tone: "text-[#C4B5FD]", border: "border-[#8B5CF6]/25" },
        ].map((card) => (
          <div
            key={card.label}
            className={`cyber-glass rounded-2xl border ${card.border} p-4 sm:p-5`}
          >
            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
              {card.label}
            </p>
            <p className={`mt-1.5 font-mono text-2xl font-bold tabular-nums sm:text-3xl ${card.tone}`}>
              {card.val}
            </p>
          </div>
        ))}
      </motion.div>

      {/* Main Table Card */}
      <motion.section
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.35 }}
        aria-labelledby="blocked-prompts-title"
        className="cyber-glass overflow-hidden rounded-2xl"
      >
        <header className="flex flex-col gap-4 border-b border-white/10 p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#8B5CF6]/35 bg-gradient-to-br from-[#8B5CF6]/25 to-[#22D3EE]/10 text-[#C4B5FD]">
                <ShieldAlert className="h-5 w-5" aria-hidden="true" />
              </div>
              <div>
                <h2 id="blocked-prompts-title" className="text-lg font-bold text-[#F8FAFC]">
                  Blocked Prompt Forensics
                </h2>
                <p className="text-xs text-[#94A3B8]">
                  Payloads intercepted before reaching downstream LLM endpoints
                </p>
              </div>
            </div>

            {(query || risk !== "All" || status !== "All" || threatFilter !== "All") && (
              <button
                type="button"
                onClick={clearFilters}
                className="rounded-xl border border-white/10 bg-white/[0.04] px-3 py-1.5 text-xs font-medium text-[#94A3B8] transition hover:border-[#22D3EE]/40 hover:text-white"
              >
                Reset filters
              </button>
            )}
          </div>

          {/* Search & Filters */}
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
            <div className="relative flex-1">
              <label htmlFor="bp-search" className="sr-only">
                Search blocked prompts
              </label>
              <Search
                className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748B]"
                aria-hidden="true"
              />
              <input
                id="bp-search"
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search by ID, user, model, rule, or prompt payload…"
                className="h-10 w-full rounded-xl border border-white/10 bg-[#05070E]/80 pl-10 pr-3 text-sm text-[#F8FAFC] placeholder-[#64748B] outline-none transition focus:border-[#22D3EE]"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <Filter className="hidden h-4 w-4 text-[#64748B] lg:block" aria-hidden="true" />
              <CyberSelect
                aria-label="Filter by threat category"
                value={threatFilter}
                onChange={(e) => setThreatFilter(e.target.value)}
                className={selectClasses}
              >
                <option value="All">All threat types</option>
                {threatTypes.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </CyberSelect>

              <CyberSelect
                aria-label="Filter by risk level"
                value={risk}
                onChange={(e) => setRisk(e.target.value)}
                className={selectClasses}
              >
                <option value="All">All risk levels</option>
                {RISK_LEVELS.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </CyberSelect>

              <CyberSelect
                aria-label="Filter by status"
                value={status}
                onChange={(e) => setStatus(e.target.value)}
                className={selectClasses}
              >
                <option value="All">All statuses</option>
                {STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </CyberSelect>
            </div>
          </div>
        </header>

        {/* Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <caption className="sr-only">
              Blocked prompts intercepted by LLM-Guard
            </caption>
            <thead>
              <tr className="border-b border-white/10 bg-[#05070E]/60 font-mono text-[11px] uppercase tracking-wider text-[#94A3B8]">
                <th scope="col" className="px-3 py-3 font-semibold">Prompt</th>
                <th scope="col" className="px-3 py-3 font-semibold">Actor</th>
                <th scope="col" className="hidden px-3 py-3 font-semibold lg:table-cell">Payload Preview</th>
                <th scope="col" className="px-3 py-3 font-semibold">Threat Vector</th>
                <th scope="col" className="px-3 py-3 font-semibold">Risk</th>
                <th scope="col" className="px-3 py-3 font-semibold">Status</th>
                <th scope="col" className="px-3 py-3 text-right font-semibold">Forensics</th>
              </tr>
            </thead>
            <tbody>
              <AnimatePresence mode="popLayout">
                {rows.map((row, i) => (
                  <motion.tr
                    key={row.id}
                    layout
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -8 }}
                    transition={{ duration: 0.2, delay: i * 0.03 }}
                    onClick={() => openInspector(row)}
                    className="cursor-pointer border-b border-white/[0.06] transition-colors last:border-0 hover:bg-[#8B5CF6]/[0.07]"
                  >
                    <td className="whitespace-nowrap px-3 py-3">
                      <p className="font-mono text-xs font-semibold text-[#22D3EE]">{row.id}</p>
                      <p className="mt-0.5 font-mono text-[10px] text-[#64748B]">
                        <time dateTime={row.timestamp}>{formatShortTimestamp(row.timestamp)}</time>
                      </p>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <p className="text-xs font-semibold text-[#F8FAFC]">{row.user}</p>
                      <p className="font-mono text-[10px] text-[#64748B]">{row.model}</p>
                    </td>
                    <td className="hidden max-w-[175px] px-3 py-3 text-xs text-[#94A3B8] lg:table-cell 2xl:max-w-[260px]">
                      <span className="block truncate" title={row.fullPrompt}>
                        {row.preview}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <span className="rounded-lg border border-white/10 bg-white/[0.03] px-2 py-0.5 text-xs font-medium text-[#F8FAFC]">
                        {row.threat}
                      </span>
                      <p className="mt-1 font-mono text-[10px] text-[#94A3B8] tabular-nums">
                        {row.confidence}% confidence
                      </p>
                    </td>
                    <td className="px-3 py-3">
                      <CyberBadge
                        label={row.risk}
                        variantMap={RISK_BADGE_STYLES}
                        pulse={row.risk === "Critical"}
                      />
                    </td>
                    <td className="px-3 py-3">
                      <CyberBadge label={row.status} variantMap={STATUS_BADGE_STYLES} />
                    </td>
                    <td className="px-3 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        onClick={() => openInspector(row)}
                        aria-label={`Inspect prompt ${row.id}`}
                        className="inline-flex items-center gap-1 whitespace-nowrap rounded-xl border border-[#8B5CF6]/35 bg-[#8B5CF6]/12 px-2.5 py-1.5 text-xs font-semibold text-[#C4B5FD] transition hover:border-[#22D3EE]/50 hover:bg-[#22D3EE]/15 hover:text-white"
                      >
                        <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                        Inspect
                      </button>
                    </td>
                  </motion.tr>
                ))}
              </AnimatePresence>
            </tbody>
          </table>

          {rows.length === 0 && (
            <div className="flex flex-col items-center justify-center px-6 py-16 text-center" role="status">
              <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-[#8B5CF6]/25 bg-[#8B5CF6]/10 text-[#22D3EE]">
                <SearchX className="h-7 w-7" aria-hidden="true" />
              </div>
              <h3 className="text-base font-semibold text-[#F8FAFC]">No blocked prompts match</h3>
              <p className="mt-1 max-w-sm text-xs text-[#94A3B8]">
                Adjust your search query or clear active risk/status filters.
              </p>
              <button
                type="button"
                onClick={clearFilters}
                className="mt-4 rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] px-4 py-2 text-xs font-semibold text-white"
              >
                Clear filters
              </button>
            </div>
          )}
        </div>

        {/* Pagination */}
        <footer className="flex flex-col items-center justify-between gap-3 border-t border-white/10 p-4 sm:flex-row sm:px-6">
          <p className="font-mono text-xs text-[#94A3B8]" aria-live="polite">
            {filtered.length === 0
              ? "0 results"
              : `Showing ${start + 1}–${Math.min(start + PAGE_SIZE, filtered.length)} of ${filtered.length} intercepted prompts`}
          </p>
          <nav aria-label="Blocked prompts pagination" className="flex items-center gap-1.5">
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

      {/* Forensic Inspector Drawer */}
      <CyberDrawer
        open={Boolean(inspectedPrompt)}
        onClose={() => setSelectedPromptId(null)}
        title={inspectedPrompt ? `${inspectedPrompt.id} · ${inspectedPrompt.threat}` : ""}
        subtitle={inspectedPrompt ? `Rule ${inspectedPrompt.ruleId} · ${inspectedPrompt.endpoint}` : ""}
        badge={
          inspectedPrompt ? (
            <CyberBadge label={inspectedPrompt.risk} variantMap={RISK_BADGE_STYLES} />
          ) : null
        }
      >
        {inspectedPrompt && (
          <div className="space-y-5">
            {/* Metadata Grid */}
            <div className="grid grid-cols-2 gap-3">
              {[
                { icon: Terminal, label: "Actor", value: inspectedPrompt.user },
                { icon: Cpu, label: "Target Model", value: inspectedPrompt.model },
                { icon: Globe, label: "Source IP", value: inspectedPrompt.ip },
                { icon: Clock, label: "Eval Latency", value: `${inspectedPrompt.latencyMs} ms` },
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

            {/* Full Intercepted Payload */}
            <div className="rounded-xl border border-rose-500/25 bg-[#05070E]/85 p-4">
              <div className="mb-2 flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-rose-300">
                  <AlertOctagon size={13} /> Intercepted Prompt Payload
                </span>
                <span className="font-mono text-[11px] text-[#94A3B8]">
                  Confidence: {inspectedPrompt.confidence}%
                </span>
              </div>
              <p className="font-mono text-xs leading-relaxed text-[#E2E8F0]">
                <HighlightedPrompt
                  text={inspectedPrompt.fullPrompt}
                  pattern={inspectedPrompt.matchedPattern}
                />
              </p>
            </div>

            {/* Triage Workflow */}
            <div className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-4">
              <p className="mb-2.5 text-xs font-semibold text-[#F8FAFC]">
                Incident Triage Status
              </p>
              <div className="grid grid-cols-2 gap-2">
                {STATUSES.map((st) => {
                  const active = inspectedPrompt.status === st;
                  return (
                    <button
                      key={st}
                      type="button"
                      onClick={() => updateBlockedPromptStatus(inspectedPrompt.id, st)}
                      className={`rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                        active
                          ? "border-[#22D3EE]/50 bg-[#22D3EE]/15 text-[#67E8F9] shadow-[0_0_16px_rgba(34,211,238,0.25)]"
                          : "border-white/10 bg-[#05070E]/60 text-[#94A3B8] hover:border-white/25 hover:text-white"
                      }`}
                    >
                      {st}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Copy JSON */}
            <button
              type="button"
              onClick={() => handleCopyJson(inspectedPrompt)}
              className="flex w-full items-center justify-center gap-2 rounded-xl border border-white/10 bg-white/[0.04] px-4 py-2.5 text-xs font-semibold text-[#F8FAFC] transition hover:border-[#8B5CF6]/45 hover:bg-[#8B5CF6]/12"
            >
              {copiedId === inspectedPrompt.id ? (
                <>
                  <Check size={14} className="text-emerald-400" /> Copied Forensic JSON
                </>
              ) : (
                <>
                  <Copy size={14} className="text-[#22D3EE]" /> Copy Forensic Payload JSON
                </>
              )}
            </button>
          </div>
        )}
      </CyberDrawer>
    </div>
  );
}
