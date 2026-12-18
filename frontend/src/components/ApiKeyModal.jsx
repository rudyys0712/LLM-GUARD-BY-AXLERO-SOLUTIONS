import { useState, useEffect } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { KeyRound, Eye, EyeOff, Check, Trash2, ShieldCheck, X } from "lucide-react";
import { useCommandCenter } from "../context/CommandCenterContext";

export default function ApiKeyModal({ open, onClose }) {
  const { apiKey, setApiKey } = useCommandCenter();
  const [draft, setDraft] = useState(apiKey);
  const [revealed, setRevealed] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    if (open) {
      setDraft(apiKey);
      setRevealed(false);
      setSavedNotice(false);
    }
  }, [open, apiKey]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  const handleSave = (e) => {
    e.preventDefault();
    setApiKey(draft);
    setSavedNotice(true);
    setTimeout(() => {
      setSavedNotice(false);
      onClose();
    }, 600);
  };

  const handleClear = () => {
    setDraft("");
    setApiKey("");
  };

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          onClick={onClose}
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#020409]/75 p-4 backdrop-blur-sm"
        >
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-labelledby="api-key-modal-title"
            initial={{ opacity: 0, scale: 0.95, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: 12 }}
            onClick={(e) => e.stopPropagation()}
            className="cyber-glass w-full max-w-md rounded-2xl border border-[#8B5CF6]/35 p-6 shadow-[0_24px_80px_rgba(0,0,0,0.85)]"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#22D3EE]/35 bg-gradient-to-br from-[#8B5CF6]/20 to-[#22D3EE]/15 text-[#22D3EE]">
                  <KeyRound size={20} />
                </div>
                <div>
                  <h2 id="api-key-modal-title" className="text-base font-bold text-white">
                    Gateway Authentication
                  </h2>
                  <p className="text-xs text-[#94A3B8]">
                    Session <code className="text-[#22D3EE]">X-API-Key</code> header configuration
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close modal"
                className="rounded-lg p-1.5 text-[#94A3B8] transition hover:bg-white/5 hover:text-white"
              >
                <X size={16} />
              </button>
            </div>

            <div className="mt-4 rounded-xl border border-white/[0.08] bg-[#05070E]/70 p-3.5 text-xs text-[#94A3B8]">
              <div className="flex items-center gap-2 font-medium text-[#F8FAFC]">
                <ShieldCheck size={14} className="text-emerald-400" />
                Operator: Aarav Sharma (Security Admin)
              </div>
              <p className="mt-1 leading-relaxed">
                Stored locally in browser storage for authenticated <code className="text-[#C4B5FD]">X-API-Key</code> requests when a backend gateway is connected.
              </p>
            </div>

            <form onSubmit={handleSave} className="mt-4 space-y-4">
              <div>
                <label htmlFor="x-api-key-input" className="mb-1.5 block text-xs font-medium text-[#94A3B8]">
                  X-API-Key Token
                </label>
                <div className="relative">
                  <input
                    id="x-api-key-input"
                    type={revealed ? "text" : "password"}
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    placeholder="llmg_live_••••••••••••••••"
                    autoComplete="off"
                    className="h-11 w-full rounded-xl border border-white/10 bg-[#05070E]/85 pl-3.5 pr-11 font-mono text-sm text-[#F8FAFC] placeholder-[#64748B] outline-none transition focus:border-[#22D3EE]"
                  />
                  <button
                    type="button"
                    onClick={() => setRevealed((r) => !r)}
                    aria-label={revealed ? "Hide API key" : "Reveal API key"}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-lg p-1.5 text-[#94A3B8] transition hover:text-white"
                  >
                    {revealed ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 pt-1">
                {apiKey ? (
                  <button
                    type="button"
                    onClick={handleClear}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20"
                  >
                    <Trash2 size={14} /> Clear Key
                  </button>
                ) : (
                  <span />
                )}

                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    onClick={onClose}
                    className="rounded-xl border border-white/10 px-4 py-2 text-xs font-medium text-[#94A3B8] transition hover:bg-white/5 hover:text-white"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] px-4 py-2 text-xs font-semibold text-white shadow-[0_0_24px_-4px_rgba(139,92,246,0.7)] transition hover:brightness-110"
                  >
                    <Check size={14} />
                    {savedNotice ? "Saved" : "Save Header"}
                  </button>
                </div>
              </div>
            </form>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
