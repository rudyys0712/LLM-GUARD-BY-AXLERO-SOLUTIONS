import { useState, useMemo, useEffect, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Users,
  ShieldCheck,
  Crown,
  Search,
  Plus,
  MoreVertical,
  X,
  Pencil,
  Eye,
  UserX,
  UserCheck,
  Check,
  KeyRound,
  Filter,
  Lock,
} from "lucide-react";
import { CyberBadge, CyberSelect, STATUS_BADGE_STYLES } from "./CyberUI";

const ROLES = ["Admin", "Security Analyst", "Developer", "Viewer"];

const ROLE_STYLES = {
  Admin: {
    color: "#C4B5FD",
    bar: "#8B5CF6",
    classes: "border-[#8B5CF6]/40 bg-[#8B5CF6]/15 text-[#C4B5FD]",
  },
  "Security Analyst": {
    color: "#67E8F9",
    bar: "#22D3EE",
    classes: "border-[#22D3EE]/35 bg-[#22D3EE]/12 text-[#67E8F9]",
  },
  Developer: {
    color: "#6EE7B7",
    bar: "#34D399",
    classes: "border-emerald-400/30 bg-emerald-400/12 text-emerald-300",
  },
  Viewer: {
    color: "#CBD5E1",
    bar: "#94A3B8",
    classes: "border-slate-400/25 bg-slate-400/10 text-slate-300",
  },
};

const ALL_PERMISSIONS = [
  "View Dashboard",
  "View SIEM Logs",
  "Review Blocked Prompts",
  "Manage Firewall Policies",
  "Manage Users & Roles",
  "Export Reports",
  "Configure Sensitivity",
];

const ROLE_PERMISSIONS = {
  Admin: ALL_PERMISSIONS,
  "Security Analyst": [
    "View Dashboard",
    "View SIEM Logs",
    "Review Blocked Prompts",
    "Export Reports",
    "Configure Sensitivity",
  ],
  Developer: ["View Dashboard", "View SIEM Logs", "Review Blocked Prompts"],
  Viewer: ["View Dashboard"],
};

const INITIAL_USERS = [
  { id: 1, name: "Aarav Sharma", email: "aarav.sharma@llmguard.io", role: "Admin", lastActive: "2 min ago", status: "Active" },
  { id: 2, name: "Priya Nair", email: "priya.nair@llmguard.io", role: "Security Analyst", lastActive: "14 min ago", status: "Active" },
  { id: 3, name: "Daniel Okafor", email: "daniel.okafor@llmguard.io", role: "Developer", lastActive: "1 hr ago", status: "Active" },
  { id: 4, name: "Mei Tanaka", email: "mei.tanaka@llmguard.io", role: "Security Analyst", lastActive: "3 hrs ago", status: "Active" },
  { id: 5, name: "Lucas Moreau", email: "lucas.moreau@llmguard.io", role: "Viewer", lastActive: "Yesterday", status: "Suspended" },
  { id: 6, name: "Sofia Rossi", email: "sofia.rossi@llmguard.io", role: "Developer", lastActive: "2 days ago", status: "Active" },
  { id: 7, name: "Omar Haddad", email: "omar.haddad@llmguard.io", role: "Viewer", lastActive: "5 days ago", status: "Active" },
];

function RoleBadge({ role }) {
  const s = ROLE_STYLES[role] || ROLE_STYLES.Viewer;
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-semibold ${s.classes}`}
    >
      {role}
    </span>
  );
}

function Avatar({ name }) {
  const initials = name
    .split(" ")
    .map((p) => p[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
  return (
    <div
      aria-hidden="true"
      className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#8B5CF6]/40 bg-gradient-to-br from-[#8B5CF6]/30 to-[#22D3EE]/20 text-xs font-bold text-[#F8FAFC]"
    >
      {initials}
    </div>
  );
}

function Modal({ title, onClose, children }) {
  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <motion.div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#020409]/75 p-4 backdrop-blur-sm"
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      onClick={onClose}
    >
      <motion.div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="cyber-glass w-full max-w-md rounded-2xl border border-[#8B5CF6]/35 p-6 shadow-[0_24px_70px_rgba(0,0,0,0.85)]"
        initial={{ opacity: 0, scale: 0.95, y: 10 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={{ opacity: 0, scale: 0.95, y: 10 }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-5 flex items-center justify-between">
          <h3 className="text-lg font-bold text-[#F8FAFC]">{title}</h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="rounded-lg p-1.5 text-[#94A3B8] transition hover:bg-white/5 hover:text-white"
          >
            <X size={17} />
          </button>
        </div>
        {children}
      </motion.div>
    </motion.div>
  );
}

const inputClass =
  "h-10 w-full rounded-xl border border-white/10 bg-[#05070E]/85 px-3.5 text-sm text-[#F8FAFC] placeholder-[#64748B] outline-none transition focus:border-[#22D3EE]";

function AddUserForm({ onSubmit, onCancel }) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("Viewer");
  const [error, setError] = useState("");

  const handleSubmit = (e) => {
    e.preventDefault();
    if (!name.trim()) return setError("Full name is required.");
    if (!/^\S+@\S+\.\S+$/.test(email)) return setError("Enter a valid email address.");
    onSubmit({ name: name.trim(), email: email.trim(), role });
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4" noValidate>
      <div>
        <label htmlFor="rbac-name" className="mb-1.5 block text-xs font-medium text-[#94A3B8]">
          Full name
        </label>
        <input
          id="rbac-name"
          className={inputClass}
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Jane Doe"
          autoFocus
        />
      </div>
      <div>
        <label htmlFor="rbac-email" className="mb-1.5 block text-xs font-medium text-[#94A3B8]">
          Corporate Email
        </label>
        <input
          id="rbac-email"
          type="email"
          className={inputClass}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="jane@llmguard.io"
        />
      </div>
      <div>
        <label htmlFor="rbac-role" className="mb-1.5 block text-xs font-medium text-[#94A3B8]">
          Assigned Role
        </label>
        <select
          id="rbac-role"
          className={inputClass}
          value={role}
          onChange={(e) => setRole(e.target.value)}
        >
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>
      </div>
      {error && (
        <p role="alert" className="text-xs font-medium text-rose-400">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-2.5 pt-2">
        <button
          type="button"
          onClick={onCancel}
          className="rounded-xl border border-white/10 px-4 py-2 text-xs font-medium text-[#94A3B8] transition hover:bg-white/5 hover:text-white"
        >
          Cancel
        </button>
        <button
          type="submit"
          className="rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] px-4 py-2 text-xs font-semibold text-white shadow-[0_0_20px_rgba(139,92,246,0.45)] transition hover:brightness-110"
        >
          Provision Identity
        </button>
      </div>
    </form>
  );
}

function EditRoleForm({ user, onSubmit, onCancel }) {
  const [role, setRole] = useState(user.role);
  return (
    <div>
      <p className="mb-4 text-xs text-[#94A3B8]">
        Update privilege tier for <span className="font-semibold text-white">{user.name}</span>.
      </p>
      <fieldset className="space-y-2">
        <legend className="sr-only">Select role</legend>
        {ROLES.map((r) => (
          <label
            key={r}
            className={`flex cursor-pointer items-center justify-between rounded-xl border px-4 py-3 transition ${
              role === r
                ? "border-[#22D3EE]/50 bg-[#22D3EE]/10"
                : "border-white/10 bg-[#05070E]/50 hover:bg-white/[0.04]"
            }`}
          >
            <span className="flex items-center gap-3">
              <input
                type="radio"
                name="edit-role"
                value={r}
                checked={role === r}
                onChange={() => setRole(r)}
                className="accent-[#22D3EE]"
              />
              <span className="text-sm font-medium text-[#F8FAFC]">{r}</span>
            </span>
            <span className="font-mono text-xs text-[#94A3B8]">
              {ROLE_PERMISSIONS[r].length}/{ALL_PERMISSIONS.length}
            </span>
          </label>
        ))}
      </fieldset>
      <div className="flex justify-end gap-2.5 pt-5">
        <button
          type="button"
          onClick={onCancel}
          className="rounded-xl border border-white/10 px-4 py-2 text-xs font-medium text-[#94A3B8] transition hover:bg-white/5 hover:text-white"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={() => onSubmit(role)}
          className="rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] px-4 py-2 text-xs font-semibold text-white shadow-[0_0_20px_rgba(139,92,246,0.45)] transition hover:brightness-110"
        >
          Apply Role
        </button>
      </div>
    </div>
  );
}

function PermissionsView({ user }) {
  const granted = ROLE_PERMISSIONS[user.role] || [];
  return (
    <div>
      <div className="mb-4 flex items-center gap-3 rounded-xl border border-white/10 bg-[#05070E]/60 p-3">
        <Avatar name={user.name} />
        <div>
          <p className="text-sm font-semibold text-[#F8FAFC]">{user.name}</p>
          <div className="mt-1">
            <RoleBadge role={user.role} />
          </div>
        </div>
      </div>
      <ul className="space-y-2">
        {ALL_PERMISSIONS.map((p) => {
          const has = granted.includes(p);
          return (
            <li
              key={p}
              className="flex items-center justify-between rounded-xl border border-white/[0.06] bg-[#05070E]/70 px-4 py-2.5 text-xs"
            >
              <span className={has ? "font-medium text-[#F8FAFC]" : "text-[#64748B]"}>
                {p}
              </span>
              {has ? (
                <Check size={15} className="text-[#22D3EE]" aria-label="Granted" />
              ) : (
                <X size={15} className="text-[#64748B]" aria-label="Not granted" />
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function ActionMenu({ user, open, onToggle, onClose, onEdit, onView, onToggleStatus }) {
  const ref = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    const onDown = (e) => ref.current && !ref.current.contains(e.target) && onClose();
    const onKey = (e) => e.key === "Escape" && onClose();
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, onClose]);

  const item =
    "flex w-full items-center gap-2.5 px-3.5 py-2.5 text-left text-xs font-medium text-[#F8FAFC] transition hover:bg-white/[0.06]";

  return (
    <div className="relative inline-block" ref={ref}>
      <button
        type="button"
        onClick={onToggle}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`Actions for ${user.name}`}
        className="rounded-lg border border-transparent p-2 text-[#94A3B8] transition hover:border-white/10 hover:bg-white/5 hover:text-white"
      >
        <MoreVertical size={16} />
      </button>
      <AnimatePresence>
        {open && (
          <motion.div
            role="menu"
            initial={{ opacity: 0, scale: 0.95, y: -4 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: -4 }}
            transition={{ duration: 0.12 }}
            className="cyber-glass absolute right-0 z-30 mt-1 w-48 overflow-hidden rounded-xl border border-[#8B5CF6]/30 py-1 shadow-2xl"
          >
            <button role="menuitem" type="button" className={item} onClick={onEdit}>
              <Pencil size={14} className="text-[#8B5CF6]" /> Edit Role
            </button>
            <button role="menuitem" type="button" className={item} onClick={onView}>
              <Eye size={14} className="text-[#22D3EE]" /> View Permissions
            </button>
            <button role="menuitem" type="button" className={item} onClick={onToggleStatus}>
              {user.status === "Active" ? (
                <>
                  <UserX size={14} className="text-rose-400" /> Suspend Identity
                </>
              ) : (
                <>
                  <UserCheck size={14} className="text-emerald-400" /> Reactivate Identity
                </>
              )}
            </button>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

export default function RBACStatus() {
  const [users, setUsers] = useState(INITIAL_USERS);
  const [query, setQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState("All");
  const [statusFilter, setStatusFilter] = useState("All");
  const [menuId, setMenuId] = useState(null);
  const [modal, setModal] = useState(null);
  const [toast, setToast] = useState("");

  const showToast = (msg) => {
    setToast(msg);
    setTimeout(() => setToast(""), 2800);
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return users.filter(
      (u) =>
        (roleFilter === "All" || u.role === roleFilter) &&
        (statusFilter === "All" || u.status === statusFilter) &&
        (!q || u.name.toLowerCase().includes(q) || u.email.toLowerCase().includes(q))
    );
  }, [users, query, roleFilter, statusFilter]);

  const stats = useMemo(
    () => ({
      total: users.length,
      roles: new Set(users.map((u) => u.role)).size,
      privileged: users.filter((u) => u.role === "Admin" || u.role === "Security Analyst").length,
      active: users.filter((u) => u.status === "Active").length,
    }),
    [users]
  );

  const closeModal = () => setModal(null);
  const closeMenu = () => setMenuId(null);

  const addUser = ({ name, email, role }) => {
    setUsers((prev) => [
      { id: Date.now(), name, email, role, lastActive: "Just now", status: "Active" },
      ...prev,
    ]);
    closeModal();
    showToast(`${name} provisioned as ${role}.`);
  };

  const updateRole = (id, role) => {
    setUsers((prev) => prev.map((u) => (u.id === id ? { ...u, role } : u)));
    closeModal();
    showToast(`Role updated to ${role}.`);
  };

  const toggleStatus = (id) => {
    const target = users.find((u) => u.id === id);
    setUsers((prev) =>
      prev.map((u) =>
        u.id === id ? { ...u, status: u.status === "Active" ? "Suspended" : "Active" } : u
      )
    );
    closeMenu();
    if (target) {
      showToast(
        target.status === "Active"
          ? `${target.name} suspended.`
          : `${target.name} reactivated.`
      );
    }
  };

  return (
    <section aria-labelledby="rbac-heading" className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 id="rbac-heading" className="cyber-text-gradient flex items-center gap-2.5 text-2xl font-bold tracking-tight sm:text-3xl">
            <KeyRound size={24} className="text-[#22D3EE]" aria-hidden="true" />
            Role-Based Access Control
          </h2>
          <p className="mt-1 text-sm text-[#94A3B8]">
            Manage operator identities, least-privilege roles, and firewall policy permissions.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setModal({ type: "add" })}
          className="inline-flex items-center justify-center gap-2 self-start rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#22D3EE] px-4 py-2.5 text-xs font-semibold text-white shadow-[0_0_24px_rgba(139,92,246,0.45)] transition hover:brightness-110"
        >
          <Plus size={16} aria-hidden="true" /> Provision User
        </button>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        {[
          { icon: Users, label: "Total Identities", value: stats.total, accent: "#8B5CF6" },
          { icon: ShieldCheck, label: "Active Sessions", value: stats.active, accent: "#34D399" },
          { icon: Lock, label: "Defined Roles", value: stats.roles, accent: "#22D3EE" },
          { icon: Crown, label: "Privileged Tiers", value: stats.privileged, accent: "#F59E0B" },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.label} className="cyber-glass cyber-glass-hover flex items-center gap-4 rounded-2xl p-5">
              <div
                className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-white/10"
                style={{ backgroundColor: `${card.accent}1F`, color: card.accent }}
              >
                <Icon size={20} aria-hidden="true" />
              </div>
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                  {card.label}
                </p>
                <p className="mt-1 font-mono text-2xl font-bold text-[#F8FAFC] tabular-nums">
                  {card.value}
                </p>
              </div>
            </div>
          );
        })}
      </div>

      {/* Identity Table */}
      <div className="cyber-glass overflow-hidden rounded-2xl">
        <div className="flex flex-col gap-3 border-b border-white/10 p-5 lg:flex-row lg:items-center">
          <div className="relative flex-1">
            <Search
              size={15}
              className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-[#64748B]"
              aria-hidden="true"
            />
            <label htmlFor="rbac-search" className="sr-only">
              Search users
            </label>
            <input
              id="rbac-search"
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search operator name or email…"
              className={`${inputClass} pl-10`}
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <Filter size={15} className="hidden text-[#64748B] sm:block" aria-hidden="true" />
            <CyberSelect
              aria-label="Filter by role"
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value)}
            >
              <option value="All">All roles</option>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </CyberSelect>

            <CyberSelect
              aria-label="Filter by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="All">All statuses</option>
              <option value="Active">Active</option>
              <option value="Suspended">Suspended</option>
            </CyberSelect>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[880px] text-left text-sm">
            <caption className="sr-only">User access management</caption>
            <thead>
              <tr className="border-b border-white/10 bg-[#05070E]/60 font-mono text-[11px] uppercase tracking-wider text-[#94A3B8]">
                <th scope="col" className="px-5 py-3.5 font-semibold">Operator</th>
                <th scope="col" className="px-5 py-3.5 font-semibold">Email</th>
                <th scope="col" className="px-5 py-3.5 font-semibold">Role</th>
                <th scope="col" className="px-5 py-3.5 font-semibold">Permissions</th>
                <th scope="col" className="px-5 py-3.5 font-semibold">Last Active</th>
                <th scope="col" className="px-5 py-3.5 font-semibold">Status</th>
                <th scope="col" className="px-5 py-3.5 text-right font-semibold">Actions</th>
              </tr>
            </thead>
            <tbody>
              <AnimatePresence initial={false}>
                {filtered.map((u) => (
                  <motion.tr
                    key={u.id}
                    layout
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    exit={{ opacity: 0 }}
                    className="border-b border-white/[0.06] transition hover:bg-[#8B5CF6]/[0.06]"
                  >
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-3">
                        <Avatar name={u.name} />
                        <span className="font-semibold text-[#F8FAFC]">{u.name}</span>
                      </div>
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-[#94A3B8]">{u.email}</td>
                    <td className="px-5 py-3.5">
                      <RoleBadge role={u.role} />
                    </td>
                    <td className="px-5 py-3.5">
                      <button
                        type="button"
                        onClick={() => setModal({ type: "view", user: u })}
                        className="font-mono text-xs text-[#22D3EE] underline-offset-4 hover:underline"
                      >
                        {ROLE_PERMISSIONS[u.role].length} / {ALL_PERMISSIONS.length} scopes
                      </button>
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-[#94A3B8]">{u.lastActive}</td>
                    <td className="px-5 py-3.5">
                      <CyberBadge label={u.status} variantMap={STATUS_BADGE_STYLES} />
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      <ActionMenu
                        user={u}
                        open={menuId === u.id}
                        onToggle={() => setMenuId(menuId === u.id ? null : u.id)}
                        onClose={closeMenu}
                        onEdit={() => {
                          closeMenu();
                          setModal({ type: "edit", user: u });
                        }}
                        onView={() => {
                          closeMenu();
                          setModal({ type: "view", user: u });
                        }}
                        onToggleStatus={() => toggleStatus(u.id)}
                      />
                    </td>
                  </motion.tr>
                ))}
              </AnimatePresence>
            </tbody>
          </table>
          {filtered.length === 0 && (
            <p className="px-4 py-12 text-center text-sm text-[#94A3B8]">
              No operators match your current search or filters.
            </p>
          )}
        </div>
        <div className="border-t border-white/10 px-5 py-3 font-mono text-xs text-[#94A3B8]" aria-live="polite">
          Showing {filtered.length} of {users.length} identities
        </div>
      </div>

      {/* Interactive Permission Matrix */}
      <div className="cyber-glass overflow-hidden rounded-2xl p-5 sm:p-6">
        <div className="mb-5 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-base font-bold text-white">Role Permission Matrix</h3>
            <p className="text-xs text-[#94A3B8]">
              Capability scope breakdown across all firewall security roles.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-left text-xs">
            <thead>
              <tr className="border-b border-white/10 font-mono text-[11px] uppercase tracking-wider text-[#94A3B8]">
                <th className="py-3 pr-4 font-semibold">Capability Scope</th>
                {ROLES.map((r) => (
                  <th key={r} className="px-4 py-3 text-center font-semibold">
                    <RoleBadge role={r} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {ALL_PERMISSIONS.map((perm) => (
                <tr key={perm} className="transition hover:bg-white/[0.02]">
                  <td className="py-3 pr-4 font-medium text-[#E2E8F0]">{perm}</td>
                  {ROLES.map((r) => {
                    const granted = ROLE_PERMISSIONS[r].includes(perm);
                    return (
                      <td key={r} className="px-4 py-3 text-center">
                        {granted ? (
                          <span className="inline-flex h-6 w-6 items-center justify-center rounded-full border border-[#22D3EE]/35 bg-[#22D3EE]/12 text-[#22D3EE]">
                            <Check size={13} aria-label={`${r} granted ${perm}`} />
                          </span>
                        ) : (
                          <span className="inline-flex h-6 w-6 items-center justify-center rounded-full border border-white/5 bg-white/[0.02] text-[#475569]">
                            <X size={12} aria-label={`${r} denied ${perm}`} />
                          </span>
                        )}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Modals */}
      <AnimatePresence>
        {modal?.type === "add" && (
          <Modal key="add" title="Provision New Operator" onClose={closeModal}>
            <AddUserForm onSubmit={addUser} onCancel={closeModal} />
          </Modal>
        )}
        {modal?.type === "edit" && (
          <Modal key="edit" title="Assign Role" onClose={closeModal}>
            <EditRoleForm
              user={modal.user}
              onSubmit={(role) => updateRole(modal.user.id, role)}
              onCancel={closeModal}
            />
          </Modal>
        )}
        {modal?.type === "view" && (
          <Modal key="view" title="Granted Scopes" onClose={closeModal}>
            <PermissionsView user={modal.user} />
          </Modal>
        )}
      </AnimatePresence>

      {/* Toast */}
      <div role="status" aria-live="polite" className="pointer-events-none fixed bottom-6 right-6 z-50">
        <AnimatePresence>
          {toast && (
            <motion.div
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 14 }}
              className="cyber-glass flex items-center gap-2 rounded-xl border border-[#22D3EE]/40 px-4 py-3 text-xs font-semibold text-white shadow-2xl"
            >
              <Check size={15} className="text-[#22D3EE]" aria-hidden="true" /> {toast}
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </section>
  );
}
