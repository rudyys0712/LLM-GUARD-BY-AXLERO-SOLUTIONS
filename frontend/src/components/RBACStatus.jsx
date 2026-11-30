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
} from "lucide-react";

const ROLES = ["Admin", "Security Analyst", "Developer", "Viewer"];

const ROLE_STYLES = {
  Admin: { color: "#8B5CF6", bg: "rgba(139,92,246,0.15)" },
  "Security Analyst": { color: "#22D3EE", bg: "rgba(34,211,238,0.12)" },
  Developer: { color: "#34D399", bg: "rgba(52,211,153,0.12)" },
  Viewer: { color: "#94A3B8", bg: "rgba(148,163,184,0.14)" },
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

const cardClass =
  "rounded-2xl border border-white/5 bg-[#111827] shadow-[0_8px_30px_rgba(0,0,0,0.35)]";

function RoleBadge({ role }) {
  const s = ROLE_STYLES[role];
  return (
    <span
      className="inline-flex items-center rounded-full px-2.5 py-1 text-xs font-medium whitespace-nowrap"
      style={{ color: s.color, backgroundColor: s.bg }}
    >
      {role}
    </span>
  );
}

function StatusBadge({ status }) {
  const active = status === "Active";
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium"
      style={{
        color: active ? "#34D399" : "#F87171",
        backgroundColor: active ? "rgba(52,211,153,0.12)" : "rgba(248,113,113,0.12)",
      }}
    >
      <span
        className="h-1.5 w-1.5 rounded-full"
        style={{ backgroundColor: active ? "#34D399" : "#F87171" }}
      />
      {status}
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
      className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-xs font-semibold text-[#F8FAFC]"
      style={{ background: "linear-gradient(135deg,#8B5CF6,#22D3EE)" }}
    >
      {initials}
    </div>
  );
}

function SummaryCard({ icon: Icon, label, value, accent }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      whileHover={{ y: -2 }}
      className={`${cardClass} flex items-center gap-4 p-5`}
    >
      <div
        className="flex h-11 w-11 items-center justify-center rounded-xl"
        style={{ backgroundColor: `${accent}22`, color: accent }}
      >
        <Icon size={22} aria-hidden="true" />
      </div>
      <div>
        <p className="text-sm text-[#94A3B8]">{label}</p>
        <p className="text-2xl font-bold text-[#F8FAFC]">{value}</p>
      </div>
    </motion.div>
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
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      onClick={onClose}
    >
      <motion.div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="w-full max-w-md rounded-2xl border border-white/10 bg-[#111827] p-6 shadow-[0_20px_60px_rgba(139,92,246,0.25)]"
        initial={{ opacity: 0, scale: 0.95, y: 10 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={{ opacity: 0, scale: 0.95, y: 10 }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-5 flex items-center justify-between">
          <h3 className="text-lg font-semibold text-[#F8FAFC]">{title}</h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="rounded-lg p-1.5 text-[#94A3B8] transition hover:bg-white/5 hover:text-[#F8FAFC] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#8B5CF6]"
          >
            <X size={18} />
          </button>
        </div>
        {children}
      </motion.div>
    </motion.div>
  );
}

const inputClass =
  "w-full rounded-xl border border-white/10 bg-[#0B0F1A] px-3 py-2.5 text-sm text-[#F8FAFC] placeholder-[#94A3B8] focus:border-[#8B5CF6] focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/40";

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
        <label htmlFor="rbac-name" className="mb-1.5 block text-sm text-[#94A3B8]">
          Full name
        </label>
        <input id="rbac-name" className={inputClass} value={name} onChange={(e) => setName(e.target.value)} placeholder="Jane Doe" autoFocus />
      </div>
      <div>
        <label htmlFor="rbac-email" className="mb-1.5 block text-sm text-[#94A3B8]">
          Email
        </label>
        <input id="rbac-email" type="email" className={inputClass} value={email} onChange={(e) => setEmail(e.target.value)} placeholder="jane@llmguard.io" />
      </div>
      <div>
        <label htmlFor="rbac-role" className="mb-1.5 block text-sm text-[#94A3B8]">
          Role
        </label>
        <select id="rbac-role" className={inputClass} value={role} onChange={(e) => setRole(e.target.value)}>
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>
      </div>
      {error && (
        <p role="alert" className="text-sm text-[#F87171]">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-3 pt-2">
        <button type="button" onClick={onCancel} className="rounded-xl border border-white/10 px-4 py-2 text-sm text-[#94A3B8] transition hover:bg-white/5 hover:text-[#F8FAFC] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#8B5CF6]">
          Cancel
        </button>
        <button type="submit" className="rounded-xl bg-[#8B5CF6] px-4 py-2 text-sm font-medium text-white shadow-[0_0_20px_rgba(139,92,246,0.4)] transition hover:bg-[#7C3AED] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE]">
          Add User
        </button>
      </div>
    </form>
  );
}

function EditRoleForm({ user, onSubmit, onCancel }) {
  const [role, setRole] = useState(user.role);
  return (
    <div>
      <p className="mb-4 text-sm text-[#94A3B8]">
        Change the role for <span className="font-medium text-[#F8FAFC]">{user.name}</span>.
      </p>
      <fieldset className="space-y-2">
        <legend className="sr-only">Select role</legend>
        {ROLES.map((r) => (
          <label
            key={r}
            className={`flex cursor-pointer items-center justify-between rounded-xl border px-4 py-3 transition ${
              role === r ? "border-[#8B5CF6] bg-[#8B5CF6]/10" : "border-white/10 hover:bg-white/5"
            }`}
          >
            <span className="flex items-center gap-3">
              <input type="radio" name="edit-role" value={r} checked={role === r} onChange={() => setRole(r)} className="accent-[#8B5CF6]" />
              <span className="text-sm text-[#F8FAFC]">{r}</span>
            </span>
            <span className="text-xs text-[#94A3B8]">{ROLE_PERMISSIONS[r].length} permissions</span>
          </label>
        ))}
      </fieldset>
      <div className="flex justify-end gap-3 pt-5">
        <button type="button" onClick={onCancel} className="rounded-xl border border-white/10 px-4 py-2 text-sm text-[#94A3B8] transition hover:bg-white/5 hover:text-[#F8FAFC] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#8B5CF6]">
          Cancel
        </button>
        <button type="button" onClick={() => onSubmit(role)} className="rounded-xl bg-[#8B5CF6] px-4 py-2 text-sm font-medium text-white shadow-[0_0_20px_rgba(139,92,246,0.4)] transition hover:bg-[#7C3AED] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE]">
          Save Role
        </button>
      </div>
    </div>
  );
}

function PermissionsView({ user }) {
  const granted = ROLE_PERMISSIONS[user.role];
  return (
    <div>
      <div className="mb-4 flex items-center gap-3">
        <Avatar name={user.name} />
        <div>
          <p className="text-sm font-medium text-[#F8FAFC]">{user.name}</p>
          <RoleBadge role={user.role} />
        </div>
      </div>
      <ul className="space-y-2">
        {ALL_PERMISSIONS.map((p) => {
          const has = granted.includes(p);
          return (
            <li key={p} className="flex items-center justify-between rounded-xl border border-white/5 bg-[#0B0F1A] px-4 py-2.5 text-sm">
              <span className={has ? "text-[#F8FAFC]" : "text-[#94A3B8]"}>{p}</span>
              {has ? (
                <Check size={16} className="text-[#22D3EE]" aria-label="Granted" />
              ) : (
                <X size={16} className="text-[#94A3B8]/60" aria-label="Not granted" />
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
    "flex w-full items-center gap-2.5 px-3 py-2 text-left text-sm text-[#F8FAFC] transition hover:bg-white/5 focus:bg-white/5 focus:outline-none";

  return (
    <div className="relative inline-block" ref={ref}>
      <button
        type="button"
        onClick={onToggle}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`Actions for ${user.name}`}
        className="rounded-lg p-2 text-[#94A3B8] transition hover:bg-white/5 hover:text-[#F8FAFC] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#8B5CF6]"
      >
        <MoreVertical size={18} />
      </button>
      <AnimatePresence>
        {open && (
          <motion.div
            role="menu"
            initial={{ opacity: 0, scale: 0.95, y: -4 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: -4 }}
            transition={{ duration: 0.12 }}
            className="absolute right-0 z-20 mt-1 w-48 overflow-hidden rounded-xl border border-white/10 bg-[#0B0F1A] py-1 shadow-[0_12px_40px_rgba(0,0,0,0.6)]"
          >
            <button role="menuitem" type="button" className={item} onClick={onEdit}>
              <Pencil size={15} className="text-[#8B5CF6]" /> Edit Role
            </button>
            <button role="menuitem" type="button" className={item} onClick={onView}>
              <Eye size={15} className="text-[#22D3EE]" /> View Permissions
            </button>
            <button role="menuitem" type="button" className={item} onClick={onToggleStatus}>
              {user.status === "Active" ? (
                <>
                  <UserX size={15} className="text-[#F87171]" /> Suspend User
                </>
              ) : (
                <>
                  <UserCheck size={15} className="text-[#34D399]" /> Reactivate User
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
  const [modal, setModal] = useState(null); // { type: 'add' | 'edit' | 'view', user? }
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

  const stats = useMemo(() => {
    const roles = new Set(users.map((u) => u.role));
    return {
      total: users.length,
      roles: roles.size,
      privileged: users.filter((u) => u.role === "Admin" || u.role === "Security Analyst").length,
    };
  }, [users]);

  const closeModal = () => setModal(null);
  const closeMenu = () => setMenuId(null);

  const addUser = ({ name, email, role }) => {
    setUsers((prev) => [
      { id: Date.now(), name, email, role, lastActive: "Just now", status: "Active" },
      ...prev,
    ]);
    closeModal();
    showToast(`${name} was added as ${role}.`);
  };

  const updateRole = (id, role) => {
    setUsers((prev) => prev.map((u) => (u.id === id ? { ...u, role } : u)));
    closeModal();
    showToast("Role updated successfully.");
  };

  const toggleStatus = (id) => {
    setUsers((prev) =>
      prev.map((u) => (u.id === id ? { ...u, status: u.status === "Active" ? "Suspended" : "Active" } : u))
    );
    closeMenu();
  };

  const selectClass =
    "rounded-xl border border-white/10 bg-[#0B0F1A] px-3 py-2.5 text-sm text-[#F8FAFC] focus:border-[#8B5CF6] focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/40";

  return (
    <section aria-labelledby="rbac-heading" className="space-y-6 bg-[#0B0F1A] text-[#F8FAFC]">
      {/* Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 id="rbac-heading" className="flex items-center gap-2 text-xl font-bold">
            <KeyRound size={22} className="text-[#8B5CF6]" aria-hidden="true" />
            Role-Based Access Control
          </h2>
          <p className="mt-1 text-sm text-[#94A3B8]">Manage who can access and configure the LLM-Guard firewall.</p>
        </div>
        <button
          type="button"
          onClick={() => setModal({ type: "add" })}
          className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#8B5CF6] px-4 py-2.5 text-sm font-medium text-white shadow-[0_0_24px_rgba(139,92,246,0.45)] transition hover:bg-[#7C3AED] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE]"
        >
          <Plus size={18} aria-hidden="true" /> Add User
        </button>
      </div>

      {/* Summary */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <SummaryCard icon={Users} label="Total Users" value={stats.total} accent="#8B5CF6" />
        <SummaryCard icon={ShieldCheck} label="Active Roles" value={stats.roles} accent="#22D3EE" />
        <SummaryCard icon={Crown} label="Privileged Users" value={stats.privileged} accent="#F59E0B" />
      </div>

      {/* Table card */}
      <div className={`${cardClass} overflow-hidden`}>
        <div className="flex flex-col gap-3 border-b border-white/5 p-4 lg:flex-row lg:items-center">
          <div className="relative flex-1">
            <Search size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[#94A3B8]" aria-hidden="true" />
            <label htmlFor="rbac-search" className="sr-only">
              Search users
            </label>
            <input
              id="rbac-search"
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by name or email..."
              className={`${inputClass} pl-9`}
            />
          </div>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
            <Filter size={16} className="hidden text-[#94A3B8] sm:block" aria-hidden="true" />
            <label htmlFor="rbac-role-filter" className="sr-only">
              Filter by role
            </label>
            <select id="rbac-role-filter" value={roleFilter} onChange={(e) => setRoleFilter(e.target.value)} className={selectClass}>
              <option value="All">All roles</option>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <label htmlFor="rbac-status-filter" className="sr-only">
              Filter by status
            </label>
            <select id="rbac-status-filter" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className={selectClass}>
              <option value="All">All statuses</option>
              <option value="Active">Active</option>
              <option value="Suspended">Suspended</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px] text-left text-sm">
            <caption className="sr-only">User access management</caption>
            <thead>
              <tr className="border-b border-white/5 text-xs uppercase tracking-wider text-[#94A3B8]">
                {["User", "Email", "Assigned Role", "Permissions", "Last Active", "Status", "Actions"].map((h) => (
                  <th key={h} scope="col" className={`px-4 py-3 font-medium ${h === "Actions" ? "text-right" : ""}`}>
                    {h}
                  </th>
                ))}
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
                    className="border-b border-white/5 transition hover:bg-white/[0.03]"
                  >
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-3">
                        <Avatar name={u.name} />
                        <span className="font-medium text-[#F8FAFC]">{u.name}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-[#94A3B8]">{u.email}</td>
                    <td className="px-4 py-3">
                      <RoleBadge role={u.role} />
                    </td>
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => setModal({ type: "view", user: u })}
                        className="rounded-md text-[#22D3EE] underline-offset-2 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE]"
                      >
                        {ROLE_PERMISSIONS[u.role].length} of {ALL_PERMISSIONS.length}
                      </button>
                    </td>
                    <td className="px-4 py-3 text-[#94A3B8]">{u.lastActive}</td>
                    <td className="px-4 py-3">
                      <StatusBadge status={u.status} />
                    </td>
                    <td className="px-4 py-3 text-right">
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
            <p className="px-4 py-10 text-center text-sm text-[#94A3B8]">No users match your filters.</p>
          )}
        </div>
        <div className="border-t border-white/5 px-4 py-3 text-xs text-[#94A3B8]" aria-live="polite">
          Showing {filtered.length} of {users.length} users
        </div>
      </div>

      {/* Permissions overview */}
      <div className={`${cardClass} p-5`}>
        <h3 className="mb-1 text-base font-semibold">Permissions Overview</h3>
        <p className="mb-4 text-sm text-[#94A3B8]">What each role can do across the platform.</p>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
          {ROLES.map((r) => (
            <div key={r} className="rounded-xl border border-white/5 bg-[#0B0F1A] p-4">
              <div className="mb-3 flex items-center justify-between">
                <RoleBadge role={r} />
                <span className="text-xs text-[#94A3B8]">{ROLE_PERMISSIONS[r].length}/{ALL_PERMISSIONS.length}</span>
              </div>
              <div
                className="mb-3 h-1.5 overflow-hidden rounded-full bg-white/5"
                role="progressbar"
                aria-label={`${r} permission coverage`}
                aria-valuemin={0}
                aria-valuemax={ALL_PERMISSIONS.length}
                aria-valuenow={ROLE_PERMISSIONS[r].length}
              >
                <motion.div
                  className="h-full rounded-full"
                  style={{ backgroundColor: ROLE_STYLES[r].color }}
                  initial={{ width: 0 }}
                  animate={{ width: `${(ROLE_PERMISSIONS[r].length / ALL_PERMISSIONS.length) * 100}%` }}
                  transition={{ duration: 0.7 }}
                />
              </div>
              <ul className="space-y-1.5">
                {ROLE_PERMISSIONS[r].map((p) => (
                  <li key={p} className="flex items-center gap-2 text-xs text-[#94A3B8]">
                    <Check size={12} className="shrink-0 text-[#22D3EE]" aria-hidden="true" /> {p}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>

      {/* Modals */}
      <AnimatePresence>
        {modal?.type === "add" && (
          <Modal key="add" title="Add New User" onClose={closeModal}>
            <AddUserForm onSubmit={addUser} onCancel={closeModal} />
          </Modal>
        )}
        {modal?.type === "edit" && (
          <Modal key="edit" title="Edit Role" onClose={closeModal}>
            <EditRoleForm user={modal.user} onSubmit={(role) => updateRole(modal.user.id, role)} onCancel={closeModal} />
          </Modal>
        )}
        {modal?.type === "view" && (
          <Modal key="view" title="User Permissions" onClose={closeModal}>
            <PermissionsView user={modal.user} />
          </Modal>
        )}
      </AnimatePresence>

      {/* Toast */}
      <div role="status" aria-live="polite" className="pointer-events-none fixed bottom-6 right-6 z-50">
        <AnimatePresence>
          {toast && (
            <motion.div
              initial={{ opacity: 0, y: 16 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 16 }}
              className="flex items-center gap-2 rounded-xl border border-[#22D3EE]/30 bg-[#111827] px-4 py-3 text-sm text-[#F8FAFC] shadow-[0_12px_40px_rgba(0,0,0,0.6)]"
            >
              <Check size={16} className="text-[#22D3EE]" aria-hidden="true" /> {toast}
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </section>
  );
}
