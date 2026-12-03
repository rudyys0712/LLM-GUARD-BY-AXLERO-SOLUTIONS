import { useEffect, useState } from "react";
import { LayoutDashboard, ScrollText, Settings2 } from "lucide-react";

import Sidebar from "./components/Sidebar";
import Topbar from "./components/Topbar";
import Dashboard from "./pages/Dashboard";
import Logs from "./pages/Logs";
import Settings from "./pages/Settings";

// Passed to Sidebar in place of its default NAV_ITEMS.
const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "logs", label: "Logs", icon: ScrollText },
  { id: "settings", label: "Settings", icon: Settings2 },
];

// Settings.jsx brings its own padding and full-height background; the others do not.
const PAGES = {
  dashboard: { title: "Dashboard", Component: Dashboard, padded: true },
  logs: { title: "Logs", Component: Logs, padded: true },
  settings: { title: "Configuration", Component: Settings, padded: false },
};

function NotFound({ onBack }) {
  return (
    <div className="rounded-2xl border border-white/5 bg-[#111827] p-8 text-center">
      <h2 className="text-xl font-semibold text-[#F8FAFC]">Page not found</h2>
      <p className="mt-2 text-sm text-[#94A3B8]">The selected page does not exist.</p>
      <button
        type="button"
        onClick={onBack}
        className="mt-5 rounded-lg bg-[#8B5CF6] px-4 py-2 text-sm font-semibold text-white focus-visible:ring-2 focus-visible:ring-[#22D3EE]"
      >
        Back to Dashboard
      </button>
    </div>
  );
}

export default function App() {
  const [activePage, setActivePage] = useState("dashboard");

  // Own-property check so ids such as "toString" also reach the fallback.
  const page = Object.hasOwn(PAGES, activePage) ? PAGES[activePage] : null;
  const Page = page?.Component;

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [activePage]);

  return (
    <div className="flex min-h-screen w-full bg-[#0B0F1A] text-[#F8FAFC]">
      <Sidebar items={NAV_ITEMS} activeItem={activePage} onNavigate={setActivePage} />

      {/* z-0 keeps the Settings page's fixed bottom bar beneath the desktop sidebar. */}
      <div className="relative z-0 flex min-w-0 flex-1 flex-col">
        <Topbar title={page?.title ?? "Not Found"} />

        <main className={page && !page.padded ? "flex-1" : "flex-1 p-4 sm:p-6 lg:p-8"}>
          {Page ? <Page /> : <NotFound onBack={() => setActivePage("dashboard")} />}
        </main>
      </div>
    </div>
  );
}
