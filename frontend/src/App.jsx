import { useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  CommandCenterProvider,
  useCommandCenter,
} from "./context/CommandCenterContext";
import ParticleNetwork from "./components/ParticleNetwork";
import Sidebar, { NAV_ITEMS } from "./components/Sidebar";
import Topbar from "./components/Topbar";
import ApiKeyModal from "./components/ApiKeyModal";
import Dashboard from "./pages/Dashboard";
import BlockedPrompts from "./components/BlockedPrompts";
import Logs from "./pages/Logs";
import RBACStatus from "./components/RBACStatus";
import Settings from "./pages/Settings";

const PAGES = {
  overview: { title: "Command Center", Component: Dashboard },
  "blocked-prompts": { title: "Blocked Prompts", Component: BlockedPrompts },
  "siem-logs": { title: "SIEM Logs", Component: Logs },
  rbac: { title: "RBAC Management", Component: RBACStatus },
  "firewall-settings": { title: "Firewall Settings", Component: Settings },
};

function CommandCenterShell() {
  const {
    activePage,
    setActivePage,
    firewallActive,
    apiKey,
    blockedPrompts,
    siemLogs,
  } = useCommandCenter();

  const [authModalOpen, setAuthModalOpen] = useState(false);

  const page = Object.hasOwn(PAGES, activePage) ? PAGES[activePage] : PAGES.overview;
  const Page = page.Component;

  const badges = {
    blocked: blockedPrompts.filter((p) => p.status !== "Resolved").length,
    siem: siemLogs.filter((l) => l.status === "Open").length,
  };

  return (
    <div className="relative min-h-screen w-full text-[#F8FAFC]">
      {/* Signature Animated Particle Network (fixed behind everything, pointer-events-none) */}
      <ParticleNetwork />

      {/* Foreground Command Center Layout */}
      <div className="relative z-10 flex min-h-screen w-full">
        <Sidebar
          items={NAV_ITEMS}
          activeItem={activePage}
          onNavigate={setActivePage}
          firewallActive={firewallActive}
          apiKeyConfigured={Boolean(apiKey)}
          badges={badges}
          onOpenAuthModal={() => setAuthModalOpen(true)}
        />

        <div className="flex min-w-0 flex-1 flex-col">
          <Topbar
            title={page.title}
            onOpenAuthModal={() => setAuthModalOpen(true)}
          />

          <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6 lg:p-8">
            <AnimatePresence mode="wait">
              <motion.div
                key={activePage}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -8 }}
                transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
              >
                <Page />
              </motion.div>
            </AnimatePresence>
          </main>
        </div>
      </div>

      <ApiKeyModal open={authModalOpen} onClose={() => setAuthModalOpen(false)} />
    </div>
  );
}

export default function App() {
  return (
    <CommandCenterProvider>
      <CommandCenterShell />
    </CommandCenterProvider>
  );
}
