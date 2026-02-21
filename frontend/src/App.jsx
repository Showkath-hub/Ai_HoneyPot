import { useState } from 'react';
import { Dashboard } from './components/Dashboard';
import { AttackerProfiles } from './components/AttackerProfiles';
import { ThreatReport } from './components/ThreatReport';
import { HoneypotStatus } from './components/HoneypotStatus';
import {
  LayoutDashboard, Users, FileWarning,
  Server, Shield, ChevronLeft, ChevronRight
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'SOC Dashboard', icon: LayoutDashboard },
  { id: 'attackers', label: 'Attacker Profiles', icon: Users },
  { id: 'threats', label: 'Threat Reports', icon: FileWarning },
  { id: 'honeypots', label: 'Honeypot Status', icon: Server },
];

function App() {
  const [page, setPage] = useState('dashboard');
  const [selectedIp, setSelectedIp] = useState(null);
  const [sidebarOpen, setSidebarOpen] = useState(true);

  const renderPage = () => {
    switch (page) {
      case 'dashboard': return <Dashboard onSelectIP={(ip) => { setSelectedIp(ip); setPage('threats'); }} />;
      case 'attackers': return <AttackerProfiles onSelect={(ip) => { setSelectedIp(ip); setPage('threats'); }} />;
      case 'threats': return <ThreatReport ip={selectedIp} onBack={() => setPage('attackers')} />;
      case 'honeypots': return <HoneypotStatus />;
      default: return <Dashboard />;
    }
  };

  return (
    <div className="dark min-h-screen bg-[#0a0e1a] text-white flex">
      {/* Sidebar */}
      <aside className={`${sidebarOpen ? 'w-56' : 'w-16'} transition-all duration-300 bg-[#0d1424] border-r border-[#1e2d4a] flex flex-col shrink-0`}>
        {/* Logo */}
        <div className="flex items-center gap-3 p-4 border-b border-[#1e2d4a]">
          <div className="w-8 h-8 bg-cyan-500 rounded-lg flex items-center justify-center shrink-0">
            <Shield size={18} className="text-black" />
          </div>
          {sidebarOpen && (
            <div>
              <div className="text-sm font-bold text-cyan-400">HoneyPot</div>
              <div className="text-[10px] text-gray-500">v2.0 · AI-Powered</div>
            </div>
          )}
        </div>

        {/* Nav */}
        <nav className="flex-1 p-2 space-y-1 mt-2">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setPage(id)}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition-all ${page === id
                  ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                  : 'text-gray-400 hover:bg-white/5 hover:text-white'
                }`}
            >
              <Icon size={18} className="shrink-0" />
              {sidebarOpen && <span>{label}</span>}
            </button>
          ))}
        </nav>

        {/* Collapse toggle */}
        <button
          onClick={() => setSidebarOpen(!sidebarOpen)}
          className="p-3 text-gray-500 hover:text-gray-300 flex justify-center border-t border-[#1e2d4a]"
        >
          {sidebarOpen ? <ChevronLeft size={18} /> : <ChevronRight size={18} />}
        </button>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-auto">
        {renderPage()}
      </main>
    </div>
  );
}

export default App;
