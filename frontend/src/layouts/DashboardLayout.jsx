import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  LayoutDashboard,
  Search,
  Dna,
  GitCompare,
  Share2,
  FileWarning,
  Bell,
  ShieldCheck,
  FileText,
  Settings,
  LogOut,
  Shield,
} from 'lucide-react'
import { useAuth } from '../hooks/useAuth'

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/investigate', label: 'Website Investigation', icon: Search },
  { to: '/scam-dna', label: 'Scam DNA Analysis', icon: Dna },
  { to: '/compare', label: 'Website Comparison', icon: GitCompare },
  { to: '/network', label: 'Fraud Network', icon: Share2 },
  { to: '/complaints', label: 'Complaint Correlation', icon: FileWarning },
  { to: '/alerts', label: 'Alerts', icon: Bell },
  { to: '/evidence', label: 'Evidence Vault', icon: ShieldCheck },
  { to: '/reports', label: 'Investigation Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
]

export function DashboardLayout() {
  const { officer, logout } = useAuth()
  const navigate = useNavigate()

  const handleLogout = async () => {
    await logout()
    navigate('/login')
  }

  return (
    <div className="min-h-screen bg-navy-950 text-slate-100 flex">
      <aside className="w-64 shrink-0 bg-navy-900 border-r border-slate-800 flex flex-col">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center gap-3">
          <div className="p-2 rounded-md bg-cyan-500/15 border border-cyan-500/40 text-cyan-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-white">ScamTrace AI</h1>
            <p className="text-[11px] text-cyan-400">Cyber Intelligence Unit</p>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="p-3 border-t border-slate-800 space-y-2">
          <div className="px-3 py-2 rounded-md bg-navy-950 border border-slate-800">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-semibold text-slate-200 truncate">{officer?.full_name}</p>
              {officer?.is_demo && (
                <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-300 border border-blue-500/30">
                  DEMO
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-400 font-mono mt-0.5">{officer?.badge_number}</p>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-white bg-slate-800/70 hover:bg-slate-800 border border-slate-700"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-800 bg-navy-900/70 px-6 flex items-center justify-between">
          <p className="text-xs text-slate-400 tracking-wide">
            <span className="text-cyan-400 font-semibold">ScamTrace AI</span> — Detect Connections. Discover Campaigns. Protect Citizens.
          </p>
          <span className="text-xs font-mono text-slate-400">TN Police Hackathon 2026</span>
        </header>
        <main className="flex-1 p-6 overflow-y-auto">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
