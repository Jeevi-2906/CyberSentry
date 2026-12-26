import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  LayoutDashboard,
  Search,
  Dna,
  GitCompare,
  Share2,
  FileWarning,
  Upload,
  Cpu,
  Globe,
  ShieldAlert,
  CreditCard,
  Gauge,
  UserCheck,
  Bell,
  ShieldCheck,
  FileText,
  Scale,
  Activity,
  Settings,
  LogOut,
  Shield,
} from 'lucide-react'
import { useAuth } from '../hooks/useAuth'

const NAV_GROUPS = [
  {
    title: 'Command',
    items: [
      { to: '/', label: 'Dashboard', icon: LayoutDashboard },
      { to: '/alerts', label: 'Alerts', icon: Bell },
    ],
  },
  {
    title: 'Complaints & Indicators',
    items: [
      { to: '/complaints', label: 'Complaint Management', icon: FileWarning },
      { to: '/ncrp-upload', label: 'Upload NCRP Data', icon: Upload },
      { to: '/indicators', label: 'Indicator Intelligence', icon: Cpu },
    ],
  },
  {
    title: 'Investigation & Risk',
    items: [
      { to: '/investigate', label: 'Website Investigation', icon: Search },
      { to: '/domain-intel', label: 'Domain Intelligence', icon: Globe },
      { to: '/blacklist', label: 'Blacklist Intelligence', icon: ShieldAlert },
      { to: '/payment-intel', label: 'Payment Intelligence', icon: CreditCard },
      { to: '/scam-dna', label: 'Scam DNA Analysis', icon: Dna },
      { to: '/compare', label: 'Website Comparison', icon: GitCompare },
      { to: '/risk-assessment', label: 'Website Risk Assessment', icon: Gauge },
      { to: '/network', label: 'Fraud Network', icon: Share2 },
    ],
  },
  {
    title: 'Review, Legal & Ops',
    items: [
      { to: '/verification', label: 'Officer Verification', icon: UserCheck },
      { to: '/evidence', label: 'Evidence Vault', icon: ShieldCheck },
      { to: '/reports', label: 'Investigation Reports', icon: FileText },
      { to: '/notices', label: 'Draft Legal Notices', icon: Scale },
      { to: '/monitoring', label: 'Website Monitoring', icon: Activity },
      { to: '/settings', label: 'User & System Settings', icon: Settings },
    ],
  },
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
      <aside className="w-64 shrink-0 bg-navy-900 border-r border-slate-800 flex flex-col max-h-screen sticky top-0">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center gap-3">
          <div className="p-2 rounded-md bg-cyan-500/15 border border-cyan-500/40 text-cyan-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-white">CyberSentry</h1>
            <p className="text-[11px] text-cyan-400">Cyber Intelligence Unit</p>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-4 overflow-y-auto">
          {NAV_GROUPS.map((grp) => (
            <div key={grp.title}>
              <p className="px-3 mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                {grp.title}
              </p>
              <div className="space-y-0.5">
                {grp.items.map(({ to, label, icon: Icon }) => (
                  <NavLink
                    key={to}
                    to={to}
                    end={to === '/'}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition-colors ${
                        isActive
                          ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                          : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                      }`
                    }
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" />
                    <span className="truncate">{label}</span>
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-3 border-t border-slate-800 space-y-2">
          <div className="px-3 py-2 rounded-md bg-navy-950 border border-slate-800">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-semibold text-slate-200 truncate">{officer?.full_name}</p>
              {officer?.is_demo && (
                <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-300 border border-blue-500/30">
                  {officer?.role_code?.toUpperCase() || 'DEMO'}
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
            <span className="text-cyan-400 font-semibold">CyberSentry</span> — Agentic AI for Cyber Patrolling &amp; Digital Intelligence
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
