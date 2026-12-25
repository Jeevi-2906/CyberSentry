import { useEffect, useState } from 'react'
import { Settings as SettingsIcon, Shield, LogOut } from 'lucide-react'
import { api } from '../services/api'
import { useAuth } from '../hooks/useAuth'

export function SettingsPage() {
  const [summary, setSummary] = useState(null)
  const { logout } = useAuth()

  useEffect(() => {
    api.settingsSummary().then(setSummary).catch(() => {})
  }, [])

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <SettingsIcon className="w-5 h-5 text-cyan-400" /> System &amp; Investigation Settings
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Officer session details, Scam DNA factor weights, risk thresholds, and sandbox safety policies
        </p>
      </div>

      {summary && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" /> Authorised Officer Profile
            </h3>
            <div className="space-y-1.5 text-slate-300">
              <div>Name: <span className="text-white font-semibold">{summary.officer.full_name}</span></div>
              <div>Username: <span className="font-mono text-cyan-300">{summary.officer.username}</span></div>
              <div>Badge Number: <span className="font-mono">{summary.officer.badge_number}</span></div>
              <div>Department: {summary.officer.department}</div>
              <div>Account Type: {summary.officer.is_demo ? 'Demonstration Account' : 'Standard Officer'}</div>
            </div>
            <button
              onClick={logout}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-red-500/15 hover:bg-red-500/25 border border-red-500/40 text-red-300 text-xs font-semibold mt-2"
            >
              <LogOut className="w-3.5 h-3.5" /> Logout Session
            </button>
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">Scam DNA Weighted Formula</h3>
            <div className="grid grid-cols-2 gap-2 font-mono">
              {Object.entries(summary.dna_weights).map(([k, w]) => (
                <div key={k} className="bg-navy-950 border border-slate-800 rounded p-2 flex justify-between">
                  <span className="uppercase text-slate-400">{k}</span>
                  <span className="text-cyan-300">{Math.round(w * 100)}%</span>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">Risk Assessment Thresholds</h3>
            <div className="grid grid-cols-2 gap-2 font-mono">
              <div className="bg-navy-950 border border-red-500/30 rounded p-2 text-red-300">Critical: 80 - 100</div>
              <div className="bg-navy-950 border border-orange-500/30 rounded p-2 text-orange-300">High: 60 - 79</div>
              <div className="bg-navy-950 border border-yellow-500/30 rounded p-2 text-yellow-300">Medium: 30 - 59</div>
              <div className="bg-navy-950 border border-green-500/30 rounded p-2 text-green-300">Low: 0 - 29</div>
            </div>
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-2 text-xs">
            <h3 className="text-sm font-semibold text-white">Active Sandbox Safety Guardrails</h3>
            {Object.entries(summary.safety_controls).map(([k, v]) => (
              <div key={k} className="flex justify-between border-b border-slate-800/70 py-1.5 font-mono">
                <span className="text-slate-400">{k}</span>
                <span className="text-emerald-400">{String(v)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
