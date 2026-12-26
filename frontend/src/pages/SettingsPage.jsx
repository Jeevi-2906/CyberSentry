import { useEffect, useState } from 'react'
import { Settings as SettingsIcon, Shield, LogOut } from 'lucide-react'
import { api } from '../services/api'
import { useAuth } from '../hooks/useAuth'

export function SettingsPage() {
  const [summary, setSummary] = useState(null)
  const [auditLogs, setAuditLogs] = useState([])
  const { logout } = useAuth()

  useEffect(() => {
    api.settingsSummary().then(setSummary).catch(() => {})
    api.listAuditLogs().then((r) => setAuditLogs(r.logs || [])).catch(() => {})
  }, [])

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <SettingsIcon className="w-5 h-5 text-cyan-400" /> User, RBAC &amp; System Settings
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Officer RBAC permissions, scoring versions, optional local LLM/threat-intel status, safety controls, and audit logs
        </p>
      </div>

      {summary && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" /> Authorised Officer Profile &amp; RBAC
            </h3>
            <div className="space-y-1.5 text-slate-300">
              <div>Name: <span className="text-white font-semibold">{summary.officer.full_name}</span></div>
              <div>Username: <span className="font-mono text-cyan-300">{summary.officer.username}</span></div>
              <div>Role Code: <span className="font-mono text-blue-300">{summary.officer.role_code}</span> ({summary.officer.role})</div>
              <div>Badge Number: <span className="font-mono">{summary.officer.badge_number}</span></div>
              <div>Permissions: <span className="font-mono text-emerald-300">{(summary.officer.permissions || []).join(', ')}</span></div>
            </div>
            <button
              onClick={logout}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-red-500/15 hover:bg-red-500/25 border border-red-500/40 text-red-300 text-xs font-semibold mt-2"
            >
              <LogOut className="w-3.5 h-3.5" /> Logout Session
            </button>
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">Integrations &amp; Scoring Versions</h3>
            <div className="space-y-2 font-mono">
              <div className="p-2 rounded bg-navy-950 border border-slate-800">Website Risk Version: {summary.risk_config?.scoring_version}</div>
              <div className="p-2 rounded bg-navy-950 border border-slate-800">Payment Risk Version: {summary.payment_risk_config?.scoring_version}</div>
              <div className="p-2 rounded bg-navy-950 border border-slate-800">Local LLM: {summary.integrations?.local_llm_status}</div>
              <div className="p-2 rounded bg-navy-950 border border-slate-800">External Threat Intel: {summary.integrations?.external_threat_intel_configured ? 'Configured' : 'Not configured (Local demo fallback active)'}</div>
            </div>
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-2 text-xs">
            <h3 className="text-sm font-semibold text-white">Active Sandbox &amp; Security Controls</h3>
            {Object.entries(summary.safety_controls).map(([k, v]) => (
              <div key={k} className="flex justify-between border-b border-slate-800/70 py-1.5 font-mono">
                <span className="text-slate-400">{k}</span>
                <span className="text-emerald-400">{String(v)}</span>
              </div>
            ))}
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-2 text-xs">
            <h3 className="text-sm font-semibold text-white">Recent Security Audit Log ({auditLogs.length})</h3>
            <div className="max-h-56 overflow-y-auto space-y-1.5 font-mono">
              {auditLogs.map((l) => (
                <div key={l.id} className="p-2 rounded bg-navy-950 border border-slate-800 text-[11px]">
                  <span className="text-cyan-300">{l.officer}</span> • <span className="text-white">{l.action}</span> • {l.target_type}:{l.target_id} ({l.created_at?.slice(0, 19)})
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
