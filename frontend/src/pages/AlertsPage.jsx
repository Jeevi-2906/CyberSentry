import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Bell, Check, GitCompare } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'

export function AlertsPage() {
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()

  const loadAlerts = () => {
    setLoading(true)
    api
      .listAlerts()
      .then((res) => setAlerts(res.alerts || []))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    loadAlerts()
  }, [])

  const handleAck = async (id) => {
    await api.acknowledgeAlert(id)
    loadAlerts()
  }

  if (loading) return <div className="text-sm text-slate-400">Loading high-risk similarity alerts...</div>

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <Bell className="w-5 h-5 text-orange-400" /> Cyber Patrolling Similarity Alerts
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Automated alerts generated when a scanned website exhibits high Scam DNA overlap or shared payment/contact identifiers
        </p>
      </div>

      {alerts.length === 0 ? (
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-6 text-sm text-slate-400">
          No alerts recorded yet. Scan the sample websites to trigger cross-domain similarity alerts.
        </div>
      ) : (
        <div className="space-y-3">
          {alerts.map((a) => (
            <div key={a.id} className="bg-navy-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1.5 max-w-3xl">
                <div className="flex items-center gap-2.5">
                  <RiskBadge level={a.severity} />
                  <span className="font-mono text-xs text-slate-400">{a.alert_code}</span>
                  {a.similarity_score !== null && (
                    <span className="text-xs font-mono text-cyan-400">{a.similarity_score}% Similarity</span>
                  )}
                  <span className="text-[11px] text-slate-500 font-mono">{a.created_at?.slice(0, 19)}</span>
                </div>
                <h3 className="text-sm font-semibold text-white">{a.title}</h3>
                <p className="text-xs text-slate-300">{a.description}</p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => navigate('/compare')}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
                >
                  <GitCompare className="w-3.5 h-3.5" /> Inspect Comparison
                </button>
                {a.is_acknowledged ? (
                  <span className="px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-xs">
                    Acknowledged
                  </span>
                ) : (
                  <button
                    onClick={() => handleAck(a.id)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-xs text-white font-medium"
                  >
                    <Check className="w-3.5 h-3.5" /> Acknowledge
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
