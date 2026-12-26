import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Globe,
  AlertTriangle,
  Share2,
  ShieldAlert,
  FileWarning,
  Cpu,
  Activity,
  UserCheck,
  CreditCard,
  ExternalLink,
  Bell,
} from 'lucide-react'
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
} from 'recharts'
import { api } from '../services/api'
import { StatCard } from '../components/StatCard'
import { RiskBadge } from '../components/RiskBadge'
import { DisclaimerBanner } from '../components/DisclaimerBanner'

const RISK_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#22c55e',
}

export function DashboardPage() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const navigate = useNavigate()

  useEffect(() => {
    api
      .dashboardStats()
      .then(setData)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <div className="text-sm text-slate-400">Loading cyber intelligence metrics...</div>
  if (error) return <div className="text-sm text-red-400">Failed to load dashboard: {error}</div>

  const { kpis, charts, recent_investigations, recent_relationships, recent_alerts } = data

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Cyber Patrolling &amp; Intelligence Dashboard</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Live database metrics across complaints, indicators, websites, payment risk, officer verification, and monitoring
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => navigate('/ncrp-upload')}
            className="px-3.5 py-2 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-cyan-300"
          >
            Upload NCRP CSV/XLSX
          </button>
          <button
            onClick={() => navigate('/investigate')}
            className="px-4 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
          >
            + Investigate Websites
          </button>
        </div>
      </div>

      <DisclaimerBanner />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <StatCard label="Total Complaints" value={kpis.total_complaints} subtext="NCRP / demo records" icon={FileWarning} accent="blue" />
        <StatCard label="Extracted Indicators" value={kpis.total_extracted_indicators} subtext="URLs, UPI, phones, social" icon={Cpu} accent="cyan" />
        <StatCard label="Websites Investigated" value={kpis.total_websites_analysed} subtext={`${kpis.previously_reported_domains} previously reported`} icon={Globe} accent="cyan" />
        <StatCard label="Blacklist Matches" value={kpis.blacklisted_matches} subtext="Demo/threat-intel hits" icon={ShieldAlert} accent="red" />
        <StatCard label="Under Monitoring" value={kpis.websites_under_monitoring} subtext="Scheduled passive checks" icon={Activity} accent="blue" />
        <StatCard label="Pending Verification" value={kpis.pending_officer_verification} subtext="Awaiting officer review" icon={UserCheck} accent="yellow" />
        <StatCard label="High-Risk Websites" value={kpis.high_risk_websites} subtext="High or Critical risk" icon={AlertTriangle} accent="red" />
        <StatCard label="Payment Risk Alerts" value={kpis.payment_risk_alerts} subtext="High/Critical payment score" icon={CreditCard} accent="orange" />
        <StatCard label="Fraud Campaigns" value={kpis.fraud_campaigns_discovered} subtext="Persistent NetworkX clusters" icon={Share2} accent="blue" />
        <StatCard label="Suspicious Sites" value={kpis.suspicious_websites_identified} subtext="Website risk >= 30" icon={AlertTriangle} accent="orange" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Website Risk Distribution</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={charts.risk_distribution} dataKey="count" nameKey="level" cx="50%" cy="50%" innerRadius={48} outerRadius={78} paddingAngle={3}>
                  {charts.risk_distribution.map((entry) => (
                    <Cell key={entry.level} fill={RISK_COLORS[entry.level] || '#64748b'} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0b1220', borderColor: '#334155', fontSize: '12px' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap justify-center gap-4 text-xs text-slate-300 mt-1">
            {charts.risk_distribution.map((d) => (
              <span key={d.level} className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: RISK_COLORS[d.level] }} />
                {d.level}: {d.count}
              </span>
            ))}
          </div>
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Scam DNA Factor Contribution (Avg %)</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.factor_contribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="factor" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1220', borderColor: '#334155', fontSize: '12px' }} />
                <Bar dataKey="avg_score" fill="#22d3ee" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 bg-navy-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Recent Investigation Activity</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3">Domain</th>
                  <th className="py-2 pr-3">Web Risk</th>
                  <th className="py-2 pr-3">Red Flags</th>
                  <th className="py-2 pr-3">Officer Review</th>
                  <th className="py-2 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {recent_investigations.map((item, idx) => (
                  <tr key={`${item.domain}-${idx}`} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3">
                      <div className="font-mono text-slate-200">{item.domain}</div>
                      <div className="text-[11px] text-slate-500">{item.investigation_code}</div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-slate-200">{item.risk_score}</span>
                        <RiskBadge level={item.risk_level} />
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{item.red_flag_percentage}%</td>
                    <td className="py-2.5 pr-3">
                      <span className={`text-[11px] px-2 py-0.5 rounded border ${item.verified ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300' : 'bg-yellow-500/10 border-yellow-500/30 text-yellow-300'}`}>
                        {item.verified ? 'Verified' : 'Pending Review'}
                      </span>
                    </td>
                    <td className="py-2.5 text-right">
                      {item.id ? (
                        <button
                          onClick={() => navigate(`/investigations/${item.id}`)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[11px]"
                        >
                          Open <ExternalLink className="w-3 h-3" />
                        </button>
                      ) : (
                        <button
                          onClick={() => navigate('/investigate')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 text-[11px]"
                        >
                          Scan
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-5">
          <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <Bell className="w-4 h-4 text-orange-400" /> Alerts
              </h3>
              <button onClick={() => navigate('/alerts')} className="text-xs text-cyan-400 hover:underline">
                View all
              </button>
            </div>
            {(recent_alerts || []).length === 0 ? (
              <p className="text-xs text-slate-500">No alerts triggered yet.</p>
            ) : (
              <div className="space-y-2">
                {recent_alerts.slice(0, 4).map((al) => (
                  <div key={al.id} className="p-2.5 rounded bg-navy-950 border border-slate-800">
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <RiskBadge level={al.severity} />
                      <span className="text-[10px] font-mono text-slate-400">{al.alert_category}</span>
                    </div>
                    <p className="text-xs text-slate-200 font-medium">{al.title}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
            <h3 className="text-sm font-semibold text-slate-200 mb-3">Recently Detected Relationships</h3>
            {(recent_relationships || []).length === 0 ? (
              <p className="text-xs text-slate-500">Upload NCRP complaints or scan sites to view indicator correlations.</p>
            ) : (
              <div className="space-y-2">
                {recent_relationships.slice(0, 4).map((rel) => (
                  <div key={rel.id} className="p-2.5 rounded bg-navy-950 border border-slate-800 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-cyan-300">{rel.match_type}</span>
                      <span className="text-[10px] text-orange-300">{rel.intelligence_status}</span>
                    </div>
                    <p className="text-slate-300 mt-1">{rel.explanation}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
