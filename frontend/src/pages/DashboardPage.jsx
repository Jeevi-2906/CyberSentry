import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Globe,
  AlertTriangle,
  Share2,
  ShieldAlert,
  Clock,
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
  LineChart,
  Line,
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

  if (loading) {
    return <div className="text-sm text-slate-400">Loading cyber intelligence metrics...</div>
  }
  if (error) {
    return <div className="text-sm text-red-400">Failed to load dashboard: {error}</div>
  }

  const { kpis, charts, recent_investigations, recent_alerts } = data

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Cyber Patrolling Overview</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Live database metrics across analysed domains, Scam DNA clusters, and high-risk alerts
          </p>
        </div>
        <button
          onClick={() => navigate('/investigate')}
          className="px-4 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
        >
          + New Website Investigation
        </button>
      </div>

      <DisclaimerBanner />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <StatCard
          label="Websites Analysed"
          value={kpis.total_websites_analysed}
          subtext="Completed Scam DNA scans"
          icon={Globe}
          accent="cyan"
        />
        <StatCard
          label="Suspicious Sites"
          value={kpis.suspicious_websites_identified}
          subtext="Risk score >= 30"
          icon={AlertTriangle}
          accent="orange"
        />
        <StatCard
          label="Fraud Campaigns"
          value={kpis.fraud_campaigns_discovered}
          subtext="NetworkX clusters"
          icon={Share2}
          accent="blue"
        />
        <StatCard
          label="High-Risk Sites"
          value={kpis.high_risk_websites}
          subtext="High or Critical level"
          icon={ShieldAlert}
          accent="red"
        />
        <StatCard
          label="Pending Queue"
          value={kpis.pending_investigations}
          subtext="Awaiting scan"
          icon={Clock}
          accent="yellow"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Website Risk Distribution</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={charts.risk_distribution}
                  dataKey="count"
                  nameKey="level"
                  cx="50%"
                  cy="50%"
                  innerRadius={48}
                  outerRadius={78}
                  paddingAngle={3}
                >
                  {charts.risk_distribution.map((entry) => (
                    <Cell key={entry.level} fill={RISK_COLORS[entry.level] || '#64748b'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: '#0b1220', borderColor: '#334155', fontSize: '12px' }}
                />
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
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Detection Factor Contribution (Avg %)</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.factor_contribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="factor" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0b1220', borderColor: '#334155', fontSize: '12px' }}
                />
                <Bar dataKey="avg_score" fill="#22d3ee" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Websites Analysed Over Time</h3>
          <div className="h-56">
            {charts.analysed_over_time.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No completed scans yet. Run Website Investigation to populate timeline.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={charts.analysed_over_time}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0b1220', borderColor: '#334155', fontSize: '12px' }}
                  />
                  <Line type="monotone" dataKey="count" stroke="#0ea5e9" strokeWidth={2} dot={{ r: 4 }} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Fraud Campaign Cluster Distribution</h3>
          <div className="h-56">
            {charts.campaign_distribution.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No multi-domain campaign clusters discovered yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.campaign_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0b1220', borderColor: '#334155', fontSize: '12px' }}
                  />
                  <Bar dataKey="websites" name="Linked Websites" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="indicators" name="Shared Indicators" fill="#f97316" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 bg-navy-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Recent Investigations</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3">Domain</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2 pr-3">Risk Level</th>
                  <th className="py-2 pr-3">Date</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {recent_investigations.map((item, idx) => (
                  <tr key={`${item.domain}-${idx}`} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3">
                      <div className="font-mono text-slate-200">{item.domain}</div>
                      <div className="text-[11px] text-slate-500">{item.website_name}</div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{item.risk_score}</td>
                    <td className="py-2.5 pr-3">
                      <RiskBadge level={item.risk_level} />
                    </td>
                    <td className="py-2.5 pr-3 text-slate-400 font-mono">
                      {item.investigation_date?.slice(0, 10)}
                    </td>
                    <td className="py-2.5 pr-3 capitalize text-slate-300">{item.status}</td>
                    <td className="py-2.5 text-right">
                      {item.id ? (
                        <button
                          onClick={() => navigate(`/reports?invId=${item.id}`)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[11px]"
                        >
                          Open <ExternalLink className="w-3 h-3" />
                        </button>
                      ) : (
                        <button
                          onClick={() => navigate('/investigate')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 text-[11px]"
                        >
                          Scan Now
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <Bell className="w-4 h-4 text-orange-400" />
              Recent Risk Alerts
            </h3>
            <button onClick={() => navigate('/alerts')} className="text-xs text-cyan-400 hover:underline">
              View all
            </button>
          </div>
          {recent_alerts.length === 0 ? (
            <p className="text-xs text-slate-500">
              No similarity alerts triggered yet. Scan multiple sample websites to detect campaign overlaps.
            </p>
          ) : (
            <div className="space-y-2.5">
              {recent_alerts.map((al) => (
                <div key={al.id} className="p-3 rounded-md bg-navy-950 border border-slate-800">
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <RiskBadge level={al.severity} />
                    {al.similarity_score !== null && (
                      <span className="text-[11px] font-mono text-cyan-400">{al.similarity_score}% DNA match</span>
                    )}
                  </div>
                  <p className="text-xs text-slate-200 font-medium">{al.title}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
