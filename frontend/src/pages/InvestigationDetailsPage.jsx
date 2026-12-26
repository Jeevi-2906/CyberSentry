import { useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, Download } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'

const TABS = [
  'Overview',
  'Website Inspection',
  'Domain Intelligence',
  'Payment Analysis',
  'Scam DNA',
  'Risk Assessment',
  'Intelligence Correlation',
  'Fraud Network',
  'Evidence',
  'Officer Verification',
  'Reports',
]

export function InvestigationDetailsPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [inv, setInv] = useState(null)
  const [activeTab, setActiveTab] = useState('Overview')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api
      .getInvestigation(id)
      .then((res) => setInv(res.investigation))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) return <div className="text-sm text-slate-400">Loading 11-tab investigation dossier...</div>
  if (!inv) return <div className="text-sm text-red-400">Investigation not found.</div>

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <button onClick={() => navigate(-1)} className="p-2 rounded bg-navy-900 border border-slate-800 hover:border-slate-700 text-slate-300">
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-xl font-bold font-mono text-white">{inv.website.domain}</h2>
              <RiskBadge level={inv.risk_level} />
            </div>
            <p className="text-xs text-slate-400">
              {inv.investigation_code} • Status: {inv.website.intelligence_status} • Officer: {inv.officer}
            </p>
          </div>
        </div>
        <button
          onClick={() => api.downloadReportPdf(inv.id, inv.investigation_code)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
        >
          <Download className="w-3.5 h-3.5" /> Export PDF Report
        </button>
      </div>

      <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-3">
        {TABS.map((t) => (
          <button
            key={t}
            onClick={() => setActiveTab(t)}
            className={`px-3 py-1.5 rounded text-xs font-medium border ${
              activeTab === t
                ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300'
                : 'bg-navy-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {t}
          </button>
        ))}
      </div>

      <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 text-xs space-y-4">
        {activeTab === 'Overview' && (
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 font-mono">
            <div className="bg-navy-950 p-3 rounded border border-slate-800">
              <span className="text-slate-400 block">Website Risk</span>
              <span className="text-lg font-bold text-white">{inv.risk_score}/100 ({inv.risk_level})</span>
            </div>
            <div className="bg-navy-950 p-3 rounded border border-slate-800">
              <span className="text-slate-400 block">Red-Flag %</span>
              <span className="text-lg font-bold text-orange-300">{inv.red_flag_percentage}% ({inv.red_flag_count}/{inv.total_criteria_count})</span>
            </div>
            <div className="bg-navy-950 p-3 rounded border border-slate-800">
              <span className="text-slate-400 block">Payment Risk</span>
              <span className="text-lg font-bold text-amber-300">{inv.payment_risk?.payment_risk_score ?? 0}/100</span>
            </div>
            <div className="bg-navy-950 p-3 rounded border border-slate-800">
              <span className="text-slate-400 block">AI Classification</span>
              <span className="text-sm font-bold text-blue-300">{inv.classification?.recommended_category || 'Pending'}</span>
            </div>
            <div className="md:col-span-4 bg-navy-950 p-3 rounded border border-slate-800 font-sans text-slate-300">
              {inv.risk_summary}
            </div>
          </div>
        )}

        {activeTab === 'Website Inspection' && (
          <div className="space-y-3">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono">
              <div>Original URL: {inv.original_url}</div>
              <div>Final URL: {inv.final_url}</div>
              <div>HTTP Status: {inv.http_status || 'N/A'}</div>
              <div>Inspection Status: {inv.inspection_status}</div>
              <div>Page Title: {inv.page_title}</div>
              <div>Forms (Read-Only): {JSON.stringify(inv.forms_analysis)}</div>
            </div>
            {inv.fingerprint?.screenshot_path && (
              <img src={`/screenshots/${inv.fingerprint.screenshot_path}`} alt={inv.website.domain} className="max-w-xl rounded border border-slate-800" />
            )}
          </div>
        )}

        {activeTab === 'Domain Intelligence' && (
          <pre className="bg-navy-950 p-3 rounded border border-slate-800 font-mono text-[11px] overflow-x-auto text-slate-300">
            {JSON.stringify(inv.domain_intelligence, null, 2)}
          </pre>
        )}

        {activeTab === 'Payment Analysis' && (
          <div className="space-y-3">
            <div className="font-mono">Payment Risk: {inv.payment_risk?.payment_risk_score}/100 ({inv.payment_risk?.payment_risk_level})</div>
            <pre className="bg-navy-950 p-3 rounded border border-slate-800 font-mono text-[11px] overflow-x-auto text-slate-300">
              {JSON.stringify({ payment_intelligence: inv.payment_intelligence, payment_risk: inv.payment_risk }, null, 2)}
            </pre>
          </div>
        )}

        {activeTab === 'Scam DNA' && (
          <pre className="bg-navy-950 p-3 rounded border border-slate-800 font-mono text-[11px] overflow-x-auto text-slate-300">
            {JSON.stringify(inv.fingerprint, null, 2)}
          </pre>
        )}

        {activeTab === 'Risk Assessment' && (
          <div className="space-y-2">
            {inv.red_flags.map((rf) => (
              <div key={rf.id} className="p-2.5 rounded bg-navy-950 border border-slate-800">
                <span className="font-semibold text-white">{rf.name}</span> ({rf.category} / {rf.severity}) — {rf.explanation}
              </div>
            ))}
          </div>
        )}

        {activeTab === 'Intelligence Correlation' && (
          <div className="space-y-3">
            <h4 className="font-semibold text-cyan-300">Blacklist Checks</h4>
            {inv.blacklist_checks.map((b) => (
              <div key={b.id} className="p-2 rounded bg-navy-950 border border-slate-800">{b.status}: {b.match_reason}</div>
            ))}
            <h4 className="font-semibold text-cyan-300">Indicator Correlation Matches ({inv.correlation_matches.length})</h4>
            {inv.correlation_matches.map((m) => (
              <div key={m.id} className="p-2 rounded bg-navy-950 border border-slate-800">{m.match_type}: {m.explanation}</div>
            ))}
          </div>
        )}

        {activeTab === 'Fraud Network' && (
          <div className="space-y-3">
            <p className="text-slate-300">Explore full interactive NetworkX relationships for {inv.website.domain}.</p>
            <button onClick={() => navigate('/network')} className="px-3 py-1.5 rounded bg-cyan-600 text-white font-semibold">
              Open Interactive Fraud Network
            </button>
          </div>
        )}

        {activeTab === 'Evidence' && (
          <div className="space-y-2">
            {inv.evidence_records.map((e) => (
              <div key={e.id} className="p-3 rounded bg-navy-950 border border-slate-800 font-mono break-all">
                {e.evidence_code} ({e.verification_status}) — SHA-256: {e.sha256_hash}
              </div>
            ))}
          </div>
        )}

        {activeTab === 'Officer Verification' && (
          <div className="space-y-3">
            {inv.verifications.length === 0 ? (
              <p className="text-yellow-300">Not yet verified by an officer.</p>
            ) : (
              inv.verifications.map((v) => (
                <div key={v.id} className="p-3 rounded bg-navy-950 border border-slate-800">
                  {v.decision} → {v.final_category} | {v.remarks}
                </div>
              ))
            )}
            <button onClick={() => navigate('/verification')} className="px-3 py-1.5 rounded bg-cyan-600 text-white font-semibold">
              Open Officer Verification Panel
            </button>
          </div>
        )}

        {activeTab === 'Reports' && (
          <div className="space-y-3">
            <button onClick={() => api.downloadReportPdf(inv.id, inv.investigation_code)} className="px-3 py-1.5 rounded bg-cyan-600 text-white font-semibold">
              Download Investigation PDF
            </button>
            <button onClick={() => navigate('/notices')} className="ml-2 px-3 py-1.5 rounded bg-slate-800 text-cyan-300">
              Prepare Section 79(3)(b) Draft Notice
            </button>
          </div>
        )}
      </div>
    </div>
  )
}
