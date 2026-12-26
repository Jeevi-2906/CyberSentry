import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Gauge, ExternalLink } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'
import { DisclaimerBanner } from '../components/DisclaimerBanner'

export function WebsiteRiskAssessmentPage() {
  const [data, setData] = useState({ assessments: [] })
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()

  useEffect(() => {
    api.listRiskAssessments().then(setData).finally(() => setLoading(false))
  }, [])

  if (loading) return <div className="text-sm text-slate-400">Loading risk &amp; classification assessments...</div>

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <Gauge className="w-5 h-5 text-cyan-400" /> Website Risk Assessment &amp; AI Classification
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Website Risk Score, Red-Flag Percentage, Payment Risk Score, and Evidence Coverage are tracked separately. AI classifications require human review.
        </p>
      </div>

      <DisclaimerBanner text="AI Recommendations Notice: Website Risk, Red-Flag %, Payment Risk, and Fraud-Type Classification are investigative decision-support metrics. Unavailable data is never counted as safety or as a negative finding." />

      <div className="space-y-4">
        {data.assessments.map((a) => (
          <div key={a.investigation_id} className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
              <div>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-base font-bold text-white">{a.domain}</span>
                  <RiskBadge level={a.website_risk_level} />
                </div>
                <p className="text-xs text-slate-400 mt-0.5">
                  {a.investigation_code} • Scoring Version: {a.scoring_version}
                </p>
              </div>
              <button
                onClick={() => navigate(`/investigations/${a.investigation_id}`)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
              >
                Open 11-Tab View <ExternalLink className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
              <div className="bg-navy-950 p-3 rounded border border-slate-800">
                <span className="text-slate-400 block">Website Risk Score</span>
                <span className="text-lg font-bold text-white">{a.website_risk_score}/100</span>
              </div>
              <div className="bg-navy-950 p-3 rounded border border-slate-800">
                <span className="text-slate-400 block">Red-Flag Percentage</span>
                <span className="text-lg font-bold text-orange-300">{a.red_flag_percentage}% ({a.red_flag_count}/{a.total_criteria_count})</span>
              </div>
              <div className="bg-navy-950 p-3 rounded border border-slate-800">
                <span className="text-slate-400 block">Payment Risk Score</span>
                <span className="text-lg font-bold text-amber-300">{a.payment_risk_score}/100 ({a.payment_risk_level})</span>
              </div>
              <div className="bg-navy-950 p-3 rounded border border-slate-800">
                <span className="text-slate-400 block">Evidence Coverage</span>
                <span className="text-lg font-bold text-cyan-300">{a.evidence_coverage_pct}%</span>
              </div>
            </div>

            {a.classification && (
              <div className="bg-navy-950 border border-blue-500/30 rounded p-3 text-xs space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-blue-300 font-semibold">
                    AI Recommended Category: {a.classification.recommended_category} ({a.classification.confidence}% confidence)
                  </span>
                  <span className="text-[11px] text-slate-400">{a.classification.llm_status}</span>
                </div>
                <p className="text-slate-300">{(a.classification.reasons || []).join(' ')}</p>
              </div>
            )}

            {a.red_flags.length > 0 && (
              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-slate-300">Detected Red Flags ({a.red_flags.length})</h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {a.red_flags.map((rf) => (
                    <div key={rf.id} className="p-2.5 rounded bg-navy-950 border border-slate-800 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-white">{rf.name}</span>
                        <RiskBadge level={rf.severity} />
                      </div>
                      <p className="text-slate-400 mt-1">{rf.explanation}</p>
                      <p className="text-[11px] font-mono text-slate-500 mt-1">{rf.category} • {rf.verification_status}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
