import { useEffect, useState } from 'react'
import { UserCheck, CheckCircle2 } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'

export function OfficerVerificationPage() {
  const [assessments, setAssessments] = useState([])
  const [categories, setCategories] = useState([])
  const [history, setHistory] = useState([])
  const [selectedInvId, setSelectedInvId] = useState('')
  const [decision, setDecision] = useState('Accepted')
  const [finalCategory, setFinalCategory] = useState('')
  const [remarks, setRemarks] = useState('')
  const [rfDecisions, setRfDecisions] = useState({})
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const loadAll = () => {
    Promise.all([api.listRiskAssessments(), api.listVerifications()]).then(([rRes, vRes]) => {
      const list = rRes.assessments || []
      setAssessments(list)
      setCategories(rRes.supported_categories || [])
      setHistory(vRes.verifications || [])
      if (list.length > 0 && !selectedInvId) {
        setSelectedInvId(String(list[0].investigation_id))
        setFinalCategory(list[0].classification?.recommended_category || 'Suspicious – category undetermined')
      }
    })
  }

  useEffect(() => { loadAll() }, [])

  const current = assessments.find((a) => String(a.investigation_id) === String(selectedInvId))

  const handleSelectInv = (id) => {
    setSelectedInvId(id)
    const found = assessments.find((a) => String(a.investigation_id) === id)
    if (found) {
      setFinalCategory(found.classification?.recommended_category || 'Suspicious – category undetermined')
      setRfDecisions({})
    }
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setMsg('')
    try {
      await api.submitVerification(Number(selectedInvId), {
        decision,
        final_category: decision === 'Benign/False Positive' ? 'Benign/legitimate' : finalCategory,
        remarks,
        red_flag_decisions: rfDecisions,
        evidence_refs: [current?.investigation_code].filter(Boolean),
      })
      setMsg('Officer verification decision recorded in audit trail.')
      setRemarks('')
      loadAll()
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <UserCheck className="w-5 h-5 text-cyan-400" /> Officer Verification &amp; Human Review Panel
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          AI recommendations must be reviewed and verified by an authorised officer before drafting legal notices.
        </p>
      </div>

      {error && <div className="p-3 rounded bg-red-500/10 border border-red-500/40 text-red-300 text-xs">{error}</div>}
      {msg && <div className="p-3 rounded bg-emerald-500/10 border border-emerald-500/40 text-emerald-300 text-xs flex items-center gap-2"><CheckCircle2 className="w-4 h-4" />{msg}</div>}

      {assessments.length === 0 ? (
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-6 text-sm text-slate-400">
          No completed investigations available for verification yet.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <form onSubmit={handleSubmit} className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
            <h3 className="text-sm font-semibold text-white">Submit Officer Verification</h3>
            <div>
              <label className="block text-slate-400 mb-1">Investigation</label>
              <select value={selectedInvId} onChange={(e) => handleSelectInv(e.target.value)} className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white font-mono">
                {assessments.map((a) => (
                  <option key={a.investigation_id} value={a.investigation_id}>
                    {a.domain} ({a.investigation_code}) — Risk {a.website_risk_score}
                  </option>
                ))}
              </select>
            </div>

            {current?.classification && (
              <div className="p-3 rounded bg-navy-950 border border-slate-800">
                <div className="text-blue-300 font-semibold">
                  AI Recommendation: {current.classification.recommended_category} ({current.classification.confidence}%)
                </div>
                <p className="text-slate-400 mt-1">{(current.classification.reasons || []).join(' ')}</p>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-400 mb-1">Officer Decision</label>
                <select value={decision} onChange={(e) => setDecision(e.target.value)} className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white">
                  <option value="Accepted">Accept AI Classification</option>
                  <option value="Modified">Modify Classification</option>
                  <option value="Rejected">Reject AI Classification</option>
                  <option value="Requires Further Examination">Requires Further Examination</option>
                  <option value="Benign/False Positive">Mark Benign / False Positive</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Final Classification Category</label>
                <select value={finalCategory} onChange={(e) => setFinalCategory(e.target.value)} className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white">
                  {categories.map((cat) => (
                    <option key={cat} value={cat}>{cat}</option>
                  ))}
                </select>
              </div>
            </div>

            {current?.red_flags?.length > 0 && (
              <div className="space-y-2">
                <label className="block text-slate-400">Individual Red-Flag Verification</label>
                <div className="space-y-1.5 max-h-44 overflow-y-auto">
                  {current.red_flags.map((rf) => (
                    <div key={rf.id} className="flex items-center justify-between gap-2 p-2 rounded bg-navy-950 border border-slate-800">
                      <span className="text-slate-200 truncate">{rf.name}</span>
                      <select
                        value={rfDecisions[String(rf.id)] || rf.verification_status}
                        onChange={(e) => setRfDecisions({ ...rfDecisions, [String(rf.id)]: e.target.value })}
                        className="px-2 py-1 bg-navy-900 border border-slate-700 rounded text-[11px] text-white"
                      >
                        <option value="Pending Review">Pending Review</option>
                        <option value="Verified by Officer">Accept Flag</option>
                        <option value="Rejected (False Positive)">Reject Flag</option>
                      </select>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div>
              <label className="block text-slate-400 mb-1">Officer Remarks</label>
              <textarea rows={3} value={remarks} onChange={(e) => setRemarks(e.target.value)} placeholder="Enter verification remarks and supporting evidence notes..." className="w-full p-2.5 bg-navy-950 border border-slate-700 rounded text-white" />
            </div>

            <button type="submit" className="w-full py-2.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
              Record Officer Verification
            </button>
          </form>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Verification Audit History ({history.length})</h3>
            <div className="space-y-2.5 max-h-[540px] overflow-y-auto">
              {history.map((v) => (
                <div key={v.id} className="p-3 rounded bg-navy-950 border border-slate-800 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-white">{v.domain}</span>
                    <RiskBadge level={v.decision === 'Benign/False Positive' ? 'Low' : 'High'} />
                  </div>
                  <div className="text-cyan-300">Decision: {v.decision} → Final: {v.final_category}</div>
                  <div className="text-slate-400">AI Original: {v.original_ai_category}</div>
                  {v.remarks && <p className="text-slate-300">Remarks: {v.remarks}</p>}
                  <p className="text-[11px] font-mono text-slate-500">{v.officer} • {v.created_at?.slice(0, 19)}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
