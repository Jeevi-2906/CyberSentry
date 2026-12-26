import { useEffect, useState } from 'react'
import { Scale, Download, CheckCircle2 } from 'lucide-react'
import { api } from '../services/api'
import { DisclaimerBanner } from '../components/DisclaimerBanner'

export function DraftNoticesPage() {
  const [investigations, setInvestigations] = useState([])
  const [notices, setNotices] = useState([])
  const [selectedInvId, setSelectedInvId] = useState('')
  const [recipient, setRecipient] = useState('[INTERMEDIARY / NODAL OFFICER PLACEHOLDER]')
  const [remarks, setRemarks] = useState('')
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')

  const loadData = () => {
    Promise.all([api.listInvestigations(), api.listNotices()]).then(([iRes, nRes]) => {
      const verified = (iRes.investigations || []).filter((i) => i.verified)
      setInvestigations(verified)
      setNotices(nRes.notices || [])
      if (verified.length > 0 && !selectedInvId) setSelectedInvId(String(verified[0].id))
    })
  }

  useEffect(() => { loadData() }, [])

  const handleGenerate = async (e) => {
    e.preventDefault()
    setError('')
    setMsg('')
    try {
      const res = await api.createDraftNotice({
        investigation_id: Number(selectedInvId),
        recipient_placeholder: recipient,
        officer_remarks: remarks,
      })
      setMsg(`Generated draft notice ${res.notice_code} (Pending Human Review).`)
      loadData()
    } catch (err) {
      setError(err.message)
    }
  }

  const handleApprove = async (id) => {
    setError('')
    try {
      await api.approveNotice(id)
      loadData()
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <Scale className="w-5 h-5 text-cyan-400" /> Section 79(3)(b) Draft Legal Notice Assistant
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Generates PDF &amp; DOCX draft notices strictly for human-verified investigations. Notices are never auto-issued.
        </p>
      </div>

      <DisclaimerBanner text="LEGAL DRAFT DISCLAIMER: This tool assists authorised officers by preparing Section 79(3)(b) IT Act draft templates with placeholders. It is not an automated legal authority and does not transmit notices." />

      {error && <div className="p-3 rounded bg-red-500/10 border border-red-500/40 text-red-300 text-xs">{error}</div>}
      {msg && <div className="p-3 rounded bg-emerald-500/10 border border-emerald-500/40 text-emerald-300 text-xs flex items-center gap-2"><CheckCircle2 className="w-4 h-4" />{msg}</div>}

      <form onSubmit={handleGenerate} className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
        <h3 className="text-sm font-semibold text-white">Generate New Draft Notice (Human-Verified Investigations Only)</h3>
        {investigations.length === 0 ? (
          <p className="text-yellow-300">No human-verified investigations found yet. Complete Officer Verification first.</p>
        ) : (
          <>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-slate-400 mb-1">Verified Investigation</label>
                <select value={selectedInvId} onChange={(e) => setSelectedInvId(e.target.value)} className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white font-mono">
                  {investigations.map((i) => (
                    <option key={i.id} value={i.id}>{i.domain} ({i.investigation_code})</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Recipient / Intermediary Placeholder</label>
                <input value={recipient} onChange={(e) => setRecipient(e.target.value)} className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white" />
              </div>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Officer Remarks</label>
              <input value={remarks} onChange={(e) => setRemarks(e.target.value)} placeholder="Optional draft remarks..." className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white" />
            </div>
            <button type="submit" className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
              Generate PDF &amp; DOCX Draft
            </button>
          </>
        )}
      </form>

      <div className="space-y-3">
        {notices.map((n) => (
          <div key={n.id} className="bg-navy-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4 text-xs">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5">
                <span className="font-mono font-bold text-cyan-400">{n.notice_code}</span>
                <span className="font-mono text-white">{n.domain}</span>
                <span className="px-2 py-0.5 rounded bg-yellow-500/15 border border-yellow-500/30 text-yellow-300">
                  {n.draft_status}
                </span>
              </div>
              <p className="text-slate-400">{n.recipient_placeholder} • {n.created_at?.slice(0, 19)}</p>
              <p className="text-cyan-300 text-[11px]">{n.legal_context}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button onClick={() => api.downloadNotice(n.id, n.notice_code, 'pdf')} className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300">
                <Download className="w-3.5 h-3.5" /> PDF Draft
              </button>
              <button onClick={() => api.downloadNotice(n.id, n.notice_code, 'docx')} className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-blue-300">
                <Download className="w-3.5 h-3.5" /> DOCX Draft
              </button>
              {!n.draft_status.startsWith('Approved') && (
                <button onClick={() => handleApprove(n.id)} className="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-semibold">
                  Supervisor Approve
                </button>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
