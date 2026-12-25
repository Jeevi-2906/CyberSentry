import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { FileText, Download, Save } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'

export function InvestigationReportsPage() {
  const [searchParams] = useSearchParams()
  const [investigations, setInvestigations] = useState([])
  const [selectedId, setSelectedId] = useState(null)
  const [detail, setDetail] = useState(null)
  const [notes, setNotes] = useState('')
  const [saving, setSaving] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [statusMsg, setStatusMsg] = useState('')

  useEffect(() => {
    api.listInvestigations().then((res) => {
      const list = res.investigations || []
      setInvestigations(list)
      const qId = searchParams.get('invId')
      if (qId) {
        setSelectedId(Number(qId))
      } else if (list.length > 0) {
        setSelectedId(list[0].id)
      }
    })
  }, [searchParams])

  useEffect(() => {
    if (!selectedId) return
    api.getInvestigation(selectedId).then((res) => {
      setDetail(res.investigation)
      setNotes(res.investigation?.notes || '')
    })
  }, [selectedId])

  const handleSaveNotes = async () => {
    if (!selectedId) return
    setSaving(true)
    setStatusMsg('')
    try {
      await api.updateInvestigationNotes(selectedId, notes)
      setStatusMsg('Investigation notes updated.')
    } finally {
      setSaving(false)
    }
  }

  const handleDownloadPdf = async () => {
    if (!detail) return
    setDownloading(true)
    try {
      await api.downloadReportPdf(detail.id, detail.investigation_code)
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <FileText className="w-5 h-5 text-cyan-400" /> Investigation Reports &amp; PDF Export
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Review complete investigation findings, add officer notes, and export court-ready ReportLab PDF evidence reports
        </p>
      </div>

      {investigations.length === 0 ? (
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-6 text-sm text-slate-400">
          No completed investigations yet. Scan websites first to generate PDF reports.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-2">
            <h3 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2">
              Investigations ({investigations.length})
            </h3>
            <div className="space-y-2 max-h-[540px] overflow-y-auto">
              {investigations.map((inv) => (
                <button
                  key={inv.id}
                  onClick={() => setSelectedId(inv.id)}
                  className={`w-full text-left p-3 rounded-md border transition-colors ${
                    inv.id === selectedId
                      ? 'bg-cyan-500/15 border-cyan-500/40'
                      : 'bg-navy-950 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-white">{inv.domain}</span>
                    <RiskBadge level={inv.risk_level} />
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 mt-1">
                    {inv.investigation_code} • Score {inv.risk_score}/100
                  </div>
                </button>
              ))}
            </div>
          </div>

          {detail && (
            <div className="lg:col-span-2 bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                <div>
                  <div className="flex items-center gap-2.5">
                    <h3 className="text-lg font-bold font-mono text-white">{detail.website.domain}</h3>
                    <RiskBadge level={detail.risk_level} />
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    {detail.investigation_code} • {detail.website.website_name} • Officer: {detail.officer}
                  </p>
                </div>
                <button
                  onClick={handleDownloadPdf}
                  disabled={downloading}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white"
                >
                  <Download className="w-4 h-4" />
                  {downloading ? 'Generating PDF...' : 'Download PDF Report'}
                </button>
              </div>

              <div className="space-y-2 text-xs">
                <h4 className="font-semibold text-cyan-300">Risk Assessment Summary</h4>
                <p className="text-slate-300 bg-navy-950 p-3 rounded border border-slate-800">{detail.risk_summary}</p>
                <p className="text-slate-400">
                  <strong className="text-slate-200">Recommended Review:</strong> {detail.recommended_action}
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                <div className="bg-navy-950 border border-slate-800 rounded p-3 space-y-1">
                  <h4 className="font-semibold text-cyan-300">Related Citizen Complaints ({detail.related_complaints.length})</h4>
                  {detail.related_complaints.length === 0 ? (
                    <p className="text-slate-500">None matched</p>
                  ) : (
                    detail.related_complaints.map((c) => (
                      <div key={c.complaint_code} className="text-orange-200 font-mono">
                        {c.complaint_code}: {c.matching_evidence.join('; ')}
                      </div>
                    ))
                  )}
                </div>

                <div className="bg-navy-950 border border-slate-800 rounded p-3 space-y-1">
                  <h4 className="font-semibold text-cyan-300">SHA-256 Evidence Hashes ({detail.evidence_records.length})</h4>
                  {detail.evidence_records.map((e) => (
                    <div key={e.evidence_code} className="font-mono text-[11px] text-slate-300 break-all">
                      {e.evidence_code} ({e.verification_status}): {e.sha256_hash.slice(0, 28)}...
                    </div>
                  ))}
                </div>
              </div>

              <div className="space-y-2">
                <label className="block text-xs font-semibold text-slate-300">Investigating Officer Notes (included in PDF)</label>
                <textarea
                  rows={3}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Enter cyber cell case observations, nodal bank escalation references, or review notes..."
                  className="w-full p-3 bg-navy-950 border border-slate-700 rounded-md text-xs text-white focus:outline-none focus:border-cyan-500"
                />
                <div className="flex items-center justify-between">
                  <span className="text-xs text-emerald-400">{statusMsg}</span>
                  <button
                    onClick={handleSaveNotes}
                    disabled={saving}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
                  >
                    <Save className="w-3.5 h-3.5" /> Save Notes
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
