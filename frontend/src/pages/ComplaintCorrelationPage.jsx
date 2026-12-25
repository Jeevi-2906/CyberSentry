import { useEffect, useState } from 'react'
import { FileWarning, CheckCircle2, Plus } from 'lucide-react'
import { api } from '../services/api'

export function ComplaintCorrelationPage() {
  const [complaints, setComplaints] = useState([])
  const [loading, setLoading] = useState(true)
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({
    website_url: 'https://invest-example.in',
    reported_domain: 'invest-example.in',
    reported_phone: '+919800011223',
    reported_upi: 'wealthdesk.demo@okaxis',
    reported_email: 'support@invest-example.in',
    complaint_category: 'Investment Fraud',
    complainant_district: 'Chennai Cyber Cell',
    amount_reported_inr: 20000,
    description: 'Fictional demonstration complaint record.',
  })

  const loadComplaints = () => {
    setLoading(true)
    api
      .correlateComplaints()
      .then((res) => setComplaints(res.complaints || []))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    loadComplaints()
  }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    await api.createComplaint({ ...form, amount_reported_inr: Number(form.amount_reported_inr) })
    setShowForm(false)
    loadComplaints()
  }

  if (loading) return <div className="text-sm text-slate-400">Correlating citizen complaints...</div>

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <FileWarning className="w-5 h-5 text-cyan-400" /> Citizen Complaint Correlation
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Fictional demonstration complaint records matched against extracted Scam DNA domains, UPI IDs, phones, and emails
          </p>
        </div>
        <button
          onClick={() => setShowForm((v) => !v)}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
        >
          <Plus className="w-3.5 h-3.5" /> Add Demo Complaint
        </button>
      </div>

      {showForm && (
        <form onSubmit={handleCreate} className="bg-navy-900 border border-slate-800 rounded-lg p-4 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <input
            value={form.reported_domain}
            onChange={(e) => setForm({ ...form, reported_domain: e.target.value, website_url: `https://${e.target.value}` })}
            placeholder="Reported Domain"
            className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white"
            required
          />
          <input
            value={form.reported_upi}
            onChange={(e) => setForm({ ...form, reported_upi: e.target.value })}
            placeholder="Reported UPI ID"
            className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white"
          />
          <input
            value={form.reported_phone}
            onChange={(e) => setForm({ ...form, reported_phone: e.target.value })}
            placeholder="Reported Phone"
            className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white"
          />
          <input
            value={form.reported_email}
            onChange={(e) => setForm({ ...form, reported_email: e.target.value })}
            placeholder="Reported Email"
            className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white"
          />
          <input
            value={form.complainant_district}
            onChange={(e) => setForm({ ...form, complainant_district: e.target.value })}
            placeholder="Cyber Cell District"
            className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white"
          />
          <input
            type="number"
            value={form.amount_reported_inr}
            onChange={(e) => setForm({ ...form, amount_reported_inr: e.target.value })}
            placeholder="Amount INR"
            className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white"
          />
          <input
            value={form.description}
            onChange={(e) => setForm({ ...form, description: e.target.value })}
            placeholder="Description"
            className="md:col-span-2 px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white"
          />
          <button type="submit" className="px-4 py-2 rounded bg-blue-600 hover:bg-blue-500 text-white font-semibold">
            Save Fictional Complaint
          </button>
        </form>
      )}

      <div className="space-y-3">
        {complaints.map((c) => {
          const matched = c.linked_websites?.length > 0
          return (
            <div
              key={c.id}
              className={`bg-navy-900 border rounded-lg p-4 space-y-2 ${
                matched ? 'border-orange-500/50' : 'border-slate-800'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-3">
                  <span className="font-mono text-xs font-bold text-cyan-400">{c.complaint_code}</span>
                  <span className="text-sm font-semibold text-white">{c.reported_domain}</span>
                  <span className="text-xs text-slate-400">({c.complainant_district})</span>
                </div>
                <span
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-semibold border ${
                    matched
                      ? 'bg-orange-500/15 text-orange-300 border-orange-500/40'
                      : 'bg-slate-800 text-slate-400 border-slate-700'
                  }`}
                >
                  {matched && <CheckCircle2 className="w-3.5 h-3.5" />}
                  {c.correlation_status}
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-4 gap-2 text-xs font-mono text-slate-300">
                <div>UPI: {c.reported_upi || 'N/A'}</div>
                <div>Phone: {c.reported_phone || 'N/A'}</div>
                <div>Email: {c.reported_email || 'N/A'}</div>
                <div>Amount: Rs. {Number(c.amount_reported_inr).toLocaleString()}</div>
              </div>

              <p className="text-xs text-slate-400">{c.description}</p>

              {matched && (
                <div className="bg-navy-950 border border-orange-500/30 rounded p-2.5 text-xs space-y-1">
                  {c.linked_websites.map((lw) => (
                    <div key={lw.website_id} className="text-orange-200">
                      <span className="font-mono font-semibold">{lw.domain}</span> — Matching evidence:{' '}
                      <span className="font-mono">{lw.matching_evidence.join(', ')}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
