import { useEffect, useState } from 'react'
import { ShieldAlert, Plus } from 'lucide-react'
import { api } from '../services/api'

export function BlacklistIntelligencePage() {
  const [data, setData] = useState({ records: [], checks: [] })
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({ indicator_type: 'domain', indicator_value: '', status: 'Reported', reason: '' })

  const load = () => api.listBlacklist().then(setData).catch(() => {})
  useEffect(() => { load() }, [])

  const handleAdd = async (e) => {
    e.preventDefault()
    await api.addBlacklist(form)
    setForm({ indicator_type: 'domain', indicator_value: '', status: 'Reported', reason: '' })
    setShowForm(false)
    load()
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-red-400" /> Blacklist &amp; Threat Intelligence
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Local demonstration watchlist records clearly separated from optional external threat-intelligence integrations.
          </p>
        </div>
        <button
          onClick={() => setShowForm((v) => !v)}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
        >
          <Plus className="w-3.5 h-3.5" /> Add Demo Blacklist Entry
        </button>
      </div>

      {showForm && (
        <form onSubmit={handleAdd} className="bg-navy-900 border border-slate-800 rounded-lg p-4 grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          <select value={form.indicator_type} onChange={(e) => setForm({ ...form, indicator_type: e.target.value })} className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white">
            <option value="domain">domain</option>
            <option value="upi">upi</option>
            <option value="phone">phone</option>
            <option value="ip_address">ip_address</option>
          </select>
          <input value={form.indicator_value} onChange={(e) => setForm({ ...form, indicator_value: e.target.value })} placeholder="Indicator value" required className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white" />
          <select value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })} className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white">
            <option value="Confirmed Blacklisted">Confirmed Blacklisted</option>
            <option value="Reported">Reported</option>
            <option value="Suspected">Suspected</option>
          </select>
          <input value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} placeholder="Match reason" required className="px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white" />
          <button type="submit" className="md:col-span-4 px-4 py-2 rounded bg-blue-600 hover:bg-blue-500 text-white font-semibold">
            Save Fictional Watchlist Record
          </button>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">Local Watchlist Records ({data.records.length})</h3>
          <div className="space-y-2">
            {data.records.map((r) => (
              <div key={r.id} className="p-3 rounded bg-navy-950 border border-slate-800 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-white font-semibold">{r.indicator_type}: {r.indicator_value}</span>
                  <span className="px-2 py-0.5 rounded bg-red-500/15 border border-red-500/30 text-red-300">{r.status}</span>
                </div>
                <p className="text-slate-300">{r.reason}</p>
                <p className="text-slate-500">Source: {r.source_name} • {r.is_demo_record ? 'Local Demo Record' : 'Live Feed'}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">Recent Website Blacklist Checks ({data.checks.length})</h3>
          <div className="space-y-2 max-h-[500px] overflow-y-auto">
            {data.checks.map((c) => (
              <div key={c.id} className="p-3 rounded bg-navy-950 border border-slate-800 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-cyan-300">{c.domain}</span>
                  <span className="font-mono text-orange-300">{c.status}</span>
                </div>
                <p className="text-slate-300">{c.match_reason}</p>
                <p className="text-slate-500">{c.source_name} • {c.is_demo_match ? 'Demonstration Match' : 'External Feed'}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
