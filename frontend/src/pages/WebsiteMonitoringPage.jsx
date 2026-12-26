import { useEffect, useState } from 'react'
import { Activity, Play, Pause, RefreshCw, Download } from 'lucide-react'
import { api } from '../services/api'

export function WebsiteMonitoringPage() {
  const [data, setData] = useState({ websites: [], targets: [], history: [] })
  const [websiteId, setWebsiteId] = useState('')
  const [freq, setFreq] = useState(60)
  const [busy, setBusy] = useState(false)

  const load = () => {
    api.listMonitoring().then((r) => {
      setData(r)
      if (r.websites?.length > 0 && !websiteId) setWebsiteId(String(r.websites[0].id))
    })
  }

  useEffect(() => { load() }, [])

  const handleAdd = async (e) => {
    e.preventDefault()
    if (!websiteId) return
    setBusy(true)
    try {
      await api.addMonitoring({ website_id: Number(websiteId), frequency_minutes: Number(freq) })
      load()
    } finally {
      setBusy(false)
    }
  }

  const handleCheck = async (id) => {
    setBusy(true)
    try {
      await api.checkMonitoring(id)
      load()
    } finally {
      setBusy(false)
    }
  }

  const handleToggle = async (id) => {
    await api.toggleMonitoring(id)
    load()
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <Activity className="w-5 h-5 text-cyan-400" /> Periodic Website Monitoring &amp; Change Detection
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Local APScheduler passive inspection tracking DNS, IP, SSL, HTTP availability, content hash, payment IDs, redirects, and blacklist status.
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => api.exportMonitoring('csv')} className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300">
            <Download className="w-3.5 h-3.5" /> Export CSV
          </button>
          <button onClick={() => api.exportMonitoring('xlsx')} className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-emerald-300">
            <Download className="w-3.5 h-3.5" /> Export XLSX
          </button>
        </div>
      </div>

      <form onSubmit={handleAdd} className="bg-navy-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-end gap-4 text-xs">
        <div className="flex-1 min-w-[220px]">
          <label className="block text-slate-400 mb-1">Domain to Monitor</label>
          <select value={websiteId} onChange={(e) => setWebsiteId(e.target.value)} className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white font-mono">
            {data.websites.map((w) => (
              <option key={w.id} value={w.id}>{w.domain}</option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-slate-400 mb-1">Check Frequency (mins)</label>
          <input type="number" min={5} max={10080} value={freq} onChange={(e) => setFreq(e.target.value)} className="w-36 px-3 py-2 bg-navy-950 border border-slate-700 rounded text-white font-mono" />
        </div>
        <button type="submit" disabled={busy} className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold">
          {busy ? 'Running Initial Check...' : 'Enable Monitoring'}
        </button>
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">Monitored Domains ({data.targets.length})</h3>
          {data.targets.map((t) => (
            <div key={t.id} className="p-3 rounded bg-navy-950 border border-slate-800 text-xs flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="font-mono font-bold text-white">{t.domain}</div>
                <div className="text-slate-400">
                  Status: <span className="text-cyan-300">{t.status}</span> • Every {t.frequency_minutes}m • Last: {t.last_checked_at?.slice(0, 19) || 'Never'}
                </div>
              </div>
              <div className="flex gap-2">
                <button onClick={() => handleCheck(t.id)} disabled={busy} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300">
                  <RefreshCw className="w-3 h-3" /> Run Check
                </button>
                <button onClick={() => handleToggle(t.id)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-amber-300">
                  {t.status === 'active' ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
                  {t.status === 'active' ? 'Pause' : 'Resume'}
                </button>
              </div>
            </div>
          ))}
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">Monitoring Check History ({data.history.length})</h3>
          <div className="space-y-2 max-h-[420px] overflow-y-auto">
            {data.history.map((h) => (
              <div key={h.id} className="p-3 rounded bg-navy-950 border border-slate-800 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-white">{h.domain}</span>
                  <span className={`font-mono ${h.status === 'changed' ? 'text-orange-300' : h.status === 'error' ? 'text-red-400' : 'text-emerald-300'}`}>
                    {h.status}
                  </span>
                </div>
                <p className="text-slate-400">Checked: {h.checked_at?.slice(0, 19)} • Changes: {h.changes_detected?.length || 0}</p>
                {h.error_message && <p className="text-red-300">{h.error_message}</p>}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
