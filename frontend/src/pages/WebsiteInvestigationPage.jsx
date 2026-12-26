import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search, ShieldCheck, CheckSquare, Square, Loader2, ArrowRight } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'

export function WebsiteInvestigationPage() {
  const [samples, setSamples] = useState([])
  const [selectedDomains, setSelectedDomains] = useState([])
  const [customUrl, setCustomUrl] = useState('')
  const [websiteName, setWebsiteName] = useState('')
  const [category, setCategory] = useState('Fake Investment Portal')
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState('')
  const [scanResult, setScanResult] = useState(null)
  const navigate = useNavigate()

  useEffect(() => {
    api
      .sampleWebsites()
      .then((res) => {
        setSamples(res.samples || [])
        setSelectedDomains((res.samples || []).map((s) => s.domain))
      })
      .catch((err) => setError(err.message))
  }, [])

  const toggleDomain = (domain) => {
    setSelectedDomains((prev) =>
      prev.includes(domain) ? prev.filter((d) => d !== domain) : [...prev, domain]
    )
  }

  const handleScanCustom = async (e) => {
    e.preventDefault()
    if (!customUrl.trim()) return
    setError('')
    setScanning(true)
    try {
      const res = await api.scanWebsites([
        { url: customUrl.trim(), website_name: websiteName.trim() || null, category },
      ])
      setScanResult(res)
    } catch (err) {
      setError(err.message)
    } finally {
      setScanning(false)
    }
  }

  const handleScanSamples = async () => {
    if (selectedDomains.length === 0) {
      setError('Select at least one sample website to scan.')
      return
    }
    setError('')
    setScanning(true)
    try {
      const targets = samples
        .filter((s) => selectedDomains.includes(s.domain))
        .map((s) => ({
          url: s.url,
          website_name: s.website_name,
          category: s.category,
        }))
      const res = await api.scanWebsites(targets)
      setScanResult(res)
    } catch (err) {
      setError(err.message)
    } finally {
      setScanning(false)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">Website Investigation &amp; Safe Sandbox Scanner</h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Submit a suspicious URL or select locally hosted synthetic sample websites to generate Scam DNA fingerprints
        </p>
      </div>

      <div className="bg-navy-900 border border-cyan-500/30 rounded-lg p-4 text-xs text-slate-300 flex flex-wrap items-center gap-4">
        <span className="inline-flex items-center gap-1.5 text-cyan-300 font-semibold">
          <ShieldCheck className="w-4 h-4" /> Active Safety Guardrails:
        </span>
        <span>Playwright Read-Only Context</span>
        <span>JavaScript Disabled</span>
        <span>No Form Submission / Downloads</span>
        <span>Private IP / Localhost / Metadata SSRF Blocked</span>
      </div>

      {error && (
        <div className="p-3 rounded-md bg-red-500/10 border border-red-500/40 text-red-300 text-xs">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleScanCustom} className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">Single URL Investigation</h3>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Target Website URL</label>
            <input
              type="text"
              value={customUrl}
              onChange={(e) => setCustomUrl(e.target.value)}
              placeholder="https://invest-example.in"
              className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Website Name (Optional)</label>
              <input
                type="text"
                value={websiteName}
                onChange={(e) => setWebsiteName(e.target.value)}
                placeholder="e.g. Apex Capital"
                className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Investigation Category</label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-cyan-500"
              >
                <option>Fake Investment Portal</option>
                <option>UPI Collection Scam</option>
                <option>Fake Trading App / Portal</option>
                <option>Task &amp; Deposit Fraud</option>
                <option>Phishing / Impersonation</option>
              </select>
            </div>
          </div>
          <button
            type="submit"
            disabled={scanning}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold"
          >
            {scanning ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
            Scan Target URL
          </button>
        </form>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Synthetic Sample Websites (Hackathon Demo)</h3>
            <button
              type="button"
              onClick={() => setSelectedDomains(samples.map((s) => s.domain))}
              className="text-xs text-cyan-400 hover:underline"
            >
              Select All {samples.length} Samples
            </button>
          </div>
          <div className="space-y-2.5">
            {samples.map((sample) => {
              const checked = selectedDomains.includes(sample.domain)
              return (
                <button
                  type="button"
                  key={sample.domain}
                  onClick={() => toggleDomain(sample.domain)}
                  className={`w-full text-left p-3 rounded-md border transition-colors flex items-start gap-3 ${
                    checked
                      ? 'bg-cyan-500/10 border-cyan-500/40'
                      : 'bg-navy-950 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  {checked ? (
                    <CheckSquare className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                  ) : (
                    <Square className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                  )}
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-mono font-semibold text-white">{sample.domain}</span>
                      <span className="text-[11px] text-slate-400">({sample.website_name})</span>
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5">{sample.summary}</p>
                  </div>
                </button>
              )
            })}
          </div>
          <button
            type="button"
            disabled={scanning}
            onClick={handleScanSamples}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-semibold"
          >
            {scanning ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
            {scanning ? 'Inspecting in Isolated Browser & Computing Scam DNA...' : `Scan Websites (${selectedDomains.length} Selected)`}
          </button>
        </div>
      </div>

      {scanResult && (
        <div className="bg-navy-900 border border-emerald-500/40 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-emerald-300">
                Scan Complete — {scanResult.scanned_count} Website(s) Analysed
              </h3>
              <p className="text-xs text-slate-400">
                Discovered {scanResult.campaigns_discovered} fraud campaign cluster(s) and generated{' '}
                {scanResult.alerts_created?.length || 0} similarity alert(s).
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => navigate('/scam-dna')}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
              >
                Inspect Scam DNA <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => navigate('/network')}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-xs text-white font-semibold"
              >
                Open Fraud Network <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {scanResult.investigations.map((inv) => (
              <div key={inv.id} className="bg-navy-950 border border-slate-800 rounded-md p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-semibold text-white">{inv.domain}</span>
                  <RiskBadge level={inv.risk_level} />
                </div>
                <p className="text-[11px] text-slate-400">
                  ID: <span className="font-mono text-slate-300">{inv.investigation_code}</span> | Risk:{' '}
                  <span className="font-mono text-cyan-300">{inv.risk_score}/100</span>
                </p>
                {inv.screenshot_path && (
                  <img
                    src={`/screenshots/${inv.screenshot_path}`}
                    alt={inv.domain}
                    className="w-full h-32 object-cover rounded border border-slate-800"
                  />
                )}
                <button
                  onClick={() => navigate(`/investigations/${inv.id}`)}
                  className="w-full py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
                >
                  Open 11-Tab Investigation
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
