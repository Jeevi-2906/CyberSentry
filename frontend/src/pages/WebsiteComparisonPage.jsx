import { useEffect, useState } from 'react'
import { GitCompare, CheckCircle2, Info } from 'lucide-react'
import { api } from '../services/api'

export function WebsiteComparisonPage() {
  const [fingerprints, setFingerprints] = useState([])
  const [comparisons, setComparisons] = useState([])
  const [siteA, setSiteA] = useState('')
  const [siteB, setSiteB] = useState('')
  const [detail, setDetail] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    Promise.all([api.listDna(), api.listComparisons()])
      .then(([dnaRes, compRes]) => {
        const fps = dnaRes.fingerprints || []
        setFingerprints(fps)
        setComparisons(compRes.comparisons || [])
        if (fps.length >= 2) {
          setSiteA(String(fps[0].website_id))
          setSiteB(String(fps[1].website_id))
          return api.compareWebsites(fps[0].website_id, fps[1].website_id).then(setDetail)
        }
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [])

  const runComparison = async (idA = siteA, idB = siteB) => {
    setError('')
    try {
      const res = await api.compareWebsites(Number(idA), Number(idB))
      setDetail(res)
    } catch (err) {
      setError(err.message)
    }
  }

  if (loading) return <div className="text-sm text-slate-400">Loading comparison engine...</div>

  if (fingerprints.length < 2) {
    return (
      <div className="bg-navy-900 border border-slate-800 rounded-lg p-6 text-sm text-slate-400">
        Scan at least two websites in Website Investigation to run pairwise Scam DNA comparisons.
      </div>
    )
  }

  const comp = detail?.comparison
  const fd = comp?.factor_details || {}

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">Explainable Similarity Detection</h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Compare two Scam DNA fingerprints across all six weighted factors with supporting evidence
        </p>
      </div>

      <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-end gap-4">
        <div className="flex-1 min-w-[200px]">
          <label className="block text-xs text-slate-400 mb-1">Website A</label>
          <select
            value={siteA}
            onChange={(e) => setSiteA(e.target.value)}
            className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded-md text-sm text-white font-mono"
          >
            {fingerprints.map((f) => (
              <option key={f.website_id} value={f.website_id}>
                {f.domain} ({f.website_name})
              </option>
            ))}
          </select>
        </div>

        <div className="flex-1 min-w-[200px]">
          <label className="block text-xs text-slate-400 mb-1">Website B</label>
          <select
            value={siteB}
            onChange={(e) => setSiteB(e.target.value)}
            className="w-full px-3 py-2 bg-navy-950 border border-slate-700 rounded-md text-sm text-white font-mono"
          >
            {fingerprints.map((f) => (
              <option key={f.website_id} value={f.website_id}>
                {f.domain} ({f.website_name})
              </option>
            ))}
          </select>
        </div>

        <button
          onClick={() => runComparison()}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
        >
          <GitCompare className="w-4 h-4" /> Compare Fingerprints
        </button>
      </div>

      {error && <div className="p-3 rounded bg-red-500/10 border border-red-500/40 text-red-300 text-xs">{error}</div>}

      {comparisons.length > 0 && (
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4">
          <h3 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2">
            Stored Pairwise Matrix
          </h3>
          <div className="flex flex-wrap gap-2">
            {comparisons.map((c) => (
              <button
                key={c.id}
                onClick={() => {
                  setSiteA(String(c.website_a_id))
                  setSiteB(String(c.website_b_id))
                  runComparison(c.website_a_id, c.website_b_id)
                }}
                className="px-3 py-1.5 rounded bg-navy-950 border border-slate-800 hover:border-cyan-500/50 text-xs font-mono text-slate-200"
              >
                {c.website_a_domain} ↔ {c.website_b_domain}{' '}
                <span className="text-cyan-400 font-bold">({c.overall_score}%)</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {detail && comp && (
        <div className="space-y-5">
          <div className="bg-navy-900 border border-cyan-500/40 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
            <div>
              <p className="text-xs text-slate-400">Overall Weighted Scam DNA Similarity</p>
              <h3 className="text-lg font-bold font-mono text-white mt-0.5">
                {detail.website_a.domain} <span className="text-cyan-400">↔</span> {detail.website_b.domain}
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Formula: (Text×0.25) + (Structure×0.20) + (Visual×0.20) + (Payment×0.20) + (Contact×0.10) + (Technical×0.05)
              </p>
            </div>
            <div className="text-right">
              <div className="text-3xl font-bold font-mono text-cyan-400">{comp.overall_score}%</div>
              <div className="text-xs text-slate-400">Evidence Coverage: {comp.coverage_ratio}%</div>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            {[
              { key: 'text', label: 'Text (25%)', val: comp.text_score },
              { key: 'structure', label: 'Structure (20%)', val: comp.structure_score },
              { key: 'visual', label: 'Visual (20%)', val: comp.visual_score },
              { key: 'payment', label: 'Payment (20%)', val: comp.payment_score },
              { key: 'contact', label: 'Contact (10%)', val: comp.contact_score },
              { key: 'technical', label: 'Technical (5%)', val: comp.technical_score },
            ].map((item) => {
              const avail = fd.availability?.[item.key]
              return (
                <div key={item.key} className="bg-navy-900 border border-slate-800 rounded-lg p-3">
                  <p className="text-[11px] text-slate-400">{item.label}</p>
                  <p className="text-xl font-bold font-mono text-white mt-1">{item.val}%</p>
                  <p className={`text-[10px] mt-1 ${avail ? 'text-emerald-400' : 'text-slate-500'}`}>
                    {avail ? 'Factor verified' : 'Unavailable (0%)'}
                  </p>
                </div>
              )
            })}
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-3">
            <h4 className="text-sm font-semibold text-white flex items-center gap-2">
              <Info className="w-4 h-4 text-cyan-400" /> Why were these websites connected?
            </h4>
            <ul className="space-y-2">
              {(comp.explanation || []).map((line, i) => (
                <li key={i} className="flex items-start gap-2 text-xs text-slate-200">
                  <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                  <span>{line}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
              <h4 className="text-sm font-semibold text-cyan-300">Matching Payment, Contact &amp; Text Evidence</h4>
              <div className="text-xs space-y-2">
                <div>
                  <span className="text-slate-400">Matched UPI IDs: </span>
                  <span className="font-mono text-orange-300">
                    {(fd.payment?.matched_upis || []).join(', ') || 'None'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400">Matched Merchant Refs: </span>
                  <span className="font-mono text-amber-300">
                    {(fd.payment?.matched_refs || []).join(', ') || 'None'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400">Matched Phones: </span>
                  <span className="font-mono text-cyan-300">
                    {(fd.contact?.matched_phones || []).join(', ') || 'None'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400">Matched Emails: </span>
                  <span className="font-mono text-cyan-300">
                    {(fd.contact?.matched_emails || []).join(', ') || 'None'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400">Matching Keywords: </span>
                  <span className="font-mono text-slate-200">
                    {(fd.text?.matching_keywords || []).join(', ') || 'None'}
                  </span>
                </div>
                {(fd.text?.matching_snippets || []).length > 0 && (
                  <div className="bg-navy-950 p-2.5 rounded border border-slate-800 text-[11px] text-slate-300">
                    {fd.text.matching_snippets.map((s, idx) => (
                      <div key={idx}>• {s}</div>
                    ))}
                  </div>
                )}
                {(fd.structure?.details || []).map((d, idx) => (
                  <div key={idx} className="text-slate-400">• {d}</div>
                ))}
              </div>
            </div>

            <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
              <h4 className="text-sm font-semibold text-cyan-300">Visual Side-by-Side Comparison</h4>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <p className="text-[11px] font-mono text-slate-400 mb-1">{detail.website_a.domain}</p>
                  {detail.website_a.screenshot_path && (
                    <img
                      src={`/screenshots/${detail.website_a.screenshot_path}`}
                      alt={detail.website_a.domain}
                      className="w-full h-40 object-cover rounded border border-slate-800"
                    />
                  )}
                </div>
                <div>
                  <p className="text-[11px] font-mono text-slate-400 mb-1">{detail.website_b.domain}</p>
                  {detail.website_b.screenshot_path && (
                    <img
                      src={`/screenshots/${detail.website_b.screenshot_path}`}
                      alt={detail.website_b.domain}
                      className="w-full h-40 object-cover rounded border border-slate-800"
                    />
                  )}
                </div>
              </div>
              <p className="text-xs font-mono text-slate-400">
                {(fd.visual?.details || []).join(' | ')}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
