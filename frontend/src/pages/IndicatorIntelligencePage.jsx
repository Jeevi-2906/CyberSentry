import { useEffect, useState } from 'react'
import { Cpu } from 'lucide-react'
import { api } from '../services/api'

const TYPES = [
  '', 'domain', 'url', 'upi', 'payment_ref', 'payment_link', 'crypto_wallet',
  'phone', 'email', 'telegram', 'instagram', 'facebook', 'whatsapp', 'ip_address',
]

export function IndicatorIntelligencePage() {
  const [filterType, setFilterType] = useState('')
  const [data, setData] = useState({ indicators: [], intelligence_matches: [] })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setLoading(true)
    api
      .listIndicators(filterType)
      .then(setData)
      .finally(() => setLoading(false))
  }, [filterType])

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <Cpu className="w-5 h-5 text-cyan-400" /> Indicator Intelligence &amp; Correlation
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Normalized cyber indicators extracted from complaints and websites, with exact, fuzzy, look-alike, and TLD correlation matches
          </p>
        </div>
        <select
          value={filterType}
          onChange={(e) => setFilterType(e.target.value)}
          className="px-3 py-2 bg-navy-900 border border-slate-700 rounded text-xs text-white"
        >
          <option value="">All Indicator Types</option>
          {TYPES.filter(Boolean).map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
      </div>

      {loading ? (
        <div className="text-sm text-slate-400">Loading extracted indicators...</div>
      ) : (
        <div className="space-y-6">
          <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Intelligence Correlation Matches ({data.intelligence_matches.length})
            </h3>
            {data.intelligence_matches.length === 0 ? (
              <p className="text-xs text-slate-500">No cross-record indicator correlations logged yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 pr-3">Original</th>
                      <th className="py-2 pr-3">Matched</th>
                      <th className="py-2 pr-3">Match Type</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">Source</th>
                      <th className="py-2">Explanation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {data.intelligence_matches.map((m) => (
                      <tr key={m.id}>
                        <td className="py-2 pr-3 font-mono text-white">{m.original_indicator}</td>
                        <td className="py-2 pr-3 font-mono text-cyan-300">{m.matched_indicator}</td>
                        <td className="py-2 pr-3 font-mono text-orange-300">{m.match_type} ({m.similarity_score}%)</td>
                        <td className="py-2 pr-3">
                          <span className="px-2 py-0.5 rounded bg-blue-500/15 border border-blue-500/30 text-blue-300">
                            {m.intelligence_status}
                          </span>
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-400">{m.source_record}</td>
                        <td className="py-2 text-slate-300">{m.explanation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Extracted Cyber Indicators ({data.indicators.length})
            </h3>
            <div className="overflow-x-auto max-h-[420px]">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 pr-3">Type</th>
                    <th className="py-2 pr-3">Normalized Value</th>
                    <th className="py-2 pr-3">Method</th>
                    <th className="py-2 pr-3">Conf</th>
                    <th className="py-2 pr-3">Source Ref</th>
                    <th className="py-2">Context</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.indicators.map((ind) => (
                    <tr key={ind.id}>
                      <td className="py-2 pr-3 font-mono text-cyan-400">{ind.identifier_type}</td>
                      <td className="py-2 pr-3 font-mono text-white">{ind.normalized_value}</td>
                      <td className="py-2 pr-3 text-slate-400">{ind.extraction_method}</td>
                      <td className="py-2 pr-3 font-mono text-slate-300">{ind.confidence}</td>
                      <td className="py-2 pr-3 font-mono text-slate-300">{ind.source_ref}</td>
                      <td className="py-2 text-slate-400 max-w-md truncate">{ind.context_snippet}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
