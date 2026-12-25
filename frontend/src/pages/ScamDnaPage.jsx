import { useEffect, useState } from 'react'
import { Dna, CreditCard, Phone, Globe, Code, Eye } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'

export function ScamDnaPage() {
  const [fingerprints, setFingerprints] = useState([])
  const [selectedId, setSelectedId] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api
      .listDna()
      .then((res) => {
        const list = res.fingerprints || []
        setFingerprints(list)
        if (list.length > 0) setSelectedId(list[0].website_id)
      })
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <div className="text-sm text-slate-400">Loading Scam DNA fingerprints...</div>

  if (fingerprints.length === 0) {
    return (
      <div className="bg-navy-900 border border-slate-800 rounded-lg p-6 text-sm text-slate-400">
        No Scam DNA fingerprints stored yet. Go to Website Investigation and scan the sample websites first.
      </div>
    )
  }

  const active = fingerprints.find((f) => f.website_id === selectedId) || fingerprints[0]
  const pay = active.payment_ids || {}
  const contact = active.contact_info || {}
  const tech = active.technical_info || {}
  const coverage = active.evidence_coverage || {}

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Scam DNA Digital Fingerprint Analysis</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Six-category digital signature extracted from isolated browser inspection
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {fingerprints.map((fp) => (
            <button
              key={fp.website_id}
              onClick={() => setSelectedId(fp.website_id)}
              className={`px-3 py-1.5 rounded-md text-xs font-mono border ${
                fp.website_id === active.website_id
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                  : 'bg-navy-900 text-slate-300 border-slate-800 hover:border-slate-700'
              }`}
            >
              {fp.domain}
            </button>
          ))}
        </div>
      </div>

      <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h3 className="text-lg font-bold font-mono text-white">{active.domain}</h3>
            <RiskBadge level={active.risk_level} />
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {active.website_name} • {active.category} • Investigation{' '}
            <span className="font-mono text-slate-300">{active.investigation_code}</span>
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-[11px]">
          {Object.entries(coverage).map(([k, ok]) => (
            <span
              key={k}
              className={`px-2 py-1 rounded border uppercase font-mono ${
                ok
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                  : 'bg-slate-800 border-slate-700 text-slate-400'
              }`}
            >
              {k}: {ok ? 'available' : 'unavailable'}
            </span>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h4 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
            <Dna className="w-4 h-4" /> A. Text Content &amp; TF-IDF Keywords (25%)
          </h4>
          <p className="text-xs text-slate-300 bg-navy-950 p-3 rounded border border-slate-800 leading-relaxed">
            {active.text_summary}
          </p>
          <div className="flex flex-wrap gap-1.5">
            {(active.top_keywords || []).map((kw) => (
              <span key={kw} className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 text-xs font-mono">
                {kw}
              </span>
            ))}
          </div>
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h4 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
            <Code className="w-4 h-4" /> B. HTML Structure Fingerprint (20%)
          </h4>
          <div className="grid grid-cols-3 gap-3 text-xs">
            <div className="bg-navy-950 p-2.5 rounded border border-slate-800">
              <p className="text-slate-400">Forms (Read-Only)</p>
              <p className="text-lg font-mono font-bold text-white">{active.form_count}</p>
            </div>
            <div className="bg-navy-950 p-2.5 rounded border border-slate-800">
              <p className="text-slate-400">Nav Links</p>
              <p className="text-lg font-mono font-bold text-white">{active.nav_link_count}</p>
            </div>
            <div className="bg-navy-950 p-2.5 rounded border border-slate-800">
              <p className="text-slate-400">Headings</p>
              <p className="text-xs font-mono text-white mt-1">{(active.heading_structure || []).join(', ')}</p>
            </div>
          </div>
          <div className="bg-navy-950 p-2.5 rounded border border-slate-800 text-[11px] font-mono text-slate-300 break-all">
            DOM Signature: {active.dom_signature}
          </div>
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h4 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
            <Eye className="w-4 h-4" /> C. Visual Perceptual Hashes (20%)
          </h4>
          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-navy-950 p-2.5 rounded border border-slate-800">
              <span className="text-slate-400 block">pHash (64-bit)</span>
              <span className="text-cyan-300">{active.phash_value || 'N/A'}</span>
            </div>
            <div className="bg-navy-950 p-2.5 rounded border border-slate-800">
              <span className="text-slate-400 block">dHash (64-bit)</span>
              <span className="text-cyan-300">{active.dhash_value || 'N/A'}</span>
            </div>
          </div>
          {active.screenshot_path && (
            <img
              src={`/screenshots/${active.screenshot_path}`}
              alt={active.domain}
              className="w-full h-52 object-cover rounded border border-slate-800"
            />
          )}
        </div>

        <div className="space-y-4">
          <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-2">
            <h4 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
              <CreditCard className="w-4 h-4" /> D. Payment Identifiers (20%)
            </h4>
            <p className="text-xs text-slate-400">UPI IDs:</p>
            <div className="flex flex-wrap gap-2">
              {(pay.upi_ids || []).length === 0 ? (
                <span className="text-xs text-slate-500">None detected</span>
              ) : (
                pay.upi_ids.map((u) => (
                  <span key={u} className="px-2 py-1 rounded bg-orange-500/15 border border-orange-500/40 text-orange-300 font-mono text-xs">
                    {u}
                  </span>
                ))
              )}
            </div>
            <p className="text-xs text-slate-400 pt-1">Payment / Merchant References:</p>
            <div className="flex flex-wrap gap-2">
              {(pay.payment_refs || []).length === 0 ? (
                <span className="text-xs text-slate-500">None detected</span>
              ) : (
                pay.payment_refs.map((r) => (
                  <span key={r} className="px-2 py-1 rounded bg-amber-500/15 border border-amber-500/40 text-amber-300 font-mono text-xs">
                    {r}
                  </span>
                ))
              )}
            </div>
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-2">
            <h4 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
              <Phone className="w-4 h-4" /> E. Contact Identifiers (10%)
            </h4>
            <div className="text-xs font-mono text-slate-200 space-y-1">
              <div>Phones: {(contact.phones || []).join(', ') || 'None'}</div>
              <div>Emails: {(contact.emails || []).join(', ') || 'None'}</div>
            </div>
          </div>

          <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-2">
            <h4 className="text-sm font-semibold text-cyan-300 flex items-center gap-2">
              <Globe className="w-4 h-4" /> F. Technical DNS &amp; TLS Metadata (5%)
            </h4>
            <p className="text-xs text-slate-300">{tech.status_note}</p>
            {tech.available && (
              <div className="text-xs font-mono text-slate-400 space-y-1">
                <div>A Records: {(tech.a_records || []).join(', ') || 'None'}</div>
                <div>SSL Issuer: {tech.ssl_issuer || 'None'}</div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
