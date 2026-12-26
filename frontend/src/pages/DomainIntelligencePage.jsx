import { useEffect, useState } from 'react'
import { Globe } from 'lucide-react'
import { api } from '../services/api'

export function DomainIntelligencePage() {
  const [records, setRecords] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.listDomainIntel().then((r) => setRecords(r.records || [])).finally(() => setLoading(false))
  }, [])

  if (loading) return <div className="text-sm text-slate-400">Loading RDAP, DNS, and TLS intelligence...</div>

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <Globe className="w-5 h-5 text-cyan-400" /> Domain &amp; Infrastructure Intelligence
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          RDAP registration data, DNS records, ASN/hosting, CDN indicators, and TLS certificates. Synthetic local fixtures explicitly mark live lookups unavailable rather than fabricating data.
        </p>
      </div>

      {records.length === 0 ? (
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-6 text-sm text-slate-400">
          No domain intelligence collected yet. Scan websites in Website Investigation first.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {records.map((d) => (
            <div key={d.id} className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
              <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                <span className="font-mono text-sm font-bold text-white">{d.domain}</span>
                <span className="font-mono text-slate-400">{d.retrieved_at?.slice(0, 19)}</span>
              </div>
              <div className="grid grid-cols-2 gap-2 font-mono">
                <div>Registrar: <span className="text-slate-200">{d.registrar || 'Unavailable'}</span></div>
                <div>Reg Date: <span className="text-slate-200">{d.registration_date || 'Unavailable'}</span></div>
                <div>Hosting Org: <span className="text-slate-200">{d.hosting_org || 'Unavailable'}</span></div>
                <div>ASN: <span className="text-slate-200">{d.asn_info || 'Unavailable'}</span></div>
                <div>A Records: <span className="text-slate-200">{(d.a_records || []).join(', ') || 'Unavailable'}</span></div>
                <div>NS Records: <span className="text-slate-200">{(d.ns_records || []).join(', ') || 'Unavailable'}</span></div>
                <div>SSL Issuer: <span className="text-slate-200">{d.ssl_issuer || 'Unavailable'}</span></div>
                <div>CDN: <span className="text-slate-200">{(d.cdn_proxy_indicators || []).join(', ') || 'None/Unavailable'}</span></div>
              </div>
              <div className="text-slate-400">
                Sources: {(d.data_sources || []).join(' | ')}
              </div>
              {d.unavailable_fields?.length > 0 && (
                <div className="text-[11px] text-slate-500">
                  Unavailable fields (not fabricated): {d.unavailable_fields.join(', ')}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
