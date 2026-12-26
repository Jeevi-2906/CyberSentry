import { useEffect, useState } from 'react'
import { CreditCard } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'

export function PaymentIntelligencePage() {
  const [items, setItems] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.listPaymentIntel().then((r) => setItems(r.payment_analyses || [])).finally(() => setLoading(false))
  }, [])

  if (loading) return <div className="text-sm text-slate-400">Loading payment infrastructure analysis...</div>

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <CreditCard className="w-5 h-5 text-cyan-400" /> Payment Infrastructure &amp; Payment Risk Scoring
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Passive analysis of visible payment methods, UPI handles, payment links, gateways, and red flags. Payment Risk Score is calculated independently from Website Risk.
        </p>
      </div>

      {items.length === 0 ? (
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-6 text-sm text-slate-400">
          No payment analyses recorded yet. Scan websites first.
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((p) => (
            <div key={p.id} className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                <div>
                  <h3 className="font-mono text-base font-bold text-white">{p.domain}</h3>
                  <p className="text-xs text-slate-400">
                    Methods: {(p.payment_methods || []).join(', ') || 'None detected'}
                  </p>
                </div>
                {p.payment_risk && (
                  <div className="flex items-center gap-3">
                    <div className="text-right">
                      <div className="text-xs text-slate-400">Payment Risk ({p.payment_risk.scoring_version})</div>
                      <div className="text-lg font-mono font-bold text-white">{p.payment_risk.score}/100</div>
                    </div>
                    <RiskBadge level={p.payment_risk.level} />
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
                <div className="bg-navy-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block mb-1">UPI IDs</span>
                  <span className="text-orange-300">{(p.upi_ids || []).join(', ') || 'None'}</span>
                </div>
                <div className="bg-navy-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block mb-1">Payment Links / Gateways</span>
                  <span className="text-cyan-300">{(p.payment_urls || []).join(', ') || (p.gateway_names || []).join(', ') || 'None'}</span>
                </div>
                <div className="bg-navy-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block mb-1">Review Status</span>
                  <span className="text-slate-200">{p.payment_risk?.verification_status || 'Pending Human Review'}</span>
                </div>
              </div>

              {p.payment_risk?.breakdown?.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold text-orange-300">Payment Red-Flag Breakdown</h4>
                  {p.payment_risk.breakdown.map((b, i) => (
                    <div key={i} className="p-2.5 rounded bg-navy-950 border border-orange-500/30 text-xs flex justify-between gap-3">
                      <div>
                        <span className="font-semibold text-white">{b.title}</span>
                        <p className="text-slate-400">{b.explanation}</p>
                      </div>
                      <span className="font-mono text-orange-300 shrink-0">+{b.points_awarded} pts</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
