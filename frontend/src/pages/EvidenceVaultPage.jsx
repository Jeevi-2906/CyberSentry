import { useEffect, useState } from 'react'
import { ShieldCheck, CheckCircle2, AlertTriangle, RefreshCw } from 'lucide-react'
import { api } from '../services/api'
import { DisclaimerBanner } from '../components/DisclaimerBanner'

export function EvidenceVaultPage() {
  const [records, setRecords] = useState([])
  const [verifyMap, setVerifyMap] = useState({})
  const [loading, setLoading] = useState(true)

  const loadEvidence = () => {
    setLoading(true)
    api
      .listEvidence()
      .then((res) => setRecords(res.evidence || []))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    loadEvidence()
  }, [])

  const handleVerify = async (id) => {
    const res = await api.verifyEvidence(id)
    setVerifyMap((prev) => ({ ...prev, [id]: res }))
    loadEvidence()
  }

  if (loading) return <div className="text-sm text-slate-400">Loading SHA-256 evidence vault...</div>

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-cyan-400" /> Evidence Vault &amp; SHA-256 Integrity Verification
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Cryptographic SHA-256 hashes generated at scan time to verify stored digital artifacts remain unaltered
        </p>
      </div>

      <DisclaimerBanner text="Evidence Integrity Note: SHA-256 verification confirms that an evidence artifact stored in ScamTrace AI has not been modified since collection. Hashing alone does not prove external website authenticity or legal ownership." />

      {records.length === 0 ? (
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-6 text-sm text-slate-400">
          No evidence records stored yet. Run Website Investigation to generate SHA-256 evidence packages.
        </div>
      ) : (
        <div className="space-y-3">
          {records.map((ev) => {
            const verifyInfo = verifyMap[ev.id]
            const isVerified = ev.verification_status === 'verified'
            const isBad = ev.verification_status === 'hash_mismatch' || ev.verification_status === 'artifact_missing_or_modified'
            return (
              <div key={ev.id} className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono text-xs font-bold text-cyan-400">{ev.evidence_code}</span>
                      <span className="text-sm font-semibold text-white font-mono">{ev.domain}</span>
                      <span className="text-xs text-slate-400">({ev.investigation_code})</span>
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Artifact: {ev.artifact_type} • Source: {ev.source_info} • Collected:{' '}
                      <span className="font-mono">{ev.collected_at?.slice(0, 19)}</span>
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    <span
                      className={`inline-flex items-center gap-1 px-2.5 py-1 rounded text-xs font-semibold border ${
                        isVerified
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                          : isBad
                          ? 'bg-red-500/15 text-red-300 border-red-500/40'
                          : 'bg-slate-800 text-slate-300 border-slate-700'
                      }`}
                    >
                      {isVerified ? <CheckCircle2 className="w-3.5 h-3.5" /> : isBad ? <AlertTriangle className="w-3.5 h-3.5" /> : null}
                      {ev.verification_status}
                    </span>
                    <button
                      onClick={() => handleVerify(ev.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
                    >
                      <RefreshCw className="w-3.5 h-3.5" /> Verify SHA-256
                    </button>
                  </div>
                </div>

                <div className="bg-navy-950 border border-slate-800 rounded p-2.5 text-xs font-mono text-slate-300 break-all">
                  SHA-256: <span className="text-cyan-300">{ev.sha256_hash}</span>
                </div>

                {verifyInfo && (
                  <div className="bg-emerald-500/10 border border-emerald-500/30 rounded p-2.5 text-xs text-emerald-200 space-y-1">
                    <div>Recomputed SHA-256: <span className="font-mono">{verifyInfo.recomputed_sha256}</span></div>
                    <div>Verified At: <span className="font-mono">{verifyInfo.last_verified_at}</span></div>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
