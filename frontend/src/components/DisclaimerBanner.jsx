import { Info } from 'lucide-react'

export function DisclaimerBanner({ text }) {
  return (
    <div className="bg-navy-900/90 border border-cyan-500/30 rounded-lg px-4 py-3 flex items-start gap-3 text-xs text-slate-300">
      <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
      <span>
        {text ||
          'Investigative Guidance: Digital fingerprint similarity, cluster links, and SHA-256 integrity records are leads for authorised human investigation. They do not prove common ownership, website authenticity, or criminal activity.'}
      </span>
    </div>
  )
}
