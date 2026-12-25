export function RiskBadge({ level }) {
  const styles = {
    Critical: 'bg-red-500/15 text-red-400 border-red-500/40',
    High: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
    Medium: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/40',
    Low: 'bg-green-500/15 text-green-400 border-green-500/40',
    Pending: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
  }
  const cls = styles[level] || styles.Pending
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded text-xs font-semibold border ${cls}`}>
      {level || 'Pending'}
    </span>
  )
}
