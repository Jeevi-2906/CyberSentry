export function StatCard({ label, value, subtext, icon: Icon, accent = 'cyan' }) {
  const accentMap = {
    cyan: 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10',
    red: 'text-red-400 border-red-500/30 bg-red-500/10',
    orange: 'text-orange-400 border-orange-500/30 bg-orange-500/10',
    blue: 'text-blue-400 border-blue-500/30 bg-blue-500/10',
    yellow: 'text-yellow-300 border-yellow-500/30 bg-yellow-500/10',
  }
  return (
    <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 flex items-start justify-between">
      <div>
        <p className="text-xs uppercase tracking-wider text-slate-400 font-medium">{label}</p>
        <p className="text-2xl font-bold text-slate-100 mt-1.5 font-mono">{value}</p>
        {subtext && <p className="text-xs text-slate-400 mt-1">{subtext}</p>}
      </div>
      {Icon && (
        <div className={`p-2.5 rounded-md border ${accentMap[accent] || accentMap.cyan}`}>
          <Icon className="w-5 h-5" />
        </div>
      )}
    </div>
  )
}
