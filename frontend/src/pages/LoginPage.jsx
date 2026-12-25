import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Shield, Lock, User, AlertCircle } from 'lucide-react'
import { useAuth } from '../hooks/useAuth'

export function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setSubmitting(true)
    try {
      await login(username, password)
      navigate('/')
    } catch (err) {
      setError(err.message || 'Authentication failed')
    } finally {
      setSubmitting(false)
    }
  }

  const fillDemo = () => {
    setUsername('inspector.demo')
    setPassword('TNPolice@2026')
    setError('')
  }

  return (
    <div className="min-h-screen bg-navy-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-navy-900 border border-slate-800 rounded-lg p-7">
        <div className="flex items-center gap-3 mb-5">
          <div className="p-2.5 rounded-md bg-cyan-500/15 border border-cyan-500/40 text-cyan-400">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">ScamTrace AI</h1>
            <p className="text-xs text-cyan-400">Detect Connections. Discover Campaigns. Protect Citizens.</p>
          </div>
        </div>

        <div className="mb-5 p-3 rounded-md bg-blue-500/10 border border-blue-500/30 text-xs text-slate-300">
          <div className="flex items-center justify-between mb-1">
            <span className="font-semibold text-blue-300">Demonstration Officer Account</span>
            <button
              type="button"
              onClick={fillDemo}
              className="px-2 py-0.5 rounded bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/40 text-[11px] font-medium"
            >
              Use Demo Credentials
            </button>
          </div>
          <p className="font-mono text-[11px] text-slate-300">
            Username: <span className="text-white">inspector.demo</span> | Password:{' '}
            <span className="text-white">TNPolice@2026</span>
          </p>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-md bg-red-500/10 border border-red-500/40 text-red-300 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Officer Username</label>
            <div className="relative">
              <User className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                placeholder="inspector.demo"
                className="w-full pl-9 pr-3 py-2 bg-navy-950 border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                placeholder="Enter password"
                className="w-full pl-9 pr-3 py-2 bg-navy-950 border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-sm font-semibold transition-colors"
          >
            {submitting ? 'Authenticating...' : 'Sign In to Cyber Console'}
          </button>
        </form>

        <p className="mt-5 text-[11px] text-slate-500 text-center">
          Authorised cyber patrolling demonstration system — TN Police Hackathon 2026
        </p>
      </div>
    </div>
  )
}
