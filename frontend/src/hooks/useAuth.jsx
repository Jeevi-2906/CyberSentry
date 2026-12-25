import { createContext, useContext, useEffect, useState } from 'react'
import { api, clearToken, getToken, setToken } from '../services/api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [officer, setOfficer] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const init = async () => {
      if (!getToken()) {
        setLoading(false)
        return
      }
      try {
        const data = await api.me()
        setOfficer(data)
      } catch {
        clearToken()
        setOfficer(null)
      } finally {
        setLoading(false)
      }
    }
    init()

    const handleUnauth = () => setOfficer(null)
    window.addEventListener('cybersentry:unauthorized', handleUnauth)
    return () => window.removeEventListener('cybersentry:unauthorized', handleUnauth)
  }, [])

  const login = async (username, password) => {
    const res = await api.login(username, password)
    setToken(res.access_token)
    setOfficer(res.officer)
    return res.officer
  }

  const logout = async () => {
    try {
      await api.logout()
    } catch {
      // ignore
    }
    clearToken()
    setOfficer(null)
  }

  return (
    <AuthContext.Provider value={{ officer, loading, login, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  return useContext(AuthContext)
}
