const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api'

export function getToken() {
  return localStorage.getItem('cybersentry_token')
}

export function setToken(token) {
  localStorage.setItem('cybersentry_token', token)
}

export function clearToken() {
  localStorage.removeItem('cybersentry_token')
}

async function request(path, options = {}) {
  const token = getToken()
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  })

  if (res.status === 401) {
    clearToken()
    window.dispatchEvent(new Event('cybersentry:unauthorized'))
  }

  if (!res.ok) {
    let message = `HTTP ${res.status}`
    try {
      const errData = await res.json()
      message = errData.detail || message
    } catch {
      // keep default
    }
    throw new Error(message)
  }

  return res.json()
}

export const api = {
  login: (username, password) =>
    request('/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  me: () => request('/auth/me'),
  logout: () => request('/auth/logout', { method: 'POST' }),
  dashboardStats: () => request('/dashboard/stats'),
  sampleWebsites: () => request('/investigations/samples'),
  scanWebsites: (targets) =>
    request('/investigations/scan', { method: 'POST', body: JSON.stringify({ targets }) }),
  listInvestigations: () => request('/investigations'),
  getInvestigation: (id) => request(`/investigations/${id}`),
  updateInvestigationNotes: (id, notes) =>
    request(`/investigations/${id}/notes`, { method: 'PATCH', body: JSON.stringify({ notes }) }),
  listDna: () => request('/dna'),
  listComparisons: () => request('/dna/comparisons'),
  compareWebsites: (website_a_id, website_b_id) =>
    request('/dna/compare', { method: 'POST', body: JSON.stringify({ website_a_id, website_b_id }) }),
  fraudNetworkGraph: () => request('/network/graph'),
  fraudCampaigns: () => request('/network/campaigns'),
  correlateComplaints: () => request('/complaints/correlate'),
  createComplaint: (payload) =>
    request('/complaints', { method: 'POST', body: JSON.stringify(payload) }),
  listAlerts: () => request('/alerts'),
  acknowledgeAlert: (id) => request(`/alerts/${id}/acknowledge`, { method: 'POST' }),
  listEvidence: () => request('/evidence'),
  verifyEvidence: (id) => request(`/evidence/${id}/verify`, { method: 'POST' }),
  settingsSummary: () => request('/settings/summary'),
  downloadReportPdf: async (investigationId, investigationCode) => {
    const token = getToken()
    const res = await fetch(`${API_BASE}/reports/${investigationId}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) {
      throw new Error('Failed to generate PDF report')
    }
    const blob = await res.blob()
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `CyberSentry_Report_${investigationCode || investigationId}.pdf`
    document.body.appendChild(a)
    a.click()
    a.remove()
    window.URL.revokeObjectURL(url)
  },
}
