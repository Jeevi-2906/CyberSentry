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
  const isFormData = options.body instanceof FormData
  const headers = {
    ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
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

async function downloadBinary(path, filename) {
  const token = getToken()
  const res = await fetch(`${API_BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  })
  if (!res.ok) {
    let message = 'Download failed'
    try {
      const err = await res.json()
      message = err.detail || message
    } catch {
      // keep default
    }
    throw new Error(message)
  }
  const blob = await res.blob()
  const url = window.URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.URL.revokeObjectURL(url)
}

export const api = {
  login: (username, password) =>
    request('/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  me: () => request('/auth/me'),
  logout: () => request('/auth/logout', { method: 'POST' }),
  dashboardStats: () => request('/dashboard/stats'),

  // Complaints & NCRP Ingestion
  correlateComplaints: () => request('/complaints/correlate'),
  createComplaint: (payload) =>
    request('/complaints', { method: 'POST', body: JSON.stringify(payload) }),
  previewNcrp: (file) => {
    const fd = new FormData()
    fd.append('file', file)
    return request('/complaints/ncrp/preview', { method: 'POST', body: fd })
  },
  importNcrp: (file, columnMapping) => {
    const fd = new FormData()
    fd.append('file', file)
    if (columnMapping) fd.append('column_mapping_json', JSON.stringify(columnMapping))
    return request('/complaints/ncrp/import', { method: 'POST', body: fd })
  },
  listImports: () => request('/complaints/imports'),
  downloadImportSummary: (importId, code) =>
    downloadBinary(`/complaints/imports/${importId}/download`, `${code}_summary.json`),
  listIndicators: (indicatorType) =>
    request(`/complaints/indicators${indicatorType ? `?indicator_type=${encodeURIComponent(indicatorType)}` : ''}`),

  // Website Investigations & Scam DNA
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

  // Domain, Blacklist, Payment, Risk, Classification, Verification
  listDomainIntel: () => request('/domain-intel'),
  listBlacklist: () => request('/blacklist'),
  addBlacklist: (payload) => request('/blacklist', { method: 'POST', body: JSON.stringify(payload) }),
  listPaymentIntel: () => request('/payment-intel'),
  listRiskAssessments: () => request('/risk-assessments'),
  listVerifications: () => request('/verifications'),
  submitVerification: (investigationId, payload) =>
    request(`/verifications/${investigationId}`, { method: 'POST', body: JSON.stringify(payload) }),

  // Network, Alerts, Evidence, Reports, Notices, Monitoring, Settings
  fraudNetworkGraph: () => request('/network/graph'),
  fraudCampaigns: () => request('/network/campaigns'),
  listAlerts: () => request('/alerts'),
  acknowledgeAlert: (id) => request(`/alerts/${id}/acknowledge`, { method: 'POST' }),
  listEvidence: () => request('/evidence'),
  verifyEvidence: (id) => request(`/evidence/${id}/verify`, { method: 'POST' }),
  downloadReportPdf: (investigationId, investigationCode) =>
    downloadBinary(`/reports/${investigationId}/download`, `CyberSentry_Report_${investigationCode || investigationId}.pdf`),

  listNotices: () => request('/notices'),
  createDraftNotice: (payload) => request('/notices/draft', { method: 'POST', body: JSON.stringify(payload) }),
  approveNotice: (noticeId) => request(`/notices/${noticeId}/approve`, { method: 'POST' }),
  downloadNotice: (noticeId, noticeCode, fmt) =>
    downloadBinary(`/notices/${noticeId}/download/${fmt}`, `Draft_Notice_${noticeCode}.${fmt}`),

  listMonitoring: () => request('/monitoring'),
  addMonitoring: (payload) => request('/monitoring', { method: 'POST', body: JSON.stringify(payload) }),
  checkMonitoring: (targetId) => request(`/monitoring/${targetId}/check`, { method: 'POST' }),
  toggleMonitoring: (targetId) => request(`/monitoring/${targetId}/toggle`, { method: 'POST' }),
  exportMonitoring: (fmt) => downloadBinary(`/monitoring/export/${fmt}`, `CyberSentry_Monitoring_History.${fmt}`),

  listAuditLogs: () => request('/audit-logs'),
  settingsSummary: () => request('/settings/summary'),
}
