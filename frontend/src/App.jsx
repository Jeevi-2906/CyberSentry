import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './hooks/useAuth'
import { DashboardLayout } from './layouts/DashboardLayout'
import { LoginPage } from './pages/LoginPage'
import { DashboardPage } from './pages/DashboardPage'
import { WebsiteInvestigationPage } from './pages/WebsiteInvestigationPage'
import { InvestigationDetailsPage } from './pages/InvestigationDetailsPage'
import { ScamDnaPage } from './pages/ScamDnaPage'
import { WebsiteComparisonPage } from './pages/WebsiteComparisonPage'
import { FraudNetworkPage } from './pages/FraudNetworkPage'
import { ComplaintCorrelationPage } from './pages/ComplaintCorrelationPage'
import { NcrpUploadPage } from './pages/NcrpUploadPage'
import { IndicatorIntelligencePage } from './pages/IndicatorIntelligencePage'
import { DomainIntelligencePage } from './pages/DomainIntelligencePage'
import { BlacklistIntelligencePage } from './pages/BlacklistIntelligencePage'
import { PaymentIntelligencePage } from './pages/PaymentIntelligencePage'
import { WebsiteRiskAssessmentPage } from './pages/WebsiteRiskAssessmentPage'
import { OfficerVerificationPage } from './pages/OfficerVerificationPage'
import { AlertsPage } from './pages/AlertsPage'
import { EvidenceVaultPage } from './pages/EvidenceVaultPage'
import { InvestigationReportsPage } from './pages/InvestigationReportsPage'
import { DraftNoticesPage } from './pages/DraftNoticesPage'
import { WebsiteMonitoringPage } from './pages/WebsiteMonitoringPage'
import { SettingsPage } from './pages/SettingsPage'

function ProtectedRoute({ children }) {
  const { officer, loading } = useAuth()
  if (loading) {
    return (
      <div className="min-h-screen bg-navy-950 flex items-center justify-center text-sm text-slate-400">
        Verifying officer session...
      </div>
    )
  }
  return officer ? children : <Navigate to="/login" replace />
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route
            path="/"
            element={
              <ProtectedRoute>
                <DashboardLayout />
              </ProtectedRoute>
            }
          >
            <Route index element={<DashboardPage />} />
            <Route path="investigate" element={<WebsiteInvestigationPage />} />
            <Route path="investigations/:id" element={<InvestigationDetailsPage />} />
            <Route path="scam-dna" element={<ScamDnaPage />} />
            <Route path="compare" element={<WebsiteComparisonPage />} />
            <Route path="network" element={<FraudNetworkPage />} />
            <Route path="complaints" element={<ComplaintCorrelationPage />} />
            <Route path="ncrp-upload" element={<NcrpUploadPage />} />
            <Route path="indicators" element={<IndicatorIntelligencePage />} />
            <Route path="domain-intel" element={<DomainIntelligencePage />} />
            <Route path="blacklist" element={<BlacklistIntelligencePage />} />
            <Route path="payment-intel" element={<PaymentIntelligencePage />} />
            <Route path="risk-assessment" element={<WebsiteRiskAssessmentPage />} />
            <Route path="verification" element={<OfficerVerificationPage />} />
            <Route path="alerts" element={<AlertsPage />} />
            <Route path="evidence" element={<EvidenceVaultPage />} />
            <Route path="reports" element={<InvestigationReportsPage />} />
            <Route path="notices" element={<DraftNoticesPage />} />
            <Route path="monitoring" element={<WebsiteMonitoringPage />} />
            <Route path="settings" element={<SettingsPage />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}
