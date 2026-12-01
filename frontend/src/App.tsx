import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from '@/hooks/useAuth';
import { ThemeProvider } from '@/hooks/useTheme';
import { DashboardLayout } from '@/layouts/DashboardLayout';
import { LoginPage } from '@/pages/LoginPage';
import { OverviewPage } from '@/pages/OverviewPage';
import { MonitoringAlertsPage } from '@/pages/MonitoringAlertsPage';
import { NetworkIntrusionPage } from '@/pages/NetworkIntrusionPage';
import { PhishingScannerPage } from '@/pages/PhishingScannerPage';
import { AnomalyDetectionPage } from '@/pages/AnomalyDetectionPage';
import { ThreatIntelligencePage } from '@/pages/ThreatIntelligencePage';
import { SecurityAnalyticsPage } from '@/pages/SecurityAnalyticsPage';
import { PredictionHistoryPage } from '@/pages/PredictionHistoryPage';
import { ModelPerformancePage } from '@/pages/ModelPerformancePage';
import { SettingsPage } from '@/pages/SettingsPage';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#040711] text-sm text-slate-400">
        Verifying SOC session...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <ThemeProvider>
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
              <Route index element={<OverviewPage />} />
              <Route path="monitoring" element={<MonitoringAlertsPage />} />
              <Route path="alerts" element={<MonitoringAlertsPage />} />
              <Route path="network-intrusion" element={<NetworkIntrusionPage />} />
              <Route path="phishing-scanner" element={<PhishingScannerPage />} />
              <Route path="anomaly-detection" element={<AnomalyDetectionPage />} />
              <Route path="threat-intelligence" element={<ThreatIntelligencePage />} />
              <Route path="analytics" element={<SecurityAnalyticsPage />} />
              <Route path="history" element={<PredictionHistoryPage />} />
              <Route path="models" element={<ModelPerformancePage />} />
              <Route path="settings" element={<SettingsPage />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  );
};

export default App;
