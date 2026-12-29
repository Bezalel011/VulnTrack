import React, { Suspense, lazy } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "@/components/ProtectedRoute";
import { AuthProvider } from "@/contexts/AuthContext";
import { AppShell } from "@/layouts/AppShell";

// Route-based code splitting keeps the initial login/shell bundle lightweight
// while loading Recharts and detail views strictly on demand.
const AssetDetails = lazy(() => import("@/pages/AssetDetails").then((m) => ({ default: m.AssetDetails })));
const Assets = lazy(() => import("@/pages/Assets").then((m) => ({ default: m.Assets })));
const AuditLogs = lazy(() => import("@/pages/AuditLogs").then((m) => ({ default: m.AuditLogs })));
const Dashboard = lazy(() => import("@/pages/Dashboard").then((m) => ({ default: m.Dashboard })));
const Login = lazy(() => import("@/pages/Login").then((m) => ({ default: m.Login })));
const Notifications = lazy(() => import("@/pages/Notifications").then((m) => ({ default: m.Notifications })));
const Register = lazy(() => import("@/pages/Register").then((m) => ({ default: m.Register })));
const Remediation = lazy(() => import("@/pages/Remediation").then((m) => ({ default: m.Remediation })));
const RemediationDetails = lazy(() => import("@/pages/RemediationDetails").then((m) => ({ default: m.RemediationDetails })));
const Reports = lazy(() => import("@/pages/Reports").then((m) => ({ default: m.Reports })));
const ScanDetails = lazy(() => import("@/pages/ScanDetails").then((m) => ({ default: m.ScanDetails })));
const Scans = lazy(() => import("@/pages/Scans").then((m) => ({ default: m.Scans })));
const Settings = lazy(() => import("@/pages/Settings").then((m) => ({ default: m.Settings })));
const SystemStatus = lazy(() => import("@/pages/SystemStatus").then((m) => ({ default: m.SystemStatus })));
const Vulnerabilities = lazy(() => import("@/pages/Vulnerabilities").then((m) => ({ default: m.Vulnerabilities })));
const VulnerabilityDetails = lazy(() => import("@/pages/VulnerabilityDetails").then((m) => ({ default: m.VulnerabilityDetails })));

function PageLoader() {
  return (
    <div
      className="flex min-h-[240px] items-center justify-center text-xs text-muted-foreground"
      role="status"
      aria-live="polite"
    >
      <div className="flex items-center gap-2.5">
        <span className="h-4 w-4 animate-spin rounded-full border-2 border-primary border-t-transparent" />
        <span>Loading module...</span>
      </div>
    </div>
  );
}

function ProtectedPage({ children }) {
  return (
    <ProtectedRoute>
      <AppShell>
        <Suspense fallback={<PageLoader />}>{children}</Suspense>
      </AppShell>
    </ProtectedRoute>
  );
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Suspense fallback={<PageLoader />}>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />
            <Route path="/" element={<ProtectedPage><SystemStatus /></ProtectedPage>} />
            <Route path="/dashboard" element={<ProtectedPage><Dashboard /></ProtectedPage>} />
            <Route path="/vulnerabilities" element={<ProtectedPage><Vulnerabilities /></ProtectedPage>} />
            <Route path="/vulnerabilities/:vulnerabilityId" element={<ProtectedPage><VulnerabilityDetails /></ProtectedPage>} />
            <Route path="/assets" element={<ProtectedPage><Assets /></ProtectedPage>} />
            <Route path="/assets/:assetId" element={<ProtectedPage><AssetDetails /></ProtectedPage>} />
            <Route path="/scans" element={<ProtectedPage><Scans /></ProtectedPage>} />
            <Route path="/scans/:scanId" element={<ProtectedPage><ScanDetails /></ProtectedPage>} />
            <Route path="/settings" element={<ProtectedPage><Settings /></ProtectedPage>} />
            <Route path="/remediation" element={<ProtectedPage><Remediation /></ProtectedPage>} />
            <Route path="/remediation/:taskId" element={<ProtectedPage><RemediationDetails /></ProtectedPage>} />
            <Route path="/reports" element={<ProtectedPage><Reports /></ProtectedPage>} />
            <Route path="/notifications" element={<ProtectedPage><Notifications /></ProtectedPage>} />
            <Route path="/audit-logs" element={<ProtectedPage><AuditLogs /></ProtectedPage>} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
