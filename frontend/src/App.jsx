import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "@/components/ProtectedRoute";
import { AuthProvider } from "@/contexts/AuthContext";
import { AppShell } from "@/layouts/AppShell";
import { AssetDetails } from "@/pages/AssetDetails";
import { Assets } from "@/pages/Assets";
import { Login } from "@/pages/Login";
import { Register } from "@/pages/Register";
import { ScanDetails } from "@/pages/ScanDetails";
import { Scans } from "@/pages/Scans";
import { Settings } from "@/pages/Settings";
import { SystemStatus } from "@/pages/SystemStatus";

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route
            path="/"
            element={
              <ProtectedRoute>
                <AppShell>
                  <SystemStatus />
                </AppShell>
              </ProtectedRoute>
            }
          />
          <Route
            path="/assets"
            element={
              <ProtectedRoute>
                <AppShell>
                  <Assets />
                </AppShell>
              </ProtectedRoute>
            }
          />
          <Route
            path="/assets/:assetId"
            element={
              <ProtectedRoute>
                <AppShell>
                  <AssetDetails />
                </AppShell>
              </ProtectedRoute>
            }
          />
          <Route
            path="/scans"
            element={
              <ProtectedRoute>
                <AppShell>
                  <Scans />
                </AppShell>
              </ProtectedRoute>
            }
          />
          <Route
            path="/scans/:scanId"
            element={
              <ProtectedRoute>
                <AppShell>
                  <ScanDetails />
                </AppShell>
              </ProtectedRoute>
            }
          />
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <AppShell>
                  <Settings />
                </AppShell>
              </ProtectedRoute>
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
