import React from "react";
import { Navigate, useLocation } from "react-router-dom";
import { Shield } from "lucide-react";
import { useAuth } from "@/contexts/AuthContext";

export function ProtectedRoute({ children, allowedRoles }) {
  const { user, initializing, isAuthenticated } = useAuth();
  const location = useLocation();

  if (initializing) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background text-foreground">
        <div className="flex flex-col items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-primary">
            <Shield className="h-5 w-5 animate-pulse" />
          </div>
          <p className="text-xs text-muted-foreground">Restoring secure session...</p>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  if (allowedRoles && allowedRoles.length > 0 && !allowedRoles.includes(user.role)) {
    return (
      <div className="mx-auto max-w-lg py-16 text-center">
        <h2 className="text-lg font-bold text-foreground">Access Denied</h2>
        <p className="mt-2 text-xs text-muted-foreground">
          Your role ({user.role}) does not have permission to view this page.
        </p>
      </div>
    );
  }

  return children;
}
