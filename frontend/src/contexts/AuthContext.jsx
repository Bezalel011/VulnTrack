import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { setAccessToken, setOnAuthFailure } from "@/services/api";
import {
  loginUser,
  logoutUser,
  refreshSession,
  registerUser,
  updateCurrentUser,
} from "@/services/authService";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [initializing, setInitializing] = useState(true);

  const clearSession = useCallback(() => {
    setAccessToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    setOnAuthFailure(clearSession);
    return () => setOnAuthFailure(null);
  }, [clearSession]);

  // On page load, silently exchange the HttpOnly refresh cookie (if present) for an in-memory access token.
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await refreshSession();
        if (active) {
          setUser(data.user);
        }
      } catch {
        if (active) {
          clearSession();
        }
      } finally {
        if (active) {
          setInitializing(false);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [clearSession]);

  const login = useCallback(async (credentials) => {
    const data = await loginUser(credentials);
    setUser(data.user);
    return data.user;
  }, []);

  const register = useCallback(async (payload) => {
    return registerUser(payload);
  }, []);

  const logout = useCallback(async () => {
    try {
      await logoutUser();
    } finally {
      clearSession();
    }
  }, [clearSession]);

  const updateProfile = useCallback(
    async (payload, { clearOnPasswordChange = true } = {}) => {
      const updated = await updateCurrentUser(payload);
      if (payload.new_password && clearOnPasswordChange) {
        // Password change revokes server-side refresh tokens; require fresh sign-in.
        clearSession();
      } else if (!payload.new_password) {
        setUser(updated);
      }
      return updated;
    },
    [clearSession]
  );

  const value = useMemo(
    () => ({
      user,
      initializing,
      isAuthenticated: Boolean(user),
      isAdmin: user?.role === "ADMIN",
      login,
      register,
      logout,
      clearSession,
      updateProfile,
    }),
    [user, initializing, login, register, logout, clearSession, updateProfile]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an AuthProvider");
  }
  return ctx;
}
