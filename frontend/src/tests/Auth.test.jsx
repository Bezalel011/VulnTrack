import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ProtectedRoute } from "@/components/ProtectedRoute";
import * as authContext from "@/contexts/AuthContext";
import { Login } from "@/pages/Login";
import { Register } from "@/pages/Register";

vi.mock("@/contexts/AuthContext", async () => {
  const actual = await vi.importActual("@/contexts/AuthContext");
  return {
    ...actual,
    useAuth: vi.fn(),
  };
});

describe("Phase 2 Authentication UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("redirects unauthenticated users from ProtectedRoute to /login", () => {
    authContext.useAuth.mockReturnValue({
      user: null,
      initializing: false,
      isAuthenticated: false,
      login: vi.fn(),
    });

    render(
      <MemoryRouter initialEntries={["/settings"]}>
        <Routes>
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <div>Secret Settings</div>
              </ProtectedRoute>
            }
          />
          <Route path="/login" element={<div>Login Page</div>} />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.getByText("Login Page")).toBeInTheDocument();
    expect(screen.queryByText("Secret Settings")).not.toBeInTheDocument();
  });

  it("blocks unauthorized roles on ProtectedRoute", () => {
    authContext.useAuth.mockReturnValue({
      user: { id: "1", email: "a@b.com", role: "SECURITY_ANALYST" },
      initializing: false,
      isAuthenticated: true,
    });

    render(
      <MemoryRouter initialEntries={["/admin"]}>
        <Routes>
          <Route
            path="/admin"
            element={
              <ProtectedRoute allowedRoles={["ADMIN"]}>
                <div>Admin Console</div>
              </ProtectedRoute>
            }
          />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.getByText("Access Denied")).toBeInTheDocument();
    expect(screen.queryByText("Admin Console")).not.toBeInTheDocument();
  });

  it("submits Login credentials and navigates to protected home", async () => {
    const mockLogin = vi.fn().mockResolvedValue({ id: "1", email: "alex@example.com", role: "SECURITY_ANALYST" });
    authContext.useAuth.mockReturnValue({
      login: mockLogin,
    });

    render(
      <MemoryRouter initialEntries={["/login"]}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/" element={<div>Home Dashboard</div>} />
        </Routes>
      </MemoryRouter>
    );

    fireEvent.change(screen.getByLabelText(/Email Address/i), {
      target: { value: "alex@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "StrongPassword!123" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Sign In/i }));

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalledWith({
        email: "alex@example.com",
        password: "StrongPassword!123",
      });
    });
    expect(screen.getByText("Home Dashboard")).toBeInTheDocument();
  });

  it("validates password confirmation on Register page", async () => {
    const mockRegister = vi.fn();
    authContext.useAuth.mockReturnValue({
      register: mockRegister,
    });

    render(
      <MemoryRouter initialEntries={["/register"]}>
        <Routes>
          <Route path="/register" element={<Register />} />
        </Routes>
      </MemoryRouter>
    );

    fireEvent.change(screen.getByLabelText(/Full Name/i), { target: { value: "Alex Rivera" } });
    fireEvent.change(screen.getByLabelText(/Email Address/i), { target: { value: "alex@example.com" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "StrongPassword!123" } });
    fireEvent.change(screen.getByLabelText(/Confirm Password/i), { target: { value: "Different!123" } });
    fireEvent.click(screen.getByRole("button", { name: /Create Account/i }));

    expect(await screen.findByText(/Passwords do not match/i)).toBeInTheDocument();
    expect(mockRegister).not.toHaveBeenCalled();
  });
});
