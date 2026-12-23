import React from "react";
import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SystemStatus } from "@/pages/SystemStatus";
import * as healthService from "@/services/healthService";

vi.mock("@/services/healthService");

describe("SystemStatus", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("displays healthy banner when FastAPI and PostgreSQL are connected", async () => {
    healthService.fetchLiveness.mockResolvedValue({
      status: "ok",
      service: "VulnTrack API",
      version: "0.1.0",
      environment: "development",
      timestamp: "2026-12-22T09:00:00Z",
    });
    healthService.fetchReadiness.mockResolvedValue({
      httpStatus: 200,
      data: {
        status: "ready",
        database: {
          status: "connected",
          dialect: "postgresql",
          latency_ms: 2.4,
          version: "PostgreSQL 16.4",
          error: null,
        },
      },
    });

    render(<SystemStatus />);

    await waitFor(() => {
      expect(screen.getByText(/Full Phase 1 stack connectivity verified/i)).toBeInTheDocument();
    });
    expect(screen.getByText("PostgreSQL 16.4")).toBeInTheDocument();
    expect(screen.getByText("Connected")).toBeInTheDocument();
  });

  it("displays degraded state when PostgreSQL is disconnected", async () => {
    healthService.fetchLiveness.mockResolvedValue({
      status: "ok",
      service: "VulnTrack API",
      version: "0.1.0",
      environment: "development",
      timestamp: "2026-12-22T09:00:00Z",
    });
    healthService.fetchReadiness.mockResolvedValue({
      httpStatus: 503,
      data: {
        status: "degraded",
        database: {
          status: "disconnected",
          dialect: "postgresql",
          latency_ms: 1.5,
          version: null,
          error: "PostgreSQL connection refused.",
        },
      },
    });

    render(<SystemStatus />);

    await waitFor(() => {
      expect(
        screen.getByText(/PostgreSQL is currently unreachable/i)
      ).toBeInTheDocument();
    });
    expect(screen.getByText("Disconnected")).toBeInTheDocument();
    expect(screen.getAllByText("PostgreSQL connection refused.").length).toBeGreaterThanOrEqual(1);
  });
});
