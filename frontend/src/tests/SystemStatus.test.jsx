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

  it("displays healthy banner and PostgreSQL + Redis cards when connected", async () => {
    healthService.fetchLiveness.mockResolvedValue({
      status: "ok",
      service: "VulnTrack API",
      version: "1.0.0",
      environment: "development",
      timestamp: "2026-12-29T09:00:00Z",
    });
    healthService.fetchReadiness.mockResolvedValue({
      httpStatus: 200,
      data: {
        status: "ready",
        database: {
          status: "connected",
          dialect: "postgresql",
          latency_ms: 2.4,
          version: "PostgreSQL 16.16",
          error: null,
        },
        redis: {
          status: "connected",
          latency_ms: 1.2,
          version: "Redis 7.4.12",
          error: null,
        },
      },
    });

    render(<SystemStatus />);

    await waitFor(() => {
      expect(
        screen.getByText(/Full VulnTrack stack connectivity verified/i)
      ).toBeInTheDocument();
    });
    expect(screen.getByText("PostgreSQL 16.16")).toBeInTheDocument();
    expect(screen.getByText("Redis 7.4.12")).toBeInTheDocument();
    expect(screen.getByText("Responding to PING")).toBeInTheDocument();
    expect(screen.getAllByText("Connected").length).toBeGreaterThanOrEqual(2);
  });

  it("displays degraded state when PostgreSQL is disconnected", async () => {
    healthService.fetchLiveness.mockResolvedValue({
      status: "ok",
      service: "VulnTrack API",
      version: "1.0.0",
      environment: "development",
      timestamp: "2026-12-29T09:00:00Z",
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
        redis: {
          status: "connected",
          latency_ms: 0.9,
          version: "Redis 7.4.12",
          error: null,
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

  it("displays Redis warning when core DB is ready but Redis is unreachable", async () => {
    healthService.fetchLiveness.mockResolvedValue({
      status: "ok",
      service: "VulnTrack API",
      version: "1.0.0",
      environment: "development",
      timestamp: "2026-12-29T09:00:00Z",
    });
    healthService.fetchReadiness.mockResolvedValue({
      httpStatus: 200,
      data: {
        status: "ready",
        database: {
          status: "connected",
          dialect: "postgresql",
          latency_ms: 2.0,
          version: "PostgreSQL 16.16",
          error: null,
        },
        redis: {
          status: "disconnected",
          latency_ms: 2001.0,
          version: null,
          error: "Redis connection failed.",
        },
      },
    });

    render(<SystemStatus />);

    await waitFor(() => {
      expect(
        screen.getByText(/Redis broker is currently unreachable/i)
      ).toBeInTheDocument();
    });
    expect(screen.getAllByText("Redis connection failed.").length).toBeGreaterThanOrEqual(1);
  });
});
