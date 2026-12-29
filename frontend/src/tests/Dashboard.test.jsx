import React from "react";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Dashboard } from "@/pages/Dashboard";
import * as dashboardService from "@/services/dashboardService";

vi.mock("@/services/dashboardService");

describe("Phase 6 Security Dashboard UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders live statistics, chart, recent activity, asset risk, and Phase 7 remediation notice", async () => {
    dashboardService.fetchDashboardSummary.mockResolvedValue({
      total_assets: 2,
      completed_scans: 3,
      total_vulnerabilities: 12,
      critical_vulnerabilities: 1,
      high_vulnerabilities: 2,
      medium_vulnerabilities: 5,
      low_vulnerabilities: 3,
      informational_vulnerabilities: 1,
      remediation_available: true,
      remediation_note: "Live remediation task tracking aggregated from PostgreSQL.",
      remediation: {
        total_tasks: 4,
        open_tasks: 1,
        in_progress_tasks: 1,
        resolved_tasks: 1,
        accepted_risk_tasks: 1,
        overdue_tasks: 0,
        completion_percentage: 50.0,
      },
    });
    dashboardService.fetchSeverityDistribution.mockResolvedValue([
      { severity: "CRITICAL", label: "Critical", count: 1 },
      { severity: "HIGH", label: "High", count: 2 },
      { severity: "MEDIUM", label: "Medium", count: 5 },
      { severity: "LOW", label: "Low", count: 3 },
    ]);
    dashboardService.fetchRecentScans.mockResolvedValue([
      {
        id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        asset_id: "11111111-1111-1111-1111-111111111111",
        asset_name: "OWASP Juice Shop Lab",
        target_url: "http://juice-shop:3000",
        scan_type: "ACTIVE",
        status: "COMPLETED",
        progress: 100,
        started_at: "2026-12-23T01:00:00Z",
        completed_at: "2026-12-23T01:05:00Z",
        alerts_count: 555,
        vulnerabilities_found: 553,
      },
    ]);
    dashboardService.fetchRecentVulnerabilities.mockResolvedValue([
      {
        id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        title: "Content Security Policy (CSP) Header Not Set",
        asset_id: "11111111-1111-1111-1111-111111111111",
        asset_name: "OWASP Juice Shop Lab",
        severity: "MEDIUM",
        category: "MISSING_SECURITY_HEADERS",
        effective_cvss_score: null,
        effective_cvss_source: null,
        priority: "MEDIUM",
        priority_score: 37,
        verification_status: "UNVERIFIED",
        last_detected_at: "2026-12-23T01:05:00Z",
      },
    ]);
    dashboardService.fetchAssetRiskOverview.mockResolvedValue([
      {
        asset_id: "11111111-1111-1111-1111-111111111111",
        asset_name: "OWASP Juice Shop Lab",
        target_url: "http://juice-shop:3000",
        environment: "DEVELOPMENT",
        asset_criticality: "HIGH",
        total_vulnerabilities: 12,
        critical_count: 1,
        high_count: 2,
        medium_count: 5,
        low_count: 3,
        informational_count: 1,
        highest_priority: "HIGH",
        highest_priority_score: 68,
        overall_risk: "HIGH",
      },
    ]);

    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    );

    expect(await screen.findByText("Security Dashboard")).toBeInTheDocument();
    expect(await screen.findByText("Vulnerability Severity Distribution")).toBeInTheDocument();
    expect(screen.getByText("Content Security Policy (CSP) Header Not Set")).toBeInTheDocument();
    expect(screen.getAllByText("OWASP Juice Shop Lab").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Asset-Wise Risk Overview")).toBeInTheDocument();
    expect(screen.getByText("Remediation Progress")).toBeInTheDocument();
    expect(screen.getByText("50%")).toBeInTheDocument();
    expect(screen.getByText("68/100")).toBeInTheDocument();
  });

  it("renders empty states when database has no records", async () => {
    dashboardService.fetchDashboardSummary.mockResolvedValue({
      total_assets: 0,
      completed_scans: 0,
      total_vulnerabilities: 0,
      critical_vulnerabilities: 0,
      high_vulnerabilities: 0,
      medium_vulnerabilities: 0,
      low_vulnerabilities: 0,
      informational_vulnerabilities: 0,
      remediation_available: false,
    });
    dashboardService.fetchSeverityDistribution.mockResolvedValue([
      { severity: "CRITICAL", label: "Critical", count: 0 },
      { severity: "HIGH", label: "High", count: 0 },
      { severity: "MEDIUM", label: "Medium", count: 0 },
      { severity: "LOW", label: "Low", count: 0 },
    ]);
    dashboardService.fetchRecentScans.mockResolvedValue([]);
    dashboardService.fetchRecentVulnerabilities.mockResolvedValue([]);
    dashboardService.fetchAssetRiskOverview.mockResolvedValue([]);

    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    );

    expect(await screen.findByText(/No Critical, High, Medium, or Low findings yet/i)).toBeInTheDocument();
    expect(screen.getByText(/No scans have been initiated yet/i)).toBeInTheDocument();
    expect(screen.getByText(/No deduplicated vulnerabilities recorded yet/i)).toBeInTheDocument();
    expect(screen.getByText(/No registered assets available for risk overview/i)).toBeInTheDocument();
  });

  it("renders API error state with retry button", async () => {
    dashboardService.fetchDashboardSummary.mockRejectedValue(new Error("Backend unavailable"));
    dashboardService.fetchSeverityDistribution.mockRejectedValue(new Error("Backend unavailable"));
    dashboardService.fetchRecentScans.mockRejectedValue(new Error("Backend unavailable"));
    dashboardService.fetchRecentVulnerabilities.mockRejectedValue(new Error("Backend unavailable"));
    dashboardService.fetchAssetRiskOverview.mockRejectedValue(new Error("Backend unavailable"));

    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getAllByText(/Backend unavailable/i).length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByRole("button", { name: /Retry/i })).toBeInTheDocument();
  });
});
