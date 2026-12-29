import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Vulnerabilities } from "@/pages/Vulnerabilities";
import { VulnerabilityDetails } from "@/pages/VulnerabilityDetails";
import * as assetService from "@/services/assetService";
import * as vulnerabilityService from "@/services/vulnerabilityService";

vi.mock("@/services/vulnerabilityService");
vi.mock("@/services/assetService");

const SAMPLE_VULN = {
  id: "vvvvvvvv-vvvv-vvvv-vvvv-vvvvvvvvvvvv",
  asset_id: "11111111-1111-1111-1111-111111111111",
  asset: {
    id: "11111111-1111-1111-1111-111111111111",
    name: "OWASP Juice Shop Lab",
    target_url: "http://juice-shop:3000",
    environment: "DEVELOPMENT",
    criticality: "HIGH",
  },
  title: "SQL Injection <script>alert(1)</script>",
  category: "SQL_INJECTION",
  description: "Possible SQL injection vulnerability.",
  affected_url: "http://juice-shop:3000/rest/products/search?q=test",
  normalized_endpoint: "http://juice-shop:3000/rest/products/search",
  http_method: "GET",
  parameter: "q",
  zap_plugin_id: "40018",
  cwe_id: "89",
  wasc_id: "19",
  severity: "HIGH",
  original_risk: "High",
  confidence: "HIGH",
  original_confidence: "High",
  cvss_score: null,
  cvss_vector: null,
  cvss_source: null,
  effective_cvss_score: 7.5,
  effective_cvss_source: "MANUAL",
  priority: "HIGH",
  priority_score: 70,
  priority_explanation:
    "Internal priority: HIGH (ranking score 70/100 — NOT an official CVSS score).",
  evidence: "<b>SQL syntax error</b>",
  remediation: "Use parameterized queries.",
  reference_links: ["https://owasp.org/www-community/attacks/SQL_Injection", "javascript:alert(1)"],
  fingerprint: "abc123fingerprint",
  verification_status: "UNVERIFIED",
  verified_by: null,
  verified_at: null,
  verification_notes: null,
  detection_count: 1,
  first_detected_at: "2026-12-22T10:00:00Z",
  last_detected_at: "2026-12-23T10:00:00Z",
  created_at: "2026-12-22T10:00:00Z",
  updated_at: "2026-12-23T10:00:00Z",
};

const SAMPLE_DETAIL = {
  ...SAMPLE_VULN,
  risk_breakdown: {
    severity: "HIGH",
    cvss_score: 7.5,
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvss_source: "MANUAL",
    asset_criticality: "HIGH",
    exploitability_info: "Unavailable",
    business_impact: "Unavailable",
    priority: "HIGH",
    priority_score: 70,
    score_note: "Internal risk ranking score (0-100), NOT an official CVSS score.",
    explanation: SAMPLE_VULN.priority_explanation,
  },
  detections: [
    {
      id: "dddddddd-dddd-dddd-dddd-dddddddddddd",
      scan_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
      scan_alert_id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
      detected_at: "2026-12-23T10:00:00Z",
      alert_snapshot: {
        risk: "High",
        confidence: "High",
        url: "http://juice-shop:3000/rest/products/search?q=test",
        evidence: "SQL syntax error",
      },
    },
  ],
  verification_history: [
    {
      id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
      previous_status: "UNVERIFIED",
      new_status: "CONFIRMED",
      changed_by: { id: "u1", name: "Alex", email: "alex@example.com" },
      notes: "Reproduced manually",
      changed_at: "2026-12-23T10:30:00Z",
    },
  ],
  assessments: [
    {
      id: "ffffffff-ffff-ffff-ffff-ffffffffffff",
      vulnerability_id: SAMPLE_VULN.id,
      source: "MANUAL",
      cvss_score: 7.5,
      cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
      cvss_version: "3.1",
      justification: "Initial manual scoring",
      assessed_by: { id: "u1", name: "Alex", email: "alex@example.com" },
      assessed_at: "2026-12-23T10:35:00Z",
    },
  ],
};

describe("Phase 6 Vulnerabilities UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    assetService.fetchAssets.mockResolvedValue({
      items: [SAMPLE_VULN.asset],
      total: 1,
      page: 1,
      page_size: 100,
    });
  });

  it("renders table, applies combined filters & search, and paginates", async () => {
    vulnerabilityService.fetchVulnerabilities.mockResolvedValue({
      items: [SAMPLE_VULN],
      total: 20,
      page: 1,
      page_size: 15,
    });

    render(
      <MemoryRouter>
        <Vulnerabilities />
      </MemoryRouter>
    );

    expect(await screen.findByText(SAMPLE_VULN.title)).toBeInTheDocument();
    expect(screen.getByText(/70\/100/)).toBeInTheDocument();
    expect(screen.getByText(/Page 1 \/ 2/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter by severity"), {
      target: { value: "HIGH" },
    });
    fireEvent.change(screen.getByLabelText("Filter by category"), {
      target: { value: "SQL_INJECTION" },
    });
    fireEvent.change(screen.getByLabelText("Search vulnerabilities"), {
      target: { value: "search" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Search$/i }));

    await waitFor(() => {
      expect(vulnerabilityService.fetchVulnerabilities).toHaveBeenLastCalledWith(
        expect.objectContaining({
          severity: "HIGH",
          category: "SQL_INJECTION",
          search: "search",
          page: 1,
          page_size: 15,
        })
      );
    });

    fireEvent.click(screen.getByRole("button", { name: /Next/i }));
    await waitFor(() => {
      expect(vulnerabilityService.fetchVulnerabilities).toHaveBeenLastCalledWith(
        expect.objectContaining({ page: 2 })
      );
    });
  });

  it("renders VulnerabilityDetails safely (escaped HTML, unsafe refs blocked) with histories", async () => {
    vulnerabilityService.fetchVulnerabilityById.mockResolvedValue(SAMPLE_DETAIL);

    render(
      <MemoryRouter initialEntries={[`/vulnerabilities/${SAMPLE_VULN.id}`]}>
        <Routes>
          <Route path="/vulnerabilities/:vulnerabilityId" element={<VulnerabilityDetails />} />
        </Routes>
      </MemoryRouter>
    );

    // Raw HTML tags rendered strictly as text, never executed
    expect(await screen.findByText("SQL Injection <script>alert(1)</script>")).toBeInTheDocument();
    expect(screen.getByText("<b>SQL syntax error</b>")).toBeInTheDocument();
    // Safe reference link rendered, javascript: link dropped
    expect(
      screen.getByRole("link", { name: /SQL_Injection/i })
    ).toHaveAttribute("href", "https://owasp.org/www-community/attacks/SQL_Injection");
    expect(screen.queryByText(/javascript:alert/i)).not.toBeInTheDocument();
    // Histories & CVSS/priority distinction visible
    expect(screen.getByText(/Detection History \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Verification History \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Reproduced manually/i)).toBeInTheDocument();
    expect(screen.getByText(/CWE-89/i)).toBeInTheDocument();
    expect(screen.getByText(/CVSS v3\.1/i)).toBeInTheDocument();
  });

  it("handles empty state and API error with retry", async () => {
    vulnerabilityService.fetchVulnerabilities
      .mockRejectedValueOnce(new Error("API offline"))
      .mockResolvedValueOnce({ items: [], total: 0, page: 1, page_size: 15 });

    render(
      <MemoryRouter>
        <Vulnerabilities />
      </MemoryRouter>
    );

    expect(await screen.findByText(/API offline/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText(/No vulnerabilities recorded yet/i)).toBeInTheDocument();
  });

  it("handles out-of-range page gracefully with Return to Page 1 button", async () => {
    vulnerabilityService.fetchVulnerabilities.mockResolvedValue({
      items: [],
      total: 20,
      page: 5,
      page_size: 15,
    });

    render(
      <MemoryRouter initialEntries={["/vulnerabilities?page=5"]}>
        <Vulnerabilities />
      </MemoryRouter>
    );

    expect(await screen.findByText(/Page 5 is out of range/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Return to Page 1/i }));
    await waitFor(() => {
      expect(vulnerabilityService.fetchVulnerabilities).toHaveBeenLastCalledWith(
        expect.objectContaining({ page: 1 })
      );
    });
  });
});
