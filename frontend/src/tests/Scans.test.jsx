import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ScanDetails } from "@/pages/ScanDetails";
import { Scans } from "@/pages/Scans";
import * as assetService from "@/services/assetService";
import * as scanService from "@/services/scanService";

vi.mock("@/services/scanService");
vi.mock("@/services/assetService");

const SAMPLE_SCAN = {
  id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  asset_id: "11111111-1111-1111-1111-111111111111",
  asset: {
    id: "11111111-1111-1111-1111-111111111111",
    name: "OWASP Juice Shop",
    target_url: "http://juice-shop:3000",
    environment: "DEVELOPMENT",
    criticality: "HIGH",
  },
  initiated_by: "22222222-2222-2222-2222-222222222222",
  initiator: { id: "22222222-2222-2222-2222-222222222222", name: "Alex", email: "alex@example.com" },
  scan_type: "PASSIVE",
  status: "COMPLETED",
  progress: 100,
  celery_task_id: "celery-abc123",
  target_url_snapshot: "http://juice-shop:3000",
  alerts_count: 1,
  started_at: "2026-12-22T12:00:00Z",
  completed_at: "2026-12-22T12:01:00Z",
  error_message: null,
  created_at: "2026-12-22T11:59:50Z",
  updated_at: "2026-12-22T12:01:00Z",
  alerts: [
    {
      id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
      plugin_id: "10020",
      title: "Missing Anti-clickjacking Header",
      url: "http://juice-shop:3000/",
      method: "GET",
      param: "X-Frame-Options",
      risk: "Medium",
      confidence: "Medium",
      description: "Response missing frame protection.",
      evidence: "",
      solution: "Add X-Frame-Options or CSP frame-ancestors.",
      raw_payload: { pluginId: "10020", name: "Missing Anti-clickjacking Header" },
      created_at: "2026-12-22T12:01:00Z",
    },
  ],
};

describe("Phase 4 Automated Scanning UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    scanService.fetchZapHealth.mockResolvedValue({
      status: "connected",
      version: "2.15.0",
      latency_ms: 4.2,
      error: null,
    });
  });

  it("renders scan history and ZAP health badge", async () => {
    scanService.fetchScans.mockResolvedValue({
      items: [SAMPLE_SCAN],
      total: 1,
      page: 1,
      page_size: 10,
    });

    render(
      <MemoryRouter>
        <Scans />
      </MemoryRouter>
    );

    expect(await screen.findByText("OWASP Juice Shop")).toBeInTheDocument();
    expect(screen.getByText(/ZAP: Online \(2.15.0\)/i)).toBeInTheDocument();
    expect(screen.getByText("100%")).toBeInTheDocument();
  });

  it("disables Queue Scan when asset is not authorized in StartScanModal", async () => {
    scanService.fetchScans.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 10 });
    assetService.fetchAssets.mockResolvedValue({
      items: [
        {
          id: "11111111-1111-1111-1111-111111111111",
          name: "Pending App",
          target_url: "https://example.org",
          is_active: true,
          authorization_status: "PENDING",
          allowlisted: false,
        },
      ],
      total: 1,
      page: 1,
      page_size: 100,
    });

    render(
      <MemoryRouter>
        <Scans />
      </MemoryRouter>
    );

    fireEvent.click(await screen.findByRole("button", { name: /Start Scan/i }));
    await waitFor(() => {
      expect(screen.getByText(/Admin approval is required before scanning/i)).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /Queue Scan/i })).toBeDisabled();
  });

  it("renders ScanDetails with raw alert preview and expandable payload", async () => {
    scanService.fetchScanById.mockResolvedValue(SAMPLE_SCAN);

    render(
      <MemoryRouter initialEntries={[`/scans/${SAMPLE_SCAN.id}`]}>
        <Routes>
          <Route path="/scans/:scanId" element={<ScanDetails />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText("Missing Anti-clickjacking Header")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Details/i }));
    expect(screen.getByText(/Add X-Frame-Options/i)).toBeInTheDocument();
    expect(screen.getByText(/Raw ZAP JSON Payload/i)).toBeInTheDocument();
  });
});
