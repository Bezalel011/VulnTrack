import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as authContext from "@/contexts/AuthContext";
import { AssetDetails } from "@/pages/AssetDetails";
import { Assets } from "@/pages/Assets";
import * as assetService from "@/services/assetService";
import * as scanService from "@/services/scanService";

vi.mock("@/services/assetService");
vi.mock("@/services/scanService");
vi.mock("@/contexts/AuthContext", async () => {
  const actual = await vi.importActual("@/contexts/AuthContext");
  return { ...actual, useAuth: vi.fn() };
});

const SAMPLE_ASSET = {
  id: "11111111-1111-1111-1111-111111111111",
  name: "OWASP Juice Shop",
  target_url: "http://localhost:3000",
  normalized_host: "localhost",
  description: "Local lab target",
  environment: "DEVELOPMENT",
  asset_type: "WEB_APPLICATION",
  criticality: "HIGH",
  owner_id: "22222222-2222-2222-2222-222222222222",
  owner: { id: "22222222-2222-2222-2222-222222222222", name: "Alex", email: "alex@example.com" },
  authorization_status: "PENDING",
  authorization_notes: null,
  authorized_by: null,
  authorized_at: null,
  allowlisted: true,
  is_active: true,
  created_at: "2026-12-22T10:00:00Z",
  updated_at: "2026-12-22T10:00:00Z",
};

describe("Phase 3 Asset Management UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authContext.useAuth.mockReturnValue({
      user: { id: "22222222-2222-2222-2222-222222222222", role: "SECURITY_ANALYST" },
      isAdmin: false,
    });
  });

  it("renders asset list and opens Add Asset modal with validation", async () => {
    assetService.fetchAssets.mockResolvedValue({
      items: [SAMPLE_ASSET],
      total: 1,
      page: 1,
      page_size: 10,
    });
    assetService.createAsset.mockResolvedValue(SAMPLE_ASSET);

    render(
      <MemoryRouter>
        <Assets />
      </MemoryRouter>
    );

    expect(await screen.findByText("OWASP Juice Shop")).toBeInTheDocument();
    expect(screen.getAllByText("Pending").length).toBeGreaterThanOrEqual(2);

    fireEvent.click(screen.getByRole("button", { name: /Add Asset/i }));
    expect(screen.getByText(/does NOT grant scanning permission/i)).toBeInTheDocument();

    // Test client validation for non-HTTP URL
    fireEvent.change(screen.getByLabelText(/Asset Name/i), { target: { value: "Bad Target" } });
    fireEvent.change(screen.getByLabelText(/Target URL/i), { target: { value: "ftp://example.com" } });
    fireEvent.click(screen.getByRole("button", { name: /Register Asset/i }));

    expect(await screen.findByText(/must start with http:\/\/ or https:\/\//i)).toBeInTheDocument();
    expect(assetService.createAsset).not.toHaveBeenCalled();

    // Valid submission calls backend
    fireEvent.change(screen.getByLabelText(/Target URL/i), {
      target: { value: "https://app.example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Register Asset/i }));

    await waitFor(() => {
      expect(assetService.createAsset).toHaveBeenCalledWith(
        expect.objectContaining({
          name: "Bad Target",
          target_url: "https://app.example.com",
        })
      );
    });
  });

  it("shows API error state when loading assets fails", async () => {
    assetService.fetchAssets.mockRejectedValue({
      response: { data: { error: { message: "Backend unavailable." } } },
    });

    render(
      <MemoryRouter>
        <Assets />
      </MemoryRouter>
    );

    expect(await screen.findByText("Backend unavailable.")).toBeInTheDocument();
  });

  it("shows empty state when no assets exist", async () => {
    assetService.fetchAssets.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 10 });

    render(
      <MemoryRouter>
        <Assets />
      </MemoryRouter>
    );

    expect(await screen.findByText(/No assets registered yet/i)).toBeInTheDocument();
  });

  it("renders AssetDetails scan-history empty state and hides Admin controls for analysts", async () => {
    assetService.fetchAssetById.mockResolvedValue(SAMPLE_ASSET);
    scanService.fetchScans.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 10 });

    render(
      <MemoryRouter initialEntries={[`/assets/${SAMPLE_ASSET.id}`]}>
        <Routes>
          <Route path="/assets/:assetId" element={<AssetDetails />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText("OWASP Juice Shop")).toBeInTheDocument();
    expect(screen.getByText(/No scans recorded yet/i)).toBeInTheDocument();
    expect(screen.getAllByText(/In ALLOW_SCAN_TARGETS/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole("button", { name: /Start Scan/i })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /Authorize Target/i })).not.toBeInTheDocument();
  });
});
