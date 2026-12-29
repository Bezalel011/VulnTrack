import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Remediation } from "@/pages/Remediation";
import { RemediationDetails } from "@/pages/RemediationDetails";
import * as assetService from "@/services/assetService";
import * as remediationService from "@/services/remediationService";
import * as vulnerabilityService from "@/services/vulnerabilityService";

vi.mock("@/services/remediationService");
vi.mock("@/services/assetService");
vi.mock("@/services/vulnerabilityService");

const SAMPLE_TASK = {
  id: "rrrrrrrr-rrrr-rrrr-rrrr-rrrrrrrrrrrr",
  vulnerability_id: "vvvvvvvv-vvvv-vvvv-vvvv-vvvvvvvvvvvv",
  vulnerability: {
    id: "vvvvvvvv-vvvv-vvvv-vvvv-vvvvvvvvvvvv",
    title: "CSP Header Not Set",
    severity: "MEDIUM",
    category: "MISSING_SECURITY_HEADERS",
    priority: "HIGH",
    priority_score: 68,
    verification_status: "UNVERIFIED",
    normalized_endpoint: "http://juice-shop:3000",
    asset_id: "11111111-1111-1111-1111-111111111111",
    asset: {
      id: "11111111-1111-1111-1111-111111111111",
      name: "OWASP Juice Shop Lab",
      target_url: "http://juice-shop:3000",
      environment: "DEVELOPMENT",
      criticality: "HIGH",
    },
  },
  title: "Add CSP Header",
  description: "Configure Content-Security-Policy middleware.",
  status: "IN_PROGRESS",
  priority: "HIGH",
  assigned_to: { id: "u1", name: "Alex Analyst", email: "alex@example.com" },
  assigned_by: { id: "u2", name: "Admin", email: "admin@example.com" },
  created_by: { id: "u2", name: "Admin", email: "admin@example.com" },
  due_date: "2026-12-20T00:00:00Z",
  is_overdue: true,
  resolved_at: null,
  accepted_risk_reason: null,
  latest_verification_outcome: "FAILED",
  comments_count: 1,
  created_at: "2026-12-19T10:00:00Z",
  updated_at: "2026-12-22T10:00:00Z",
};

const SAMPLE_DETAIL = {
  ...SAMPLE_TASK,
  comments: [
    {
      id: "c1",
      remediation_task_id: SAMPLE_TASK.id,
      author: { id: "u1", name: "Alex Analyst", email: "alex@example.com" },
      comment: "<b>Draft patch ready</b>",
      created_at: "2026-12-22T11:00:00Z",
      updated_at: "2026-12-22T11:00:00Z",
    },
  ],
  history: [
    {
      id: "h1",
      remediation_task_id: SAMPLE_TASK.id,
      changed_by: { id: "u2", name: "Admin", email: "admin@example.com" },
      event_type: "STATUS_CHANGE",
      previous_status: "OPEN",
      new_status: "IN_PROGRESS",
      change_reason: "Started work",
      created_at: "2026-12-22T10:00:00Z",
    },
  ],
  verifications: [
    {
      id: "v1",
      remediation_task_id: SAMPLE_TASK.id,
      scan_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
      scan: {
        id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        scan_type: "PASSIVE",
        status: "COMPLETED",
        progress: 100,
        alerts_count: 18,
      },
      initiated_by: { id: "u1", name: "Alex Analyst", email: "alex@example.com" },
      outcome: "FAILED",
      explanation: "Vulnerability fingerprint was still detected.",
      verified_at: "2026-12-22T12:00:00Z",
      created_at: "2026-12-22T11:55:00Z",
    },
  ],
};

describe("Phase 7 Remediation Management UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    assetService.fetchAssets.mockResolvedValue({ items: [SAMPLE_TASK.vulnerability.asset], total: 1 });
    remediationService.fetchAssignees.mockResolvedValue([
      { id: "u1", name: "Alex Analyst", email: "alex@example.com", role: "SECURITY_ANALYST" },
    ]);
    vulnerabilityService.fetchVulnerabilities.mockResolvedValue({
      items: [SAMPLE_TASK.vulnerability],
      total: 1,
    });
  });

  it("renders summary cards, task table, filters, and overdue badge", async () => {
    remediationService.fetchRemediationSummary.mockResolvedValue({
      total_tasks: 1,
      open_tasks: 0,
      in_progress_tasks: 1,
      resolved_tasks: 0,
      accepted_risk_tasks: 0,
      overdue_tasks: 1,
      completion_percentage: 0,
    });
    remediationService.fetchRemediationTasks.mockResolvedValue({
      items: [SAMPLE_TASK],
      total: 1,
      page: 1,
      page_size: 15,
    });

    render(
      <MemoryRouter>
        <Remediation />
      </MemoryRouter>
    );

    expect(await screen.findByText("Add CSP Header")).toBeInTheDocument();
    expect(screen.getAllByText("Overdue").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("0% closed")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter by status"), {
      target: { value: "IN_PROGRESS" },
    });
    await waitFor(() => {
      expect(remediationService.fetchRemediationTasks).toHaveBeenLastCalledWith(
        expect.objectContaining({ status: "IN_PROGRESS", page: 1 })
      );
    });
  });

  it("renders RemediationDetails with escaped comments, history, and verification action", async () => {
    remediationService.fetchRemediationById.mockResolvedValue(SAMPLE_DETAIL);
    remediationService.addRemediationComment.mockResolvedValue({
      id: "c2",
      comment: "Verified header in dev",
    });
    remediationService.startRescanVerification.mockResolvedValue({
      id: "v2",
      outcome: "PENDING",
    });

    render(
      <MemoryRouter initialEntries={[`/remediation/${SAMPLE_TASK.id}`]}>
        <Routes>
          <Route path="/remediation/:taskId" element={<RemediationDetails />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText("Add CSP Header")).toBeInTheDocument();
    // Comment HTML rendered strictly as escaped text
    expect(screen.getByText("<b>Draft patch ready</b>")).toBeInTheDocument();
    expect(screen.getByText(/Vulnerability fingerprint was still detected/i)).toBeInTheDocument();
    expect(screen.getByText(/Started work/i)).toBeInTheDocument();

    // Add comment
    fireEvent.change(screen.getByLabelText("Remediation comment"), {
      target: { value: "Verified header in dev" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Comment/i }));
    await waitFor(() => {
      expect(remediationService.addRemediationComment).toHaveBeenCalledWith(
        SAMPLE_TASK.id,
        "Verified header in dev"
      );
    });

    // Trigger rescan verification
    fireEvent.click(screen.getByRole("button", { name: /Start Verification Scan/i }));
    await waitFor(() => {
      expect(remediationService.startRescanVerification).toHaveBeenCalledWith(
        SAMPLE_TASK.id,
        "PASSIVE"
      );
    });

    // Record manual fix while keeping verification pending
    remediationService.updateRemediationTask.mockResolvedValue({
      ...SAMPLE_DETAIL,
      manual_fix_recorded_at: "2026-12-29T10:00:00Z",
      manual_fix_note: "Fix deployed",
    });
    fireEvent.click(screen.getByRole("button", { name: /Mark Fix Applied \(Pending Verification\)/i }));
    await waitFor(() => {
      expect(remediationService.updateRemediationTask).toHaveBeenCalledWith(
        SAMPLE_TASK.id,
        expect.objectContaining({ manual_fix_recorded: true })
      );
    });
  });

  it("handles empty state and API error with retry", async () => {
    remediationService.fetchRemediationSummary.mockRejectedValueOnce(new Error("Service down"));
    remediationService.fetchRemediationTasks.mockRejectedValueOnce(new Error("Service down"));

    remediationService.fetchRemediationSummary.mockResolvedValueOnce({
      total_tasks: 0,
      open_tasks: 0,
      in_progress_tasks: 0,
      resolved_tasks: 0,
      accepted_risk_tasks: 0,
      overdue_tasks: 0,
      completion_percentage: 0,
    });
    remediationService.fetchRemediationTasks.mockResolvedValueOnce({
      items: [],
      total: 0,
      page: 1,
      page_size: 15,
    });

    render(
      <MemoryRouter>
        <Remediation />
      </MemoryRouter>
    );

    expect(await screen.findByText(/Service down/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText(/No remediation tasks created yet/i)).toBeInTheDocument();
  });

  it("renders archived task as read-only while preserving historical records", async () => {
    remediationService.fetchRemediationById.mockResolvedValue({
      ...SAMPLE_DETAIL,
      deleted_at: "2026-12-29T08:00:00Z",
      is_archived: true,
    });

    render(
      <MemoryRouter initialEntries={[`/remediation/${SAMPLE_TASK.id}`]}>
        <Routes>
          <Route path="/remediation/:taskId" element={<RemediationDetails />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText(/Archived Task \(Read-Only\)/i)).toBeInTheDocument();
    expect(screen.getByText("<b>Draft patch ready</b>")).toBeInTheDocument();
    expect(screen.getByText(/Started work/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save Assignment/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Update Status/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Add Comment/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Start Verification Scan/i })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /^Archive$/i })).not.toBeInTheDocument();
  });
});
