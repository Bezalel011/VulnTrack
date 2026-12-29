import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AuditLogs } from "@/pages/AuditLogs";
import { Notifications } from "@/pages/Notifications";
import { Reports } from "@/pages/Reports";
import * as assetService from "@/services/assetService";
import * as auditLogService from "@/services/auditLogService";
import * as notificationService from "@/services/notificationService";
import * as reportService from "@/services/reportService";
import * as scanService from "@/services/scanService";

vi.mock("@/services/reportService");
vi.mock("@/services/notificationService");
vi.mock("@/services/auditLogService");
vi.mock("@/services/assetService");
vi.mock("@/services/scanService");

describe("Phase 8 Reports, Notifications & Audit Logs UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    assetService.fetchAssets.mockResolvedValue({ items: [], total: 0 });
    scanService.fetchScans.mockResolvedValue({ items: [], total: 0 });
  });

  it("renders Reports list, generates OVERALL PDF, and downloads completed report", async () => {
    const sampleReport = {
      id: "11111111-1111-1111-1111-111111111111",
      title: "Q4 Assessment",
      report_type: "OVERALL",
      status: "COMPLETED",
      summary_snapshot: { severity_counts: { total: 5 } },
      generated_at: "2026-12-29T10:00:00Z",
      created_at: "2026-12-29T10:00:00Z",
    };
    reportService.fetchReports.mockResolvedValue({
      items: [sampleReport],
      total: 1,
      page: 1,
      page_size: 15,
    });
    reportService.generateReport.mockResolvedValue(sampleReport);
    reportService.downloadReportPdf.mockResolvedValue(undefined);

    render(
      <MemoryRouter>
        <Reports />
      </MemoryRouter>
    );

    expect(await screen.findByText("Q4 Assessment")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Generate PDF/i }));
    await waitFor(() => {
      expect(reportService.generateReport).toHaveBeenCalledWith(
        expect.objectContaining({ report_type: "OVERALL" })
      );
    });

    fireEvent.click(screen.getByRole("button", { name: /Download PDF/i }));
    await waitFor(() => {
      expect(reportService.downloadReportPdf).toHaveBeenCalledWith(
        sampleReport.id,
        expect.stringContaining(".pdf")
      );
    });
  });

  it("renders Notifications, marks one read, marks all read, and deletes", async () => {
    const notif = {
      id: "22222222-2222-2222-2222-222222222222",
      title: "Critical Finding: SQLi",
      message: "Detected on Juice Shop.",
      notification_type: "CRITICAL_VULNERABILITY",
      is_read: false,
      created_at: "2026-12-29T10:00:00Z",
    };
    notificationService.fetchNotifications.mockResolvedValue({
      items: [notif],
      total: 1,
      unread_count: 1,
      page: 1,
      page_size: 15,
    });
    notificationService.markNotificationRead.mockResolvedValue({ ...notif, is_read: true });
    notificationService.markAllNotificationsRead.mockResolvedValue({ updated_count: 1, unread_count: 0 });
    notificationService.deleteNotification.mockResolvedValue(undefined);

    render(
      <MemoryRouter>
        <Notifications />
      </MemoryRouter>
    );

    expect(await screen.findByText("Critical Finding: SQLi")).toBeInTheDocument();
    expect(screen.getByText(/1 unread/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Mark Read/i }));
    await waitFor(() => expect(notificationService.markNotificationRead).toHaveBeenCalledWith(notif.id));

    fireEvent.click(screen.getByRole("button", { name: /Mark All Read/i }));
    await waitFor(() => expect(notificationService.markAllNotificationsRead).toHaveBeenCalled());

    fireEvent.click(screen.getByRole("button", { name: /Delete notification/i }));
    await waitFor(() => expect(notificationService.deleteNotification).toHaveBeenCalledWith(notif.id));
  });

  it("renders Audit Logs with filter and expandable sanitized metadata", async () => {
    auditLogService.fetchAuditLogs.mockResolvedValue({
      items: [
        {
          id: "33333333-3333-3333-3333-333333333333",
          actor: { name: "Admin", email: "admin@example.com" },
          action: "AUTH_LOGIN_SUCCESS",
          entity_type: "AUTH",
          entity_id: "user-12345678",
          description: "User signed in.",
          metadata_json: { role: "ADMIN" },
          ip_address: "127.0.0.1",
          created_at: "2026-12-29T10:00:00Z",
        },
      ],
      total: 1,
      page: 1,
      page_size: 20,
    });

    render(
      <MemoryRouter>
        <AuditLogs />
      </MemoryRouter>
    );

    expect(await screen.findByText("AUTH_LOGIN_SUCCESS")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Details/i }));
    expect(screen.getByText(/"role": "ADMIN"/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter by entity type"), {
      target: { value: "ASSET" },
    });
    await waitFor(() => {
      expect(auditLogService.fetchAuditLogs).toHaveBeenLastCalledWith(
        expect.objectContaining({ entity_type: "ASSET", page: 1 })
      );
    });
  });

  it("shows an error state when PDF report generation finishes with FAILED status", async () => {
    reportService.fetchReports.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 15 });
    reportService.generateReport.mockResolvedValue({
      id: "44444444-4444-4444-4444-444444444444",
      title: "Broken Report",
      report_type: "OVERALL",
      status: "FAILED",
      error_message: "Unable to generate PDF report due to an internal rendering error.",
    });

    render(
      <MemoryRouter>
        <Reports />
      </MemoryRouter>
    );

    expect(await screen.findByText(/No PDF reports have been generated yet/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Generate PDF/i }));
    await waitFor(() => {
      expect(screen.getAllByText(/internal rendering error/i).length).toBeGreaterThanOrEqual(1);
    });
  });

  it("dispatches notifications-updated event when loading unread count", async () => {
    const listener = vi.fn();
    window.addEventListener("vulntrack:notifications-updated", listener);
    notificationService.fetchNotifications.mockResolvedValue({
      items: [],
      total: 0,
      unread_count: 3,
      page: 1,
      page_size: 15,
    });

    render(
      <MemoryRouter>
        <Notifications />
      </MemoryRouter>
    );

    await waitFor(() => expect(listener).toHaveBeenCalled());
    expect(listener.mock.calls[0][0].detail).toEqual({ unreadCount: 3 });
    window.removeEventListener("vulntrack:notifications-updated", listener);
  });
});
