import { apiClient, stripEmptyParams } from "@/services/api";

export async function fetchReports(params = {}) {
  const response = await apiClient.get("/reports", { params: stripEmptyParams(params) });
  return response.data;
}

export async function generateReport(payload) {
  const response = await apiClient.post("/reports/generate", payload);
  return response.data;
}

export async function downloadReportPdf(reportId, suggestedName = null) {
  const response = await apiClient.get(`/reports/${reportId}/download`, {
    responseType: "blob",
  });
  const blobUrl = window.URL.createObjectURL(new Blob([response.data], { type: "application/pdf" }));
  const link = document.createElement("a");
  link.href = blobUrl;
  link.download = suggestedName || `vulntrack-report-${String(reportId).slice(0, 8)}.pdf`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(blobUrl);
}
