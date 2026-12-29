import { apiClient, stripEmptyParams } from "@/services/api";

export async function fetchAuditLogs(params = {}) {
  const response = await apiClient.get("/audit-logs", { params: stripEmptyParams(params) });
  return response.data;
}
