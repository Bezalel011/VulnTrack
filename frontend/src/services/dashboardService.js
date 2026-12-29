import { apiClient } from "@/services/api";

export async function fetchDashboardSummary() {
  const response = await apiClient.get("/dashboard/summary");
  return response.data;
}

export async function fetchSeverityDistribution(includeInformational = false) {
  const response = await apiClient.get("/dashboard/severity-distribution", {
    params: { include_informational: includeInformational },
  });
  return response.data;
}

export async function fetchRecentScans(limit = 5) {
  const response = await apiClient.get("/dashboard/recent-scans", {
    params: { limit },
  });
  return response.data;
}

export async function fetchRecentVulnerabilities(limit = 5) {
  const response = await apiClient.get("/dashboard/recent-vulnerabilities", {
    params: { limit },
  });
  return response.data;
}

export async function fetchAssetRiskOverview(limit = 10) {
  const response = await apiClient.get("/dashboard/asset-risk", {
    params: { limit },
  });
  return response.data;
}
