import { apiClient, stripEmptyParams } from "@/services/api";

export async function fetchZapHealth() {
  try {
    const response = await apiClient.get("/scans/health");
    return response.data;
  } catch (error) {
    if (error.response?.data?.status) {
      return error.response.data;
    }
    throw error;
  }
}

export async function startScan({ asset_id, scan_type }) {
  const response = await apiClient.post("/scans", { asset_id, scan_type });
  return response.data;
}

export async function fetchScans(params = {}) {
  const response = await apiClient.get("/scans", { params: stripEmptyParams(params) });
  return response.data;
}

export async function fetchScanById(scanId) {
  const response = await apiClient.get(`/scans/${scanId}`);
  return response.data;
}

export async function fetchScanStatus(scanId) {
  const response = await apiClient.get(`/scans/${scanId}/status`);
  return response.data;
}

export async function cancelScan(scanId) {
  const response = await apiClient.post(`/scans/${scanId}/cancel`);
  return response.data;
}
