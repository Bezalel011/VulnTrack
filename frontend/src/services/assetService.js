import { apiClient, stripEmptyParams } from "@/services/api";

export async function fetchAssets(params = {}) {
  const response = await apiClient.get("/assets", { params: stripEmptyParams(params) });
  return response.data;
}

export async function fetchAssetById(assetId) {
  const response = await apiClient.get(`/assets/${assetId}`);
  return response.data;
}

export async function createAsset(payload) {
  const response = await apiClient.post("/assets", payload);
  return response.data;
}

export async function updateAsset(assetId, payload) {
  const response = await apiClient.put(`/assets/${assetId}`, payload);
  return response.data;
}

export async function deleteAsset(assetId) {
  await apiClient.delete(`/assets/${assetId}`);
}

export async function updateAssetStatus(assetId, isActive) {
  const response = await apiClient.patch(`/assets/${assetId}/status`, { is_active: isActive });
  return response.data;
}

export async function updateAssetAuthorization(assetId, payload) {
  const response = await apiClient.patch(`/assets/${assetId}/authorization`, payload);
  return response.data;
}
