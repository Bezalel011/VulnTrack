import { apiClient, stripEmptyParams } from "@/services/api";

export async function fetchRemediationSummary() {
  const response = await apiClient.get("/remediation/summary");
  return response.data;
}

export async function fetchAssignees() {
  const response = await apiClient.get("/remediation/assignees");
  return response.data;
}

export async function fetchRemediationTasks(params = {}) {
  const response = await apiClient.get("/remediation", { params: stripEmptyParams(params) });
  return response.data;
}

export async function fetchRemediationById(taskId) {
  const response = await apiClient.get(`/remediation/${taskId}`);
  return response.data;
}

export async function createRemediationTask(payload) {
  const response = await apiClient.post("/remediation", payload);
  return response.data;
}

export async function updateRemediationTask(taskId, payload) {
  const response = await apiClient.patch(`/remediation/${taskId}`, payload);
  return response.data;
}

export async function deleteRemediationTask(taskId) {
  await apiClient.delete(`/remediation/${taskId}`);
}

export async function assignRemediationTask(taskId, payload) {
  const response = await apiClient.post(`/remediation/${taskId}/assign`, payload);
  return response.data;
}

export async function addRemediationComment(taskId, comment) {
  const response = await apiClient.post(`/remediation/${taskId}/comments`, { comment });
  return response.data;
}

export async function startRescanVerification(taskId, scanType = "PASSIVE") {
  const response = await apiClient.post(`/remediation/${taskId}/verify`, {
    scan_type: scanType,
  });
  return response.data;
}

export async function fetchTaskVerifications(taskId) {
  const response = await apiClient.get(`/remediation/${taskId}/verification`);
  return response.data;
}
