import { apiClient, setAccessToken } from "@/services/api";

export async function registerUser({ name, email, password }) {
  const response = await apiClient.post("/auth/register", { name, email, password });
  return response.data;
}

export async function loginUser({ email, password }) {
  const response = await apiClient.post("/auth/login", { email, password });
  setAccessToken(response.data.access_token);
  return response.data;
}

export async function refreshSession() {
  const response = await apiClient.post("/auth/refresh");
  setAccessToken(response.data.access_token);
  return response.data;
}

export async function logoutUser() {
  try {
    await apiClient.post("/auth/logout");
  } finally {
    setAccessToken(null);
  }
}

export async function fetchCurrentUser() {
  const response = await apiClient.get("/auth/me");
  return response.data;
}

export async function updateCurrentUser(payload) {
  const response = await apiClient.put("/auth/me", payload);
  return response.data;
}

export async function fetchUsers({ page = 1, pageSize = 20 } = {}) {
  const response = await apiClient.get("/users", {
    params: { page, page_size: pageSize },
  });
  return response.data;
}

export async function updateUserRole(userId, role) {
  const response = await apiClient.patch(`/users/${userId}/role`, { role });
  return response.data;
}

export async function updateUserStatus(userId, isActive) {
  const response = await apiClient.patch(`/users/${userId}/status`, { is_active: isActive });
  return response.data;
}
