import { apiClient } from "@/services/api";

/**
 * Fetch API liveness status from GET /api/v1/health.
 */
export async function fetchLiveness() {
  const response = await apiClient.get("/health");
  return response.data;
}

/**
 * Fetch API + PostgreSQL readiness status from GET /api/v1/health/ready.
 * Note: FastAPI intentionally returns HTTP 503 with the same JSON payload
 * when PostgreSQL is disconnected, so we parse error.response.data cleanly.
 */
export async function fetchReadiness() {
  try {
    const response = await apiClient.get("/health/ready");
    return { httpStatus: response.status, data: response.data };
  } catch (error) {
    if (error.response && error.response.data && error.response.data.database) {
      return { httpStatus: error.response.status, data: error.response.data };
    }
    throw error;
  }
}
