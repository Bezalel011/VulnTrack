import axios from "axios";

const baseURL = import.meta.env.VITE_API_BASE_URL || "/api/v1";

// Keep short-lived access tokens strictly in memory — never in localStorage or sessionStorage.
let inMemoryAccessToken = null;
let onAuthFailureHandler = null;
let refreshInFlight = null;

export function setAccessToken(token) {
  inMemoryAccessToken = token || null;
}

export function getAccessToken() {
  return inMemoryAccessToken;
}

export function setOnAuthFailure(handler) {
  onAuthFailureHandler = handler;
}

export const apiClient = axios.create({
  baseURL,
  timeout: 10000,
  withCredentials: true, // Send/receive HttpOnly refresh token cookies
  headers: {
    "Content-Type": "application/json",
  },
});

const AUTH_NO_RETRY_PATHS = ["/auth/login", "/auth/register", "/auth/refresh", "/auth/logout"];

apiClient.interceptors.request.use((config) => {
  if (inMemoryAccessToken && !config.headers.Authorization) {
    config.headers.Authorization = `Bearer ${inMemoryAccessToken}`;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    const status = error.response?.status;
    const requestUrl = originalRequest?.url || "";
    const isAuthBypass = AUTH_NO_RETRY_PATHS.some((path) => requestUrl.includes(path));

    if (status === 401 && originalRequest && !originalRequest._retry && !isAuthBypass) {
      originalRequest._retry = true;
      try {
        if (!refreshInFlight) {
          refreshInFlight = apiClient
            .post("/auth/refresh")
            .then((res) => {
              setAccessToken(res.data.access_token);
              return res.data;
            })
            .finally(() => {
              refreshInFlight = null;
            });
        }
        const refreshed = await refreshInFlight;
        originalRequest.headers.Authorization = `Bearer ${refreshed.access_token}`;
        return apiClient(originalRequest);
      } catch (refreshError) {
        setAccessToken(null);
        if (onAuthFailureHandler) {
          onAuthFailureHandler();
        }
        return Promise.reject(refreshError);
      }
    }

    return Promise.reject(error);
  }
);

export const API_DOCS_URL =
  import.meta.env.VITE_API_DOCS_URL || "http://127.0.0.1:8000/docs";

/** Strip empty, nullish, and sentinel "ALL" filter values before sending query params. */
export function stripEmptyParams(params = {}) {
  const cleanParams = {};
  Object.entries(params).forEach(([key, value]) => {
    if (value !== "" && value !== null && value !== undefined && value !== "ALL") {
      cleanParams[key] = value;
    }
  });
  return cleanParams;
}

/** Extract a safe, user-friendly error message from FastAPI JSON responses. */
export function extractApiError(error, fallback = "Something went wrong. Please try again.") {
  const errObj = error?.response?.data?.error;
  if (errObj?.code === "VALIDATION_ERROR" && Array.isArray(errObj.detail) && errObj.detail[0]?.msg) {
    return errObj.detail[0].msg.replace(/^Value error,\s*/i, "");
  }
  if (errObj?.message) {
    return errObj.message;
  }
  if (typeof error?.response?.data?.detail === "string") {
    return error.response.data.detail;
  }
  return error?.message || fallback;
}
