import { useCallback, useEffect, useState } from "react";
import { fetchLiveness, fetchReadiness } from "@/services/healthService";

const initialState = {
  loading: true,
  lastCheckedAt: null,
  api: { status: "checking", data: null, error: null },
  readiness: { status: "checking", httpStatus: null, data: null, error: null },
};

/**
 * Polls backend liveness and PostgreSQL readiness on mount and on manual refresh.
 */
export function useSystemHealth() {
  const [state, setState] = useState(initialState);

  const checkHealth = useCallback(async () => {
    setState((prev) => ({ ...prev, loading: true }));
    const checkedAt = new Date().toISOString();

    let apiResult;
    try {
      const livenessData = await fetchLiveness();
      apiResult = { status: livenessData.status || "ok", data: livenessData, error: null };
    } catch (err) {
      apiResult = {
        status: "error",
        data: null,
        error: err.message || "Unable to reach FastAPI backend.",
      };
    }

    let readinessResult;
    try {
      const { httpStatus, data } = await fetchReadiness();
      readinessResult = {
        status: data.status || (httpStatus === 200 ? "ready" : "degraded"),
        httpStatus,
        data,
        error: null,
      };
    } catch (err) {
      readinessResult = {
        status: "error",
        httpStatus: null,
        data: null,
        error: err.message || "Readiness endpoint unreachable.",
      };
    }

    setState({
      loading: false,
      lastCheckedAt: checkedAt,
      api: apiResult,
      readiness: readinessResult,
    });
  }, []);

  useEffect(() => {
    checkHealth();
  }, [checkHealth]);

  return { ...state, refresh: checkHealth };
}
