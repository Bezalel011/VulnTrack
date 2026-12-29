import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  ExternalLink,
  Layers,
  RefreshCw,
  Server,
} from "lucide-react";
import { StatusCard } from "@/components/StatusCard";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { useSystemHealth } from "@/hooks/useSystemHealth";
import { API_DOCS_URL } from "@/services/api";
import { formatTimestamp } from "@/utils/cn";

const PHASE_ROADMAP = [
  { phase: "Phase 1", name: "Setup, React, FastAPI, PostgreSQL & Docker", status: "Done" },
  { phase: "Phase 2", name: "Authentication, JWT, Argon2 & RBAC", status: "Done" },
  { phase: "Phase 3", name: "Asset Management & Target Allowlisting", status: "Done" },
  { phase: "Phase 4", name: "OWASP ZAP Integration, Celery & Redis", status: "Done" },
  { phase: "Phase 5", name: "Vulnerability Normalization, Dedup & CVSS", status: "Done" },
  { phase: "Phase 6", name: "Analytics Dashboard & Detailed Views", status: "Done" },
  { phase: "Phase 7", name: "Remediation Tracking & Rescan Verification", status: "Done" },
  { phase: "Phase 8", name: "PDF Reports, Notifications & Audit Logs", status: "Done" },
  { phase: "Phase 9", name: "Full Test Suite, Security Hardening & Docs", status: "Done" },
];

export function SystemStatus() {
  const { loading, lastCheckedAt, api, readiness, refresh } = useSystemHealth();

  const dbData = readiness.data?.database;
  const redisData = readiness.data?.redis;
  const dbStatus = loading ? "checking" : dbData?.status || "error";
  const redisStatus = loading ? "checking" : redisData?.status || "unknown";
  const isHealthy = api.status === "ok" && dbStatus === "connected" && redisStatus === "connected";
  const isCoreHealthy = api.status === "ok" && dbStatus === "connected";

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      {/* Top Action Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">
            System Connectivity &amp; Readiness
          </h2>
          <p className="mt-1 text-xs text-muted-foreground">
            Live verification of React (Vite), FastAPI (/api/v1), PostgreSQL, and Redis broker
            health.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <a
            href={API_DOCS_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-accent px-3.5 py-2 text-xs font-semibold text-accent-foreground transition-colors hover:bg-accent/80"
          >
            Open API Docs
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
          <Button onClick={refresh} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            {loading ? "Checking..." : "Re-check Connectivity"}
          </Button>
        </div>
      </div>

      {/* Summary Banner */}
      {!loading && (
        <div
          className={`flex items-start gap-3 rounded-xl border p-4 text-xs ${
            isHealthy
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
              : "border-amber-500/30 bg-amber-500/10 text-amber-100"
          }`}
          role="status"
        >
          {isHealthy ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
          ) : (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          )}
          <div className="space-y-1">
            <p className="font-semibold">
              {isHealthy
                ? "Full VulnTrack stack connectivity verified (API, PostgreSQL & Redis)."
                : api.status !== "ok"
                  ? "FastAPI backend is unreachable."
                  : !isCoreHealthy
                    ? "React ↔ FastAPI verified, but PostgreSQL is currently unreachable."
                    : "Core API & PostgreSQL are ready, but Redis broker is currently unreachable."}
            </p>
            <p className="text-[11px] opacity-90">
              {isHealthy
                ? "The frontend successfully reached FastAPI, and live health probes confirmed PostgreSQL and Redis are responding normally."
                : api.status !== "ok"
                  ? "Ensure the FastAPI server is running on port 8000 and check Vite proxy configuration."
                  : !isCoreHealthy
                    ? dbData?.error ||
                      "Start PostgreSQL (locally or via Docker Compose) and verify DATABASE_URL in backend/.env."
                    : redisData?.error ||
                      "Start Redis and verify REDIS_URL so Celery background scanning jobs can execute."}
            </p>
          </div>
        </div>
      )}

      {/* Service Status Cards */}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <StatusCard
          title="React Frontend"
          subtitle="Vite + Tailwind UI Shell"
          icon={Layers}
          status="ok"
          details={[
            { label: "Framework", value: "React 18 + Vite" },
            { label: "API Base URL", value: import.meta.env.VITE_API_BASE_URL || "/api/v1" },
            { label: "Last Checked", value: formatTimestamp(lastCheckedAt) },
          ]}
        />

        <StatusCard
          title="FastAPI Backend"
          subtitle="GET /api/v1/health"
          icon={Server}
          status={loading ? "checking" : api.status}
          details={[
            { label: "Service", value: api.data?.service || "—" },
            { label: "Version", value: api.data?.version || "—" },
            { label: "Environment", value: api.data?.environment || "—" },
            {
              label: "Status Detail",
              value: api.error || (api.status === "ok" ? "Responding normally" : "—"),
              tone: api.error ? "error" : api.status === "ok" ? "ok" : undefined,
            },
          ]}
        />

        <StatusCard
          title="PostgreSQL Database"
          subtitle="GET /api/v1/health/ready"
          icon={Database}
          status={dbStatus}
          details={[
            { label: "Dialect", value: dbData?.dialect || "postgresql" },
            {
              label: "Latency",
              value: dbData ? `${dbData.latency_ms} ms` : "—",
            },
            {
              label: "HTTP Status",
              value: readiness.httpStatus ? String(readiness.httpStatus) : "—",
              tone: readiness.httpStatus === 200 ? "ok" : readiness.httpStatus ? "warn" : undefined,
            },
            {
              label: "Diagnostic",
              value:
                dbData?.version || dbData?.error || readiness.error || "Awaiting readiness probe",
              tone: dbData?.status === "connected" ? "ok" : dbData?.error ? "error" : undefined,
            },
          ]}
        />

        <StatusCard
          title="Redis Broker"
          subtitle="Celery Queue & Backend"
          icon={Cpu}
          status={redisStatus}
          details={[
            { label: "Role", value: "Celery Broker / Results" },
            {
              label: "Latency",
              value: redisData ? `${redisData.latency_ms} ms` : "—",
            },
            {
              label: "Version",
              value: redisData?.version || "—",
              tone: redisData?.status === "connected" ? "ok" : undefined,
            },
            {
              label: "Diagnostic",
              value:
                redisData?.status === "connected"
                  ? "Responding to PING"
                  : redisData?.error || "Awaiting readiness probe",
              tone:
                redisData?.status === "connected"
                  ? "ok"
                  : redisData?.error
                    ? "error"
                    : undefined,
            },
          ]}
        />
      </div>

      {/* Development Roadmap */}
      <Card>
        <CardHeader>
          <CardTitle>Implementation Roadmap</CardTitle>
          <CardDescription>
            All nine VulnTrack platform phases are implemented, tested, and verified.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {PHASE_ROADMAP.map((item) => (
              <div
                key={item.phase}
                className="flex items-start justify-between gap-3 rounded-lg border border-border/80 bg-muted/40 p-3"
              >
                <div>
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-primary">
                    {item.phase}
                  </div>
                  <p className="mt-1 text-xs text-foreground">{item.name}</p>
                </div>
                <Badge
                  variant={
                    item.status === "Done"
                      ? "success"
                      : item.status === "Active"
                        ? "info"
                        : "neutral"
                  }
                >
                  {item.status}
                </Badge>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
