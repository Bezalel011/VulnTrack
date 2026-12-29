import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertCircle,
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  Bug,
  ClipboardCheck,
  Globe,
  Info,
  Radar,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import { AssetRiskOverview } from "@/components/dashboard/AssetRiskOverview";
import { RecentScans } from "@/components/dashboard/RecentScans";
import { RecentVulnerabilities } from "@/components/dashboard/RecentVulnerabilities";
import { SeverityChart } from "@/components/dashboard/SeverityChart";
import { StatCard } from "@/components/dashboard/StatCard";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { extractApiError } from "@/services/api";
import {
  fetchAssetRiskOverview,
  fetchDashboardSummary,
  fetchRecentScans,
  fetchRecentVulnerabilities,
  fetchSeverityDistribution,
} from "@/services/dashboardService";

export function Dashboard() {
  const [summary, setSummary] = useState(null);
  const [severityDist, setSeverityDist] = useState([]);
  const [recentScans, setRecentScans] = useState([]);
  const [recentVulns, setRecentVulns] = useState([]);
  const [assetRisk, setAssetRisk] = useState([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [sumData, distData, scansData, vulnsData, riskData] = await Promise.all([
        fetchDashboardSummary(),
        fetchSeverityDistribution(false),
        fetchRecentScans(5),
        fetchRecentVulnerabilities(5),
        fetchAssetRiskOverview(10),
      ]);
      setSummary(sumData);
      setSeverityDist(distData || []);
      setRecentScans(scansData || []);
      setRecentVulns(vulnsData || []);
      setAssetRisk(riskData || []);
    } catch (err) {
      setError(extractApiError(err, "Unable to load security dashboard analytics."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">Security Dashboard</h2>
          <p className="text-xs text-muted-foreground">
            Live vulnerability posture, scan telemetry, and asset-wise risk aggregated directly from
            PostgreSQL.
          </p>
        </div>
        <Button variant="secondary" onClick={loadDashboard} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>

      {error ? (
        <div
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200"
          role="alert"
        >
          <span className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
            {error}
          </span>
          <Button variant="secondary" onClick={loadDashboard} className="h-8 px-3">
            Retry
          </Button>
        </div>
      ) : null}

      {/* Statistic Cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7">
        <StatCard
          label="Assets"
          value={summary?.total_assets}
          subtitle="Registered"
          icon={Globe}
          accent="cyan"
          to="/assets"
          loading={loading}
        />
        <StatCard
          label="Completed Scans"
          value={summary?.completed_scans}
          subtitle="OWASP ZAP"
          icon={Radar}
          accent="emerald"
          to="/scans?status=COMPLETED"
          loading={loading}
        />
        <StatCard
          label="Vulnerabilities"
          value={summary?.total_vulnerabilities}
          subtitle={
            summary?.informational_vulnerabilities
              ? `${summary.informational_vulnerabilities} informational`
              : "Deduplicated"
          }
          icon={Bug}
          accent="slate"
          to="/vulnerabilities"
          loading={loading}
        />
        <StatCard
          label="Critical"
          value={summary?.critical_vulnerabilities}
          subtitle="Severity"
          icon={AlertOctagon}
          accent="rose"
          to="/vulnerabilities?severity=CRITICAL"
          loading={loading}
        />
        <StatCard
          label="High"
          value={summary?.high_vulnerabilities}
          subtitle="Severity"
          icon={ShieldAlert}
          accent="orange"
          to="/vulnerabilities?severity=HIGH"
          loading={loading}
        />
        <StatCard
          label="Medium"
          value={summary?.medium_vulnerabilities}
          subtitle="Severity"
          icon={AlertTriangle}
          accent="amber"
          to="/vulnerabilities?severity=MEDIUM"
          loading={loading}
        />
        <StatCard
          label="Low"
          value={summary?.low_vulnerabilities}
          subtitle="Severity"
          icon={Info}
          accent="sky"
          to="/vulnerabilities?severity=LOW"
          loading={loading}
        />
      </div>

      {/* Severity Chart + Recent Vulnerabilities */}
      <div className="grid gap-6 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <SeverityChart
            data={severityDist}
            informationalCount={summary?.informational_vulnerabilities || 0}
            loading={loading}
            error={error}
          />
        </div>
        <div className="lg:col-span-7">
          <RecentVulnerabilities
            vulnerabilities={recentVulns}
            loading={loading}
            error={error}
          />
        </div>
      </div>

      {/* Recent Scans */}
      <RecentScans scans={recentScans} loading={loading} error={error} />

      {/* Asset-wise Risk Overview */}
      <AssetRiskOverview assets={assetRisk} loading={loading} error={error} />

      {/* Remediation Progress (Live Phase 7 PostgreSQL Aggregates) */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-3 space-y-0">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-primary">
              <ClipboardCheck className="h-4 w-4" />
            </div>
            <div>
              <CardTitle>Remediation Progress</CardTitle>
              <CardDescription>
                {summary?.remediation_note || "Live remediation task tracking aggregated from PostgreSQL."}
              </CardDescription>
            </div>
          </div>
          <Link
            to="/remediation"
            className="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-primary hover:underline"
          >
            Manage <ArrowRight className="h-3 w-3" />
          </Link>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="h-16 animate-pulse rounded-lg bg-muted/50" />
          ) : summary?.remediation ? (
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-7">
              {[
                { label: "Total", value: summary.remediation.total_tasks, color: "text-foreground" },
                { label: "Open", value: summary.remediation.open_tasks, color: "text-sky-300" },
                { label: "In Progress", value: summary.remediation.in_progress_tasks, color: "text-amber-300" },
                { label: "Resolved", value: summary.remediation.resolved_tasks, color: "text-emerald-300" },
                { label: "Accepted", value: summary.remediation.accepted_risk_tasks, color: "text-slate-300" },
                { label: "Overdue", value: summary.remediation.overdue_tasks, color: "text-rose-300" },
                { label: "Completion", value: `${summary.remediation.completion_percentage}%`, color: "text-cyan-200" },
              ].map((stat) => (
                <div
                  key={stat.label}
                  className="rounded-lg border border-border/80 bg-muted/30 px-3 py-2 text-center"
                >
                  <div className="text-[10px] uppercase tracking-wider text-muted-foreground">
                    {stat.label}
                  </div>
                  <div className={`mt-1 font-mono text-lg font-bold ${stat.color}`}>
                    {stat.value}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">No remediation summary available.</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
