import React, { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  AlertCircle,
  ArrowLeft,
  Ban,
  ChevronDown,
  ChevronUp,
  RefreshCw,
} from "lucide-react";
import {
  AlertRiskBadge,
  ScanProgressBar,
  ScanStatusBadge,
  ScanTypeBadge,
  TERMINAL_SCAN_STATUSES,
} from "@/components/scans/ScanBadges";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { extractApiError } from "@/services/api";
import { cancelScan, fetchScanById, fetchScanStatus } from "@/services/scanService";
import { formatTimestamp } from "@/utils/cn";

export function ScanDetails() {
  const { scanId } = useParams();

  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [cancelling, setCancelling] = useState(false);
  const [expandedAlertId, setExpandedAlertId] = useState(null);

  const loadFullScan = useCallback(async () => {
    setError("");
    try {
      const data = await fetchScanById(scanId);
      setScan(data);
    } catch (err) {
      setError(extractApiError(err, "Unable to load scan details."));
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    setLoading(true);
    loadFullScan();
  }, [loadFullScan]);

  // Lightweight polling while scan is QUEUED or RUNNING
  useEffect(() => {
    if (!scan || TERMINAL_SCAN_STATUSES.has(scan.status)) return undefined;

    const timer = setInterval(async () => {
      try {
        const statusData = await fetchScanStatus(scanId);
        if (TERMINAL_SCAN_STATUSES.has(statusData.status)) {
          await loadFullScan();
        } else {
          setScan((prev) => (prev ? { ...prev, ...statusData } : prev));
        }
      } catch {
        // Keep displaying last known state during transient network hiccups
      }
    }, 2000);

    return () => clearInterval(timer);
  }, [scan, scanId, loadFullScan]);

  async function handleCancel() {
    if (!scan) return;
    setCancelling(true);
    setError("");
    try {
      await cancelScan(scan.id);
      await loadFullScan();
    } catch (err) {
      setError(extractApiError(err, "Unable to cancel scan."));
    } finally {
      setCancelling(false);
    }
  }

  if (loading) {
    return <div className="py-16 text-center text-xs text-muted-foreground">Loading scan...</div>;
  }

  if (error && !scan) {
    return (
      <div className="mx-auto max-w-4xl space-y-4">
        <Link
          to="/scans"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Scans
        </Link>
        <div
          className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200"
          role="alert"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      </div>
    );
  }

  const isTerminal = TERMINAL_SCAN_STATUSES.has(scan.status);
  const alerts = scan.alerts || [];

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <Link
            to="/scans"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Scans
          </Link>
          <div className="mt-2 flex flex-wrap items-center gap-2.5">
            <h2 className="text-xl font-bold tracking-tight text-foreground">
              Scan <span className="font-mono text-primary">{scan.id.slice(0, 8)}</span>
            </h2>
            <ScanStatusBadge status={scan.status} />
            <ScanTypeBadge scanType={scan.scan_type} />
          </div>
          <p className="mt-1 font-mono text-xs text-muted-foreground">
            {scan.target_url_snapshot}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button variant="secondary" onClick={loadFullScan}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          {!isTerminal ? (
            <Button
              variant="ghost"
              className="text-rose-300 hover:bg-rose-500/15 hover:text-rose-200"
              disabled={cancelling}
              onClick={handleCancel}
            >
              <Ban className="h-3.5 w-3.5" />
              {cancelling ? "Cancelling..." : "Cancel Scan"}
            </Button>
          ) : null}
        </div>
      </div>

      {error ? (
        <div
          className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-200"
          role="alert"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      ) : null}

      {scan.error_message ? (
        <div
          className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-100"
          role="alert"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <div className="font-semibold">Scan Notice / Error</div>
            <p className="mt-0.5 opacity-90">{scan.error_message}</p>
          </div>
        </div>
      ) : null}

      {/* Metadata & Progress */}
      <Card>
        <CardHeader>
          <CardTitle>Scan Execution Overview</CardTitle>
          <CardDescription>
            {isTerminal
              ? "Execution finished."
              : "Polling live progress from FastAPI every 2 seconds..."}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <div className="mb-1.5 flex items-center justify-between text-xs text-muted-foreground">
              <span>Overall Progress</span>
              <span>{scan.alerts_count} raw alerts collected</span>
            </div>
            <ScanProgressBar progress={scan.progress} status={scan.status} />
          </div>

          <dl className="grid gap-4 border-t border-border pt-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <dt className="text-muted-foreground">Asset</dt>
              <dd className="mt-1 font-medium">
                <Link
                  to={`/assets/${scan.asset_id}`}
                  className="text-primary hover:underline"
                >
                  {scan.asset?.name}
                </Link>
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Initiated By</dt>
              <dd className="mt-1 text-foreground">{scan.initiator?.name || "—"}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Started At</dt>
              <dd className="mt-1 font-mono text-[11px] text-foreground">
                {formatTimestamp(scan.started_at)}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Completed At</dt>
              <dd className="mt-1 font-mono text-[11px] text-foreground">
                {formatTimestamp(scan.completed_at)}
              </dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-muted-foreground">Full Scan ID</dt>
              <dd className="mt-1 font-mono text-[11px] text-foreground">{scan.id}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-muted-foreground">Celery Task ID</dt>
              <dd className="mt-1 font-mono text-[11px] text-foreground">
                {scan.celery_task_id || "—"}
              </dd>
            </div>
          </dl>
        </CardContent>
      </Card>

      {/* Raw OWASP ZAP Alerts Preview */}
      <Card>
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Raw Scanner Alerts Preview ({alerts.length})</CardTitle>
            <CardDescription>
              Original OWASP ZAP findings preserved verbatim for traceability.
            </CardDescription>
          </div>
          {scan.status === "COMPLETED" ? (
            <Link
              to={`/vulnerabilities?scan_id=${scan.id}`}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20"
            >
              View Deduplicated Findings
            </Link>
          ) : null}
        </CardHeader>
        <CardContent>
          {alerts.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border py-10 text-center text-xs text-muted-foreground">
              {isTerminal
                ? "No scanner alerts were recorded for this scan."
                : "Alerts will appear here once the scan finishes collecting results."}
            </div>
          ) : (
            <div className="space-y-2.5">
              {alerts.map((alert) => {
                const isExpanded = expandedAlertId === alert.id;
                return (
                  <div
                    key={alert.id}
                    className="rounded-lg border border-border bg-muted/30 p-3.5 text-xs"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <AlertRiskBadge risk={alert.risk} />
                          <span className="font-semibold text-foreground">{alert.title}</span>
                          {alert.confidence ? (
                            <span className="rounded border border-border/80 bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">
                              Confidence: {alert.confidence}
                            </span>
                          ) : null}
                        </div>
                        <p className="font-mono text-[11px] text-muted-foreground">
                          {alert.method ? `${alert.method} ` : ""}
                          {alert.url || "—"}
                          {alert.param ? ` (param: ${alert.param})` : ""}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => setExpandedAlertId(isExpanded ? null : alert.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] text-muted-foreground hover:bg-accent hover:text-foreground"
                      >
                        {isExpanded ? (
                          <>
                            Hide <ChevronUp className="h-3.5 w-3.5" />
                          </>
                        ) : (
                          <>
                            Details <ChevronDown className="h-3.5 w-3.5" />
                          </>
                        )}
                      </button>
                    </div>

                    {isExpanded ? (
                      <div className="mt-3 space-y-2 border-t border-border/70 pt-3 text-[11px]">
                        {alert.description ? (
                          <div>
                            <span className="font-semibold text-muted-foreground">Description: </span>
                            <span className="text-foreground">{alert.description}</span>
                          </div>
                        ) : null}
                        {alert.evidence ? (
                          <div>
                            <span className="font-semibold text-muted-foreground">Evidence: </span>
                            <code className="rounded bg-background/70 px-1.5 py-0.5 font-mono text-cyan-200">
                              {alert.evidence}
                            </code>
                          </div>
                        ) : null}
                        {alert.solution ? (
                          <div>
                            <span className="font-semibold text-muted-foreground">Solution: </span>
                            <span className="text-foreground">{alert.solution}</span>
                          </div>
                        ) : null}
                        <details className="pt-1">
                          <summary className="cursor-pointer font-medium text-primary">
                            Raw ZAP JSON Payload
                          </summary>
                          <pre className="mt-2 max-h-60 overflow-auto rounded-lg bg-background p-3 font-mono text-[10px] text-slate-300">
                            {JSON.stringify(alert.raw_payload, null, 2)}
                          </pre>
                        </details>
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
