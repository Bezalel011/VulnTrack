import React, { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  Ban,
  ChevronLeft,
  ChevronRight,
  Eye,
  Plus,
  Radar,
  RefreshCw,
} from "lucide-react";
import {
  ScanProgressBar,
  ScanStatusBadge,
  ScanTypeBadge,
  TERMINAL_SCAN_STATUSES,
} from "@/components/scans/ScanBadges";
import { StartScanModal } from "@/components/scans/StartScanModal";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { extractApiError } from "@/services/api";
import { cancelScan, fetchScans, fetchZapHealth, startScan } from "@/services/scanService";
import { formatTimestamp } from "@/utils/cn";

const selectClass =
  "h-9 rounded-lg border border-border bg-muted/60 px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";

const PAGE_SIZE = 10;

export function Scans() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const [scanTypeFilter, setScanTypeFilter] = useState(
    () => searchParams.get("scan_type") || "ALL"
  );
  const [statusFilter, setStatusFilter] = useState(() => searchParams.get("status") || "ALL");

  // Keep local filter state synced when navigating between /scans and /scans?status=...
  useEffect(() => {
    setScanTypeFilter(searchParams.get("scan_type") || "ALL");
    setStatusFilter(searchParams.get("status") || "ALL");
    setPage(1);
  }, [searchParams]);
  const [modalOpen, setModalOpen] = useState(false);

  const [zapHealth, setZapHealth] = useState({ status: "checking", version: null, error: null });

  const loadZapHealth = useCallback(async () => {
    try {
      const result = await fetchZapHealth();
      setZapHealth(result);
    } catch {
      setZapHealth({ status: "disconnected", version: null, error: "Unable to probe ZAP health." });
    }
  }, []);

  const loadScans = useCallback(
    async ({ silent = false } = {}) => {
      if (!silent) setLoading(true);
      setError("");
      try {
        const data = await fetchScans({
          scan_type: scanTypeFilter,
          status: statusFilter,
          page,
          page_size: PAGE_SIZE,
        });
        setItems(data.items || []);
        setTotal(data.total || 0);
      } catch (err) {
        setError(extractApiError(err, "Unable to load scans."));
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [scanTypeFilter, statusFilter, page]
  );

  useEffect(() => {
    loadZapHealth();
  }, [loadZapHealth]);

  useEffect(() => {
    loadScans();
  }, [loadScans]);

  // Poll automatically every 3s while any scan on the current page is active
  const hasActiveScan = items.some((item) => !TERMINAL_SCAN_STATUSES.has(item.status));
  useEffect(() => {
    if (!hasActiveScan) return undefined;
    const timer = setInterval(() => {
      loadScans({ silent: true });
    }, 3000);
    return () => clearInterval(timer);
  }, [hasActiveScan, loadScans]);

  async function handleStartScan(payload) {
    const created = await startScan(payload);
    setMessage(`Scan ${created.id.slice(0, 8)} queued successfully.`);
    navigate(`/scans/${created.id}`);
  }

  async function handleCancel(scan) {
    setError("");
    setMessage("");
    try {
      await cancelScan(scan.id);
      setMessage(`Scan ${scan.id.slice(0, 8)} cancelled.`);
      await loadScans({ silent: true });
    } catch (err) {
      setError(extractApiError(err, "Unable to cancel scan."));
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">Scans</h2>
          <p className="mt-1 text-xs text-muted-foreground">
            Queue and monitor authorized OWASP ZAP scans running asynchronously on Celery and Redis.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <Badge
            variant={
              zapHealth.status === "connected"
                ? "success"
                : zapHealth.status === "checking"
                  ? "info"
                  : "warning"
            }
            title={zapHealth.error || `OWASP ZAP ${zapHealth.version || ""}`}
          >
            ZAP:{" "}
            {zapHealth.status === "connected"
              ? `Online (${zapHealth.version})`
              : zapHealth.status === "checking"
                ? "Checking..."
                : "Offline"}
          </Badge>
          <Button variant="secondary" onClick={() => { loadZapHealth(); loadScans(); }}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          <Button onClick={() => setModalOpen(true)}>
            <Plus className="h-4 w-4" />
            Start Scan
          </Button>
        </div>
      </div>

      {message ? (
        <div
          className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200"
          role="status"
        >
          {message}
        </div>
      ) : null}

      {error ? (
        <div
          className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200"
          role="alert"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      ) : null}

      {/* Filters */}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 p-4">
          <select
            aria-label="Filter by scan type"
            className={selectClass}
            value={scanTypeFilter}
            onChange={(e) => {
              setScanTypeFilter(e.target.value);
              setPage(1);
            }}
          >
            <option value="ALL">All Scan Types</option>
            <option value="PASSIVE">Passive</option>
            <option value="ACTIVE">Active</option>
          </select>

          <select
            aria-label="Filter by scan status"
            className={selectClass}
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
          >
            <option value="ALL">All Statuses</option>
            <option value="QUEUED">Queued</option>
            <option value="RUNNING">Running</option>
            <option value="COMPLETED">Completed</option>
            <option value="FAILED">Failed</option>
            <option value="CANCELLED">Cancelled</option>
            <option value="TIMED_OUT">Timed Out</option>
          </select>

          {scanTypeFilter !== "ALL" || statusFilter !== "ALL" ? (
            <Button
              variant="ghost"
              className="h-9"
              onClick={() => {
                setScanTypeFilter("ALL");
                setStatusFilter("ALL");
                setPage(1);
              }}
            >
              Reset
            </Button>
          ) : null}
        </CardContent>
      </Card>

      {/* Scan History Table */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle>Scan History</CardTitle>
          <CardDescription>
            {total} {total === 1 ? "scan" : "scans"} recorded
            {hasActiveScan ? " • Auto-refreshing active scans every 3s" : ""}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="py-12 text-center text-xs text-muted-foreground">Loading scans...</div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-14 text-center">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-border bg-muted/60 text-muted-foreground">
                <Radar className="h-5 w-5" />
              </div>
              <h3 className="mt-3 text-sm font-semibold text-foreground">No scans yet</h3>
              <p className="mt-1 max-w-sm text-xs text-muted-foreground">
                Start a passive or controlled active scan against an authorized and allowlisted lab
                asset.
              </p>
              <Button className="mt-4" onClick={() => setModalOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                Start First Scan
              </Button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[11px] uppercase tracking-wider text-muted-foreground">
                    <th className="py-2.5 pr-4 font-semibold">Scan ID</th>
                    <th className="py-2.5 pr-4 font-semibold">Asset</th>
                    <th className="py-2.5 pr-4 font-semibold">Type</th>
                    <th className="py-2.5 pr-4 font-semibold">Initiated By</th>
                    <th className="py-2.5 pr-4 font-semibold">Status</th>
                    <th className="py-2.5 pr-4 font-semibold">Progress</th>
                    <th className="py-2.5 pr-4 font-semibold">Alerts</th>
                    <th className="py-2.5 pr-4 font-semibold">Started</th>
                    <th className="py-2.5 pr-4 font-semibold">Completed</th>
                    <th className="py-2.5 text-right font-semibold">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {items.map((scan) => {
                    const isTerminal = TERMINAL_SCAN_STATUSES.has(scan.status);
                    return (
                      <tr key={scan.id} className="hover:bg-accent/30">
                        <td className="py-3 pr-4 font-mono text-[11px]">
                          <Link
                            to={`/scans/${scan.id}`}
                            className="text-primary hover:underline"
                          >
                            {scan.id.slice(0, 8)}
                          </Link>
                        </td>
                        <td className="py-3 pr-4">
                          <Link
                            to={`/assets/${scan.asset_id}`}
                            className="font-medium text-foreground hover:text-primary hover:underline"
                          >
                            {scan.asset?.name}
                          </Link>
                        </td>
                        <td className="py-3 pr-4">
                          <ScanTypeBadge scanType={scan.scan_type} />
                        </td>
                        <td className="py-3 pr-4 text-muted-foreground">
                          {scan.initiator?.name || "—"}
                        </td>
                        <td className="py-3 pr-4">
                          <ScanStatusBadge status={scan.status} />
                        </td>
                        <td className="py-3 pr-4">
                          <ScanProgressBar progress={scan.progress} status={scan.status} />
                        </td>
                        <td className="py-3 pr-4 font-mono">{scan.alerts_count}</td>
                        <td className="py-3 pr-4 font-mono text-[11px] text-muted-foreground">
                          {formatTimestamp(scan.started_at)}
                        </td>
                        <td className="py-3 pr-4 font-mono text-[11px] text-muted-foreground">
                          {formatTimestamp(scan.completed_at)}
                        </td>
                        <td className="py-3 text-right">
                          <div className="inline-flex items-center gap-1">
                            <Link
                              to={`/scans/${scan.id}`}
                              title="View scan details"
                              aria-label={`View scan ${scan.id.slice(0, 8)}`}
                              className="rounded-lg p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
                            >
                              <Eye className="h-3.5 w-3.5" />
                            </Link>
                            {!isTerminal ? (
                              <button
                                type="button"
                                title="Cancel scan"
                                aria-label={`Cancel scan ${scan.id.slice(0, 8)}`}
                                onClick={() => handleCancel(scan)}
                                className="rounded-lg p-1.5 text-muted-foreground hover:bg-rose-500/15 hover:text-rose-300"
                              >
                                <Ban className="h-3.5 w-3.5" />
                              </button>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {totalPages > 1 ? (
            <div className="mt-4 flex items-center justify-between border-t border-border pt-4 text-xs text-muted-foreground">
              <span>
                Page {page} of {totalPages}
              </span>
              <div className="flex gap-2">
                <Button
                  variant="secondary"
                  className="px-2.5 py-1.5"
                  disabled={page <= 1 || loading}
                  onClick={() => setPage((p) => p - 1)}
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  Prev
                </Button>
                <Button
                  variant="secondary"
                  className="px-2.5 py-1.5"
                  disabled={page >= totalPages || loading}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <StartScanModal
        open={modalOpen}
        onSubmit={handleStartScan}
        onClose={() => setModalOpen(false)}
      />
    </div>
  );
}
