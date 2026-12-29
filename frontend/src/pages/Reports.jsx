import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Download,
  FileText,
  Loader2,
  RefreshCw,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { Toast } from "@/components/ui/Toast";
import { extractApiError } from "@/services/api";
import { fetchAssets } from "@/services/assetService";
import { downloadReportPdf, fetchReports, generateReport } from "@/services/reportService";
import { fetchScans } from "@/services/scanService";
import { formatTimestamp } from "@/utils/cn";

const selectClass =
  "h-9 w-full rounded-lg border border-border bg-muted/60 px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";
const PAGE_SIZE = 15;

const STATUS_BADGE = {
  COMPLETED: { variant: "success", label: "Completed" },
  PROCESSING: { variant: "info", label: "Processing" },
  PENDING: { variant: "info", label: "Pending" },
  FAILED: { variant: "danger", label: "Failed" },
};

export function Reports() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [toast, setToast] = useState(null);
  const toastRef = useRef(null);

  const [reportType, setReportType] = useState("OVERALL");
  const [title, setTitle] = useState("");
  const [assetId, setAssetId] = useState("");
  const [scanId, setScanId] = useState("");
  const [assets, setAssets] = useState([]);
  const [scans, setScans] = useState([]);
  const [generating, setGenerating] = useState(false);
  const [downloadingId, setDownloadingId] = useState(null);

  const showToast = useCallback((type, message) => {
    if (toastRef.current) clearTimeout(toastRef.current);
    setToast({ type, message });
    toastRef.current = setTimeout(() => {
      setToast((curr) => (curr?.message === message ? null : curr));
    }, 4500);
  }, []);

  useEffect(() => () => {
    if (toastRef.current) clearTimeout(toastRef.current);
  }, []);

  const loadReports = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchReports({ page, page_size: PAGE_SIZE });
      setItems(data.items || []);
      setTotal(data.total || 0);
    } catch (err) {
      setError(extractApiError(err, "Unable to load reports."));
    } finally {
      setLoading(false);
    }
  }, [page]);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  useEffect(() => {
    fetchAssets({ page: 1, page_size: 100 }).then((d) => setAssets(d.items || [])).catch(() => {});
    fetchScans({ page: 1, page_size: 100 }).then((d) => setScans(d.items || [])).catch(() => {});
  }, []);

  async function handleGenerate(event) {
    event.preventDefault();
    setGenerating(true);
    setError("");
    try {
      const payload = {
        report_type: reportType,
        title: title.trim() || undefined,
        asset_id: reportType === "ASSET" ? assetId || undefined : undefined,
        scan_id: reportType === "SCAN" ? scanId || undefined : undefined,
      };
      const created = await generateReport(payload);
      setTitle("");
      setPage(1);
      await loadReports();
      if (created?.status === "COMPLETED") {
        showToast("success", "PDF security report generated successfully.");
      } else {
        const failMsg = created?.error_message || "PDF report generation did not complete.";
        setError(failMsg);
        showToast("error", failMsg);
      }
    } catch (err) {
      const msg = extractApiError(err, "Unable to generate PDF report.");
      setError(msg);
      showToast("error", msg);
    } finally {
      setGenerating(false);
    }
  }

  async function handleDownload(report) {
    setDownloadingId(report.id);
    try {
      await downloadReportPdf(report.id, `vulntrack-report-${report.id.slice(0, 8)}.pdf`);
      showToast("success", "PDF download started.");
    } catch (err) {
      showToast("error", extractApiError(err, "Unable to download PDF report."));
    } finally {
      setDownloadingId(null);
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">PDF Security Reports</h2>
          <p className="text-xs text-muted-foreground">
            Generate and download authoritative ReportLab PDF reports backed by live PostgreSQL
            findings and remediation status.
          </p>
        </div>
        <Button variant="secondary" onClick={loadReports} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>

      {/* Report Generator */}
      <Card>
        <CardHeader>
          <CardTitle>Generate New PDF Report</CardTitle>
          <CardDescription>
            Choose overall scope, a single asset, or a specific scan. Unauthorized targets are
            blocked by backend RBAC.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleGenerate} className="grid gap-3 md:grid-cols-12 md:items-end">
            <div className="md:col-span-3">
              <label htmlFor="report-type-select" className="mb-1 block text-[11px] font-medium text-muted-foreground">
                Report Type
              </label>
              <select
                id="report-type-select"
                value={reportType}
                onChange={(e) => setReportType(e.target.value)}
                className={selectClass}
              >
                <option value="OVERALL">Overall Assessment</option>
                <option value="ASSET">Asset-Wise Report</option>
                <option value="SCAN">Scan-Wise Report</option>
              </select>
            </div>

            <div className="md:col-span-3">
              <label htmlFor="report-title-input" className="mb-1 block text-[11px] font-medium text-muted-foreground">
                Custom Title (optional)
              </label>
              <input
                id="report-title-input"
                type="text"
                maxLength={250}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Q4 Security Review"
                className="h-9 w-full rounded-lg border border-border bg-muted/60 px-3 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60"
              />
            </div>

            <div className="md:col-span-4">
              {reportType === "ASSET" ? (
                <>
                  <label htmlFor="report-asset-select" className="mb-1 block text-[11px] font-medium text-muted-foreground">
                    Asset
                  </label>
                  <select id="report-asset-select" value={assetId} onChange={(e) => setAssetId(e.target.value)} className={selectClass}>
                    <option value="">Select an asset...</option>
                    {assets.map((a) => (
                      <option key={a.id} value={a.id}>{a.name}</option>
                    ))}
                  </select>
                </>
              ) : reportType === "SCAN" ? (
                <>
                  <label htmlFor="report-scan-select" className="mb-1 block text-[11px] font-medium text-muted-foreground">
                    Scan
                  </label>
                  <select id="report-scan-select" value={scanId} onChange={(e) => setScanId(e.target.value)} className={selectClass}>
                    <option value="">Select a scan...</option>
                    {scans.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.id.slice(0, 8)} — {s.asset?.name} ({s.scan_type} / {s.status})
                      </option>
                    ))}
                  </select>
                </>
              ) : (
                <div className="h-9 rounded-lg border border-dashed border-border px-3 flex items-center text-[11px] text-muted-foreground">
                  Covers all assets you are authorized to access.
                </div>
              )}
            </div>

            <div className="md:col-span-2">
              <Button
                type="submit"
                className="h-9 w-full"
                disabled={
                  generating ||
                  (reportType === "ASSET" && !assetId) ||
                  (reportType === "SCAN" && !scanId)
                }
              >
                {generating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileText className="h-3.5 w-3.5" />}
                {generating ? "Generating..." : "Generate PDF"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {/* Reports History Table */}
      <Card>
        <CardHeader>
          <CardTitle>Generated Reports ({total})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {error ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200" role="alert">
              <span className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" /> {error}
              </span>
              <Button variant="secondary" onClick={loadReports} className="h-8 px-3">Retry</Button>
            </div>
          ) : loading ? (
            <div className="space-y-2.5">
              {[0, 1, 2].map((i) => <div key={i} className="h-12 animate-pulse rounded-lg bg-muted/50" />)}
            </div>
          ) : items.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border py-12 text-center text-xs text-muted-foreground">
              No PDF reports have been generated yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[800px] text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="pb-2.5 pr-4 font-medium">Title / ID</th>
                    <th className="pb-2.5 pr-3 font-medium">Type</th>
                    <th className="pb-2.5 pr-3 font-medium">Status</th>
                    <th className="pb-2.5 pr-3 font-medium">Scope</th>
                    <th className="pb-2.5 pr-3 font-medium">Findings</th>
                    <th className="pb-2.5 pr-3 font-medium">Generated</th>
                    <th className="pb-2.5 text-right font-medium">Download</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {items.map((r) => {
                    const meta = STATUS_BADGE[r.status] || STATUS_BADGE.PENDING;
                    const count = r.summary_snapshot?.severity_counts?.total ?? "—";
                    return (
                      <tr key={r.id} className="hover:bg-accent/40">
                        <td className="py-3 pr-4">
                          <div className="font-semibold text-foreground">{r.title}</div>
                          <div className="font-mono text-[10px] text-muted-foreground">{r.id.slice(0, 8)}</div>
                        </td>
                        <td className="py-3 pr-3"><Badge variant="neutral">{r.report_type}</Badge></td>
                        <td className="py-3 pr-3">
                          <Badge variant={meta.variant}>
                            {r.status === "COMPLETED" ? <CheckCircle2 className="h-3 w-3" /> : null}
                            {meta.label}
                          </Badge>
                        </td>
                        <td className="py-3 pr-3 text-muted-foreground">
                          {r.asset?.name || (r.scan_id ? `Scan ${r.scan_id.slice(0, 8)}` : "All Assets")}
                        </td>
                        <td className="py-3 pr-3 font-mono text-foreground">{count}</td>
                        <td className="py-3 pr-3 font-mono text-[10px] text-muted-foreground">
                          {formatTimestamp(r.generated_at || r.created_at)}
                        </td>
                        <td className="py-3 text-right">
                          <Button
                            variant="secondary"
                            className="h-8 px-2.5 text-[11px]"
                            disabled={r.status !== "COMPLETED" || downloadingId === r.id}
                            onClick={() => handleDownload(r)}
                          >
                            <Download className="h-3.5 w-3.5" />
                            {downloadingId === r.id ? "Downloading..." : "Download PDF"}
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {total > PAGE_SIZE ? (
            <div className="flex items-center justify-end gap-2 border-t border-border pt-3 text-xs">
              <Button variant="secondary" className="h-8 px-2.5" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                <ChevronLeft className="h-3.5 w-3.5" /> Prev
              </Button>
              <span className="font-mono text-[11px] text-muted-foreground">Page {page} / {totalPages}</span>
              <Button variant="secondary" className="h-8 px-2.5" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
                Next <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Toast toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
