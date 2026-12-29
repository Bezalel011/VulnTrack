import React, { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  RefreshCw,
  ScrollText,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { extractApiError } from "@/services/api";
import { fetchAuditLogs } from "@/services/auditLogService";
import { formatTimestamp } from "@/utils/cn";

const selectClass =
  "h-9 rounded-lg border border-border bg-muted/60 px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";
const PAGE_SIZE = 20;

export function AuditLogs() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [entityType, setEntityType] = useState("ALL");
  const [actionInput, setActionInput] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [expandedId, setExpandedId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const timer = setTimeout(() => {
      const next = actionInput.trim();
      setActionFilter((prev) => {
        if (prev !== next) {
          setPage(1);
          return next;
        }
        return prev;
      });
    }, 300);
    return () => clearTimeout(timer);
  }, [actionInput]);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchAuditLogs({
        entity_type: entityType,
        action: actionFilter || undefined,
        page,
        page_size: PAGE_SIZE,
      });
      setItems(data.items || []);
      setTotal(data.total || 0);
    } catch (err) {
      setError(extractApiError(err, "Unable to load audit logs."));
    } finally {
      setLoading(false);
    }
  }, [entityType, actionFilter, page]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">Audit Logs</h2>
          <p className="text-xs text-muted-foreground">
            Append-only, sanitized record of authentication, asset, scan, vulnerability,
            remediation, report, and admin events.
          </p>
        </div>
        <Button variant="secondary" onClick={loadLogs} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>

      <Card>
        <CardHeader className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <CardTitle>Event Stream ({total})</CardTitle>
            <CardDescription>Immutable records; no edit or delete controls are permitted.</CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select aria-label="Filter by entity type" value={entityType} onChange={(e) => { setEntityType(e.target.value); setPage(1); }} className={selectClass}>
              <option value="ALL">All Entities</option>
              <option value="AUTH">Auth</option>
              <option value="USER">User</option>
              <option value="ASSET">Asset</option>
              <option value="SCAN">Scan</option>
              <option value="VULNERABILITY">Vulnerability</option>
              <option value="REMEDIATION">Remediation</option>
              <option value="REPORT">Report</option>
            </select>
            <input
              type="text"
              aria-label="Filter by action"
              value={actionInput}
              onChange={(e) => setActionInput(e.target.value)}
              placeholder="Action (e.g., AUTH_LOGIN_SUCCESS)"
              className="h-9 rounded-lg border border-border bg-muted/60 px-3 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60"
            />
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {error ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200" role="alert">
              <span className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" /> {error}
              </span>
              <Button variant="secondary" onClick={loadLogs} className="h-8 px-3">Retry</Button>
            </div>
          ) : loading ? (
            <div className="space-y-2.5">
              {[0, 1, 2, 3].map((i) => <div key={i} className="h-12 animate-pulse rounded-lg bg-muted/50" />)}
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-12 text-center text-xs text-muted-foreground">
              <ScrollText className="mb-2 h-7 w-7 opacity-60" />
              <p>No audit log entries match the current filters.</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[860px] text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="pb-2.5 pr-3 font-medium">Timestamp</th>
                    <th className="pb-2.5 pr-3 font-medium">Actor</th>
                    <th className="pb-2.5 pr-3 font-medium">Action</th>
                    <th className="pb-2.5 pr-3 font-medium">Entity</th>
                    <th className="pb-2.5 pr-3 font-medium">Description</th>
                    <th className="pb-2.5 text-right font-medium">Metadata</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {items.map((log) => {
                    const isOpen = expandedId === log.id;
                    return (
                      <React.Fragment key={log.id}>
                        <tr className="hover:bg-accent/40">
                          <td className="py-3 pr-3 font-mono text-[10px] text-muted-foreground">
                            {formatTimestamp(log.created_at)}
                          </td>
                          <td className="py-3 pr-3 text-foreground">
                            {log.actor ? log.actor.name : "System"}
                          </td>
                          <td className="py-3 pr-3">
                            <span className="rounded border border-cyan-500/25 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200">
                              {log.action}
                            </span>
                          </td>
                          <td className="py-3 pr-3">
                            <Badge variant="neutral">{log.entity_type}</Badge>
                            {log.entity_id ? (
                              <span className="ml-1.5 font-mono text-[10px] text-muted-foreground">
                                {log.entity_id.slice(0, 8)}
                              </span>
                            ) : null}
                          </td>
                          <td className="max-w-[320px] py-3 pr-3 text-muted-foreground">
                            {log.description}
                          </td>
                          <td className="py-3 text-right">
                            <button
                              type="button"
                              onClick={() => setExpandedId(isOpen ? null : log.id)}
                              className="inline-flex items-center gap-1 rounded border border-border px-2 py-1 text-[11px] text-muted-foreground hover:bg-accent hover:text-foreground"
                            >
                              {isOpen ? <>Hide <ChevronUp className="h-3 w-3" /></> : <>Details <ChevronDown className="h-3 w-3" /></>}
                            </button>
                          </td>
                        </tr>
                        {isOpen ? (
                          <tr className="bg-muted/20">
                            <td colSpan={6} className="p-3">
                              <pre className="max-h-48 overflow-auto rounded-lg bg-background p-3 font-mono text-[10px] text-slate-300">
                                {JSON.stringify(
                                  {
                                    entity_id: log.entity_id,
                                    ip_address: log.ip_address,
                                    metadata: log.metadata_json,
                                  },
                                  null,
                                  2
                                )}
                              </pre>
                            </td>
                          </tr>
                        ) : null}
                      </React.Fragment>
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
    </div>
  );
}
