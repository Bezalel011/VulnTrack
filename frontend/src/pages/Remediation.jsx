import React, { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  ClipboardCheck,
  Clock,
  Eye,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { StatCard } from "@/components/dashboard/StatCard";
import { CreateTaskModal } from "@/components/remediation/CreateTaskModal";
import {
  OverdueBadge,
  RemediationPriorityBadge,
  RemediationStatusBadge,
} from "@/components/remediation/RemediationBadges";
import { RiskPriorityIndicator } from "@/components/vulnerabilities/RiskPriorityIndicator";
import { SeverityBadge } from "@/components/vulnerabilities/VulnerabilityBadges";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { extractApiError } from "@/services/api";
import { fetchAssets } from "@/services/assetService";
import {
  fetchAssignees,
  fetchRemediationSummary,
  fetchRemediationTasks,
} from "@/services/remediationService";
import { formatTimestamp } from "@/utils/cn";

const selectClass =
  "h-9 rounded-lg border border-border bg-muted/60 px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";
const PAGE_SIZE = 15;

export function Remediation() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const search = searchParams.get("search") || "";
  const statusFilter = searchParams.get("status") || "ALL";
  const priorityFilter = searchParams.get("priority") || "ALL";
  const assigneeFilter = searchParams.get("assigned_to_id") || "ALL";
  const assetFilter = searchParams.get("asset_id") || "ALL";
  const overdueFilter = searchParams.get("overdue") || "ALL";
  const page = Math.max(1, Number(searchParams.get("page")) || 1);

  const [searchInput, setSearchInput] = useState(search);
  const [summary, setSummary] = useState(null);
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [assets, setAssets] = useState([]);
  const [assignees, setAssignees] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [modalOpen, setModalOpen] = useState(false);

  useEffect(() => {
    setSearchInput(search);
  }, [search]);

  useEffect(() => {
    fetchAssets({ page: 1, page_size: 100 })
      .then((d) => setAssets(d.items || []))
      .catch(() => {});
    fetchAssignees()
      .then((d) => setAssignees(d || []))
      .catch(() => {});
  }, []);

  const updateParams = useCallback(
    (updates) => {
      const next = new URLSearchParams(searchParams);
      Object.entries(updates).forEach(([key, val]) => {
        if (!val || val === "ALL" || (key === "page" && Number(val) <= 1)) {
          next.delete(key);
        } else {
          next.set(key, String(val));
        }
      });
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams]
  );

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [sumData, listData] = await Promise.all([
        fetchRemediationSummary(),
        fetchRemediationTasks({
          search: search || undefined,
          status: statusFilter,
          priority: priorityFilter,
          assigned_to_id: assigneeFilter,
          asset_id: assetFilter,
          overdue: overdueFilter === "ALL" ? undefined : overdueFilter === "true",
          page,
          page_size: PAGE_SIZE,
        }),
      ]);
      setSummary(sumData);
      setItems(listData.items || []);
      setTotal(listData.total || 0);
    } catch (err) {
      setError(extractApiError(err, "Unable to load remediation tasks."));
    } finally {
      setLoading(false);
    }
  }, [search, statusFilter, priorityFilter, assigneeFilter, assetFilter, overdueFilter, page]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const hasActiveFilters = Boolean(
    search ||
      statusFilter !== "ALL" ||
      priorityFilter !== "ALL" ||
      assigneeFilter !== "ALL" ||
      assetFilter !== "ALL" ||
      overdueFilter !== "ALL"
  );
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const isOutOfRangePage = total > 0 && page > totalPages;
  const startIdx = total === 0 || isOutOfRangePage ? 0 : (page - 1) * PAGE_SIZE + 1;
  const endIdx = isOutOfRangePage ? 0 : Math.min(total, page * PAGE_SIZE);

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">Remediation</h2>
          <p className="text-xs text-muted-foreground">
            Assign fixes, track status workflows, document notes, and verify resolution via real
            OWASP ZAP rescans.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" onClick={loadData} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button onClick={() => setModalOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            New Task
          </Button>
        </div>
      </div>

      {/* Overview Cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Total Tasks" value={summary?.total_tasks} subtitle={`${summary?.completion_percentage ?? 0}% closed`} icon={ClipboardCheck} accent="slate" loading={loading} />
        <StatCard label="Open" value={summary?.open_tasks} subtitle="Awaiting work" icon={Clock} accent="sky" loading={loading} />
        <StatCard label="In Progress" value={summary?.in_progress_tasks} subtitle="Active fixes" icon={Loader2} accent="amber" loading={loading} />
        <StatCard label="Resolved" value={summary?.resolved_tasks} subtitle="Rescan verified" icon={CheckCircle2} accent="emerald" loading={loading} />
        <StatCard label="Accepted Risk" value={summary?.accepted_risk_tasks} subtitle="Documented" icon={ShieldAlert} accent="slate" loading={loading} />
        <StatCard label="Overdue" value={summary?.overdue_tasks} subtitle="Past due date" icon={AlertTriangle} accent="rose" loading={loading} />
      </div>

      <Card>
        <CardHeader className="space-y-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <CardTitle>Remediation Tasks</CardTitle>
              <CardDescription>{total} matching task{total === 1 ? "" : "s"}</CardDescription>
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                updateParams({ search: searchInput.trim(), page: 1 });
              }}
              className="flex w-full items-center gap-2 lg:max-w-md"
            >
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <input
                  type="text"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Search task, vulnerability, or asset..."
                  aria-label="Search remediation tasks"
                  className="h-9 w-full rounded-lg border border-border bg-muted/60 pl-9 pr-3 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60"
                />
              </div>
              <Button type="submit" variant="secondary" className="h-9 px-3">
                Search
              </Button>
            </form>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select aria-label="Filter by status" value={statusFilter} onChange={(e) => updateParams({ status: e.target.value, page: 1 })} className={selectClass}>
              <option value="ALL">All Statuses</option>
              <option value="OPEN">Open</option>
              <option value="IN_PROGRESS">In Progress</option>
              <option value="RESOLVED">Resolved</option>
              <option value="ACCEPTED_RISK">Accepted Risk</option>
            </select>
            <select aria-label="Filter by priority" value={priorityFilter} onChange={(e) => updateParams({ priority: e.target.value, page: 1 })} className={selectClass}>
              <option value="ALL">All Priorities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
            <select aria-label="Filter by assignee" value={assigneeFilter} onChange={(e) => updateParams({ assigned_to_id: e.target.value, page: 1 })} className={selectClass}>
              <option value="ALL">All Assignees</option>
              {assignees.map((u) => (
                <option key={u.id} value={u.id}>{u.name}</option>
              ))}
            </select>
            <select aria-label="Filter by asset" value={assetFilter} onChange={(e) => updateParams({ asset_id: e.target.value, page: 1 })} className={selectClass}>
              <option value="ALL">All Assets</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>{a.name}</option>
              ))}
            </select>
            <select aria-label="Filter by overdue" value={overdueFilter} onChange={(e) => updateParams({ overdue: e.target.value, page: 1 })} className={selectClass}>
              <option value="ALL">Due: Any</option>
              <option value="true">Overdue Only</option>
              <option value="false">Not Overdue</option>
            </select>
            {hasActiveFilters ? (
              <Button variant="ghost" onClick={() => setSearchParams(new URLSearchParams(), { replace: true })} className="h-9 px-2.5 text-xs">
                <RotateCcw className="h-3.5 w-3.5" />
                Reset
              </Button>
            ) : null}
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {error ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200" role="alert">
              <span className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
                {error}
              </span>
              <Button variant="secondary" onClick={loadData} className="h-8 px-3">Retry</Button>
            </div>
          ) : loading ? (
            <div className="space-y-2.5">
              {[0, 1, 2].map((i) => <div key={i} className="h-12 animate-pulse rounded-lg bg-muted/50" />)}
            </div>
          ) : isOutOfRangePage ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-14 text-center">
              <ClipboardCheck className="mb-2 h-8 w-8 text-muted-foreground/60" />
              <p className="text-sm font-semibold text-foreground">Page {page} is out of range</p>
              <p className="mt-1 text-xs text-muted-foreground">
                There are only {totalPages} page{totalPages === 1 ? "" : "s"} ({total} total tasks).
              </p>
              <Button variant="secondary" onClick={() => updateParams({ page: 1 })} className="mt-4">
                Return to Page 1
              </Button>
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-14 text-center">
              <ClipboardCheck className="mb-2 h-8 w-8 text-muted-foreground/60" />
              <p className="text-sm font-semibold text-foreground">
                {hasActiveFilters ? "No remediation tasks match your filters" : "No remediation tasks created yet"}
              </p>
              <p className="mt-1 text-xs text-muted-foreground">
                Create a task from any vulnerability to track assignment and rescan verification.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[1040px] text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="pb-2.5 pr-3 font-medium">Task</th>
                    <th className="pb-2.5 pr-3 font-medium">Vulnerability / Asset</th>
                    <th className="pb-2.5 pr-3 font-medium">Severity</th>
                    <th className="pb-2.5 pr-3 font-medium">Risk Priority</th>
                    <th className="pb-2.5 pr-3 font-medium">Task Priority</th>
                    <th className="pb-2.5 pr-3 font-medium">Assignee</th>
                    <th className="pb-2.5 pr-3 font-medium">Status</th>
                    <th className="pb-2.5 pr-3 font-medium">Due Date</th>
                    <th className="pb-2.5 pr-3 font-medium">Created</th>
                    <th className="pb-2.5 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {items.map((task) => (
                    <tr key={task.id} className="hover:bg-accent/40">
                      <td className="py-3 pr-3">
                        <Link to={`/remediation/${task.id}`} className="font-mono text-[11px] font-semibold text-primary hover:underline">
                          {task.id.slice(0, 8)}
                        </Link>
                        <p className="max-w-[180px] truncate text-[11px] text-foreground">{task.title}</p>
                      </td>
                      <td className="max-w-[220px] py-3 pr-3">
                        <Link to={`/vulnerabilities/${task.vulnerability_id}`} className="truncate font-medium text-foreground hover:text-primary hover:underline block">
                          {task.vulnerability?.title}
                        </Link>
                        <span className="text-[11px] text-muted-foreground">{task.vulnerability?.asset?.name}</span>
                      </td>
                      <td className="py-3 pr-3"><SeverityBadge severity={task.vulnerability?.severity} /></td>
                      <td className="py-3 pr-3">
                        <RiskPriorityIndicator compact priority={task.vulnerability?.priority} score={task.vulnerability?.priority_score} />
                      </td>
                      <td className="py-3 pr-3"><RemediationPriorityBadge priority={task.priority} /></td>
                      <td className="py-3 pr-3 text-foreground">{task.assigned_to?.name || "Unassigned"}</td>
                      <td className="py-3 pr-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <RemediationStatusBadge status={task.status} />
                          {task.is_overdue ? <OverdueBadge /> : null}
                        </div>
                      </td>
                      <td className="py-3 pr-3 font-mono text-[10px] text-muted-foreground">
                        {task.due_date ? formatTimestamp(task.due_date) : "—"}
                      </td>
                      <td className="py-3 pr-3 font-mono text-[10px] text-muted-foreground">
                        {formatTimestamp(task.created_at)}
                      </td>
                      <td className="py-3 text-right">
                        <Link to={`/remediation/${task.id}`} className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] font-medium text-muted-foreground hover:bg-accent hover:text-foreground">
                          <Eye className="h-3.5 w-3.5" />
                          View
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {!error && total > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4 text-xs text-muted-foreground">
              <span>
                {isOutOfRangePage ? (
                  <>Showing <span className="font-mono text-foreground">0</span> of <span className="font-mono text-foreground">{total}</span></>
                ) : (
                  <>Showing <span className="font-mono text-foreground">{startIdx}</span>–<span className="font-mono text-foreground">{endIdx}</span> of <span className="font-mono text-foreground">{total}</span></>
                )}
              </span>
              <div className="flex items-center gap-2">
                <Button variant="secondary" className="h-8 px-2.5 text-[11px]" disabled={page <= 1 || loading} onClick={() => updateParams({ page: Math.max(1, page - 1) })}>
                  <ChevronLeft className="h-3.5 w-3.5" /> Previous
                </Button>
                <span className="font-mono text-[11px] text-foreground">Page {page} / {totalPages}</span>
                <Button variant="secondary" className="h-8 px-2.5 text-[11px]" disabled={page >= totalPages || loading} onClick={() => updateParams({ page: Math.min(totalPages, page + 1) })}>
                  Next <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <CreateTaskModal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        onCreated={(created) => navigate(`/remediation/${created.id}`)}
      />
    </div>
  );
}
