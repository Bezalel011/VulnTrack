import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  AlertCircle,
  ArrowLeft,
  MessageSquare,
  Radar,
  RefreshCw,
  Trash2,
  UserCheck,
} from "lucide-react";
import { ConfirmDialog } from "@/components/assets/ConfirmDialog";
import {
  OverdueBadge,
  RemediationPriorityBadge,
  RemediationStatusBadge,
  VerificationOutcomeBadge,
} from "@/components/remediation/RemediationBadges";
import { SeverityBadge } from "@/components/vulnerabilities/VulnerabilityBadges";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { Toast } from "@/components/ui/Toast";
import { extractApiError } from "@/services/api";
import {
  addRemediationComment,
  assignRemediationTask,
  deleteRemediationTask,
  fetchAssignees,
  fetchRemediationById,
  startRescanVerification,
  updateRemediationTask,
} from "@/services/remediationService";
import { formatTimestamp } from "@/utils/cn";

const selectClass =
  "h-9 w-full rounded-lg border border-border bg-muted/60 px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";
const textareaClass =
  "w-full rounded-lg border border-border bg-muted/60 p-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";

const TRANSITION_OPTIONS = {
  OPEN: ["OPEN", "IN_PROGRESS", "ACCEPTED_RISK"],
  IN_PROGRESS: ["IN_PROGRESS", "OPEN", "ACCEPTED_RISK"],
  RESOLVED: ["RESOLVED", "IN_PROGRESS"],
  ACCEPTED_RISK: ["ACCEPTED_RISK", "OPEN", "IN_PROGRESS"],
};

export function RemediationDetails() {
  const { taskId } = useParams();
  const navigate = useNavigate();

  const [task, setTask] = useState(null);
  const [assignees, setAssignees] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [toast, setToast] = useState(null);
  const toastRef = useRef(null);

  const [selectedAssignee, setSelectedAssignee] = useState("");
  const [assignSaving, setAssignSaving] = useState(false);

  const [nextStatus, setNextStatus] = useState("OPEN");
  const [statusReason, setStatusReason] = useState("");
  const [statusConfirmOpen, setStatusConfirmOpen] = useState(false);
  const [statusSaving, setStatusSaving] = useState(false);
  const [statusError, setStatusError] = useState("");
  const [manualFixSaving, setManualFixSaving] = useState(false);

  const [commentText, setCommentText] = useState("");
  const [commentSaving, setCommentSaving] = useState(false);

  const [verifyScanType, setVerifyScanType] = useState("PASSIVE");
  const [verifyStarting, setVerifyStarting] = useState(false);
  const [verifyError, setVerifyError] = useState("");

  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleteLoading, setDeleteLoading] = useState(false);

  const showToast = useCallback((type, message) => {
    if (toastRef.current) clearTimeout(toastRef.current);
    setToast({ type, message });
    toastRef.current = setTimeout(() => {
      setToast((c) => (c?.message === message ? null : c));
    }, 4500);
  }, []);

  useEffect(() => () => {
    if (toastRef.current) clearTimeout(toastRef.current);
  }, []);

  const loadTask = useCallback(async ({ silent = false } = {}) => {
    if (!silent) setLoading(true);
    setError("");
    try {
      const data = await fetchRemediationById(taskId);
      setTask(data);
      setSelectedAssignee(data.assigned_to?.id || "");
      setNextStatus(data.status);
    } catch (err) {
      setError(extractApiError(err, "Unable to load remediation task."));
    } finally {
      if (!silent) setLoading(false);
    }
  }, [taskId]);

  useEffect(() => {
    setStatusReason("");
    setStatusConfirmOpen(false);
    setDeleteOpen(false);
    setCommentText("");
    setStatusError("");
    setVerifyError("");
    loadTask();
    fetchAssignees().then((d) => setAssignees(d || [])).catch(() => {});
  }, [loadTask]);

  const hasPendingVerification = (task?.verifications || []).some((v) => v.outcome === "PENDING");
  useEffect(() => {
    if (!hasPendingVerification) return undefined;
    const timer = setInterval(() => {
      loadTask({ silent: true });
    }, 3000);
    return () => clearInterval(timer);
  }, [hasPendingVerification, loadTask]);

  async function handleAssign() {
    setAssignSaving(true);
    try {
      const updated = await assignRemediationTask(taskId, {
        assigned_to_id: selectedAssignee || null,
      });
      setTask(updated);
      showToast("success", "Task assignment updated.");
    } catch (err) {
      showToast("error", extractApiError(err, "Unable to update assignment."));
    } finally {
      setAssignSaving(false);
    }
  }

  async function handleConfirmStatus() {
    setStatusSaving(true);
    setStatusError("");
    try {
      const payload = {
        status: nextStatus,
        change_reason: statusReason.trim() || undefined,
      };
      if (nextStatus === "ACCEPTED_RISK") {
        payload.accepted_risk_reason = statusReason.trim() || undefined;
      }
      const updated = await updateRemediationTask(taskId, payload);
      setTask(updated);
      setStatusReason("");
      setStatusConfirmOpen(false);
      showToast("success", `Status updated to ${updated.status}.`);
    } catch (err) {
      const msg = extractApiError(err, "Unable to update task status.");
      setStatusError(msg);
      showToast("error", msg);
    } finally {
      setStatusSaving(false);
    }
  }

  async function handleRecordManualFix() {
    setManualFixSaving(true);
    setStatusError("");
    try {
      const updated = await updateRemediationTask(taskId, {
        manual_fix_recorded: true,
        manual_fix_note: statusReason.trim() || undefined,
      });
      setTask(updated);
      setStatusReason("");
      showToast("success", "Manual fix recorded. Verification remains pending until rescan passes.");
    } catch (err) {
      const msg = extractApiError(err, "Unable to record manual fix.");
      setStatusError(msg);
      showToast("error", msg);
    } finally {
      setManualFixSaving(false);
    }
  }

  async function handleAddComment(event) {
    event.preventDefault();
    if (!commentText.trim()) return;
    setCommentSaving(true);
    try {
      await addRemediationComment(taskId, commentText.trim());
      setCommentText("");
      await loadTask({ silent: true });
      showToast("success", "Comment added.");
    } catch (err) {
      showToast("error", extractApiError(err, "Unable to add comment."));
    } finally {
      setCommentSaving(false);
    }
  }

  async function handleStartVerification() {
    setVerifyStarting(true);
    setVerifyError("");
    try {
      await startRescanVerification(taskId, verifyScanType);
      await loadTask({ silent: true });
      showToast("success", "Rescan verification queued. Polling for results...");
    } catch (err) {
      const msg = extractApiError(err, "Unable to start rescan verification.");
      setVerifyError(msg);
      showToast("error", msg);
    } finally {
      setVerifyStarting(false);
    }
  }

  async function handleDelete() {
    setDeleteLoading(true);
    try {
      await deleteRemediationTask(taskId);
      navigate("/remediation", { replace: true });
    } catch (err) {
      showToast("error", extractApiError(err, "Unable to delete task."));
      setDeleteLoading(false);
    }
  }

  if (loading) {
    return <div className="py-16 text-center text-xs text-muted-foreground">Loading task...</div>;
  }
  if (error && !task) {
    return (
      <div className="mx-auto max-w-4xl space-y-4">
        <Link to="/remediation" className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Remediation
        </Link>
        <div className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200" role="alert">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" /> {error}
        </div>
      </div>
    );
  }

  const allowedStatuses = TRANSITION_OPTIONS[task.status] || [task.status];
  const isArchived = Boolean(task.is_archived || task.deleted_at);

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <Link to="/remediation" className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Remediation
          </Link>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <h2 className="text-xl font-bold tracking-tight text-foreground">{task.title}</h2>
            <RemediationStatusBadge status={task.status} />
            <RemediationPriorityBadge priority={task.priority} />
            {task.is_overdue ? <OverdueBadge /> : null}
          </div>
          <p className="mt-1 font-mono text-[11px] text-muted-foreground">Task ID: {task.id}</p>
        </div>

        <div className="flex items-center gap-2">
          <Button variant="secondary" onClick={() => loadTask()}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </Button>
          {!isArchived ? (
            <Button variant="ghost" className="text-rose-300 hover:bg-rose-500/15" onClick={() => setDeleteOpen(true)}>
              <Trash2 className="h-3.5 w-3.5" /> Archive
            </Button>
          ) : null}
        </div>
      </div>

      {isArchived ? (
        <div
          className="flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs text-amber-100"
          role="status"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
          <div>
            <div className="font-semibold">Archived Task (Read-Only)</div>
            <p className="mt-0.5 opacity-90">
              This task was archived on {formatTimestamp(task.deleted_at)}. It is excluded from
              active lists and summaries, while all comments, history, and verification records
              remain preserved.
            </p>
          </div>
        </div>
      ) : null}

      {/* Overview & Links */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>Task Details</CardTitle></CardHeader>
          <CardContent className="space-y-3 text-xs">
            {task.description ? (
              <p className="whitespace-pre-wrap leading-relaxed text-muted-foreground">{task.description}</p>
            ) : (
              <p className="text-muted-foreground">No description provided.</p>
            )}
            <dl className="grid grid-cols-2 gap-3 border-t border-border pt-3">
              <div><dt className="text-muted-foreground">Created By</dt><dd className="mt-1 text-foreground">{task.created_by?.name || "—"}</dd></div>
              <div><dt className="text-muted-foreground">Assigned To</dt><dd className="mt-1 text-foreground">{task.assigned_to ? `${task.assigned_to.name}` : "Unassigned"}</dd></div>
              <div><dt className="text-muted-foreground">Due Date</dt><dd className="mt-1 font-mono text-[11px] text-foreground">{formatTimestamp(task.due_date)}</dd></div>
              <div><dt className="text-muted-foreground">Resolved At</dt><dd className="mt-1 font-mono text-[11px] text-foreground">{formatTimestamp(task.resolved_at)}</dd></div>
              <div><dt className="text-muted-foreground">Created</dt><dd className="mt-1 font-mono text-[11px] text-foreground">{formatTimestamp(task.created_at)}</dd></div>
              <div><dt className="text-muted-foreground">Updated</dt><dd className="mt-1 font-mono text-[11px] text-foreground">{formatTimestamp(task.updated_at)}</dd></div>
            </dl>
            {task.manual_fix_recorded_at ? (
              <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3 text-[11px] text-cyan-100">
                <span className="font-semibold">Manual Fix Reported (Pending Verification):</span>{" "}
                {task.manual_fix_note || "Awaiting verified rescan."}{" "}
                <span className="font-mono text-[10px] opacity-80">
                  ({formatTimestamp(task.manual_fix_recorded_at)})
                </span>
              </div>
            ) : null}
            {task.accepted_risk_reason ? (
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-[11px] text-amber-100">
                <span className="font-semibold">Accepted Risk Reason:</span> {task.accepted_risk_reason}
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Linked Vulnerability &amp; Asset</CardTitle></CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={task.vulnerability?.severity} />
              <Link to={`/vulnerabilities/${task.vulnerability_id}`} className="font-semibold text-primary hover:underline">
                {task.vulnerability?.title}
              </Link>
            </div>
            <p className="break-all font-mono text-[11px] text-muted-foreground">
              {task.vulnerability?.normalized_endpoint}
            </p>
            <div className="border-t border-border pt-3">
              <span className="text-muted-foreground">Asset:</span>{" "}
              <Link to={`/assets/${task.vulnerability?.asset_id}`} className="font-semibold text-primary hover:underline">
                {task.vulnerability?.asset?.name}
              </Link>
              <p className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                {task.vulnerability?.asset?.target_url}
              </p>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Controls: Assignment + Status Workflow */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <UserCheck className="h-4 w-4 text-primary" />
              <CardTitle>Assignment</CardTitle>
            </div>
            <CardDescription>Assign or reassign this task to an active eligible user.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="flex-1">
              <label htmlFor="assignee-select" className="mb-1 block text-[11px] font-medium text-muted-foreground">
                Assigned User
              </label>
              <select id="assignee-select" disabled={isArchived} value={selectedAssignee} onChange={(e) => setSelectedAssignee(e.target.value)} className={selectClass}>
                <option value="">Unassigned</option>
                {assignees.map((u) => (
                  <option key={u.id} value={u.id}>{u.name} ({u.role})</option>
                ))}
              </select>
            </div>
            <Button
              onClick={handleAssign}
              disabled={isArchived || assignSaving || selectedAssignee === (task.assigned_to?.id || "")}
            >
              {assignSaving ? "Saving..." : "Save Assignment"}
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Status Management</CardTitle>
            <CardDescription>
              Tasks cannot be marked RESOLVED manually — use Rescan Verification below.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <select aria-label="Task status" disabled={isArchived} value={nextStatus} onChange={(e) => setNextStatus(e.target.value)} className={selectClass}>
                {allowedStatuses.map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
              <input
                type="text"
                disabled={isArchived}
                value={statusReason}
                onChange={(e) => setStatusReason(e.target.value)}
                placeholder={nextStatus === "ACCEPTED_RISK" ? "Reason (required for Accepted Risk)" : "Change note (optional)"}
                className="h-9 rounded-lg border border-border bg-muted/60 px-3 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60"
              />
            </div>
            {statusError ? (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-2 text-xs text-rose-200" role="alert">
                {statusError}
              </div>
            ) : null}
            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={() => setStatusConfirmOpen(true)} disabled={isArchived || statusSaving || nextStatus === task.status}>
                Update Status
              </Button>
              {task.status !== "RESOLVED" ? (
                <Button variant="secondary" onClick={handleRecordManualFix} disabled={isArchived || manualFixSaving}>
                  {manualFixSaving ? "Recording..." : "Mark Fix Applied (Pending Verification)"}
                </Button>
              ) : null}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Rescan Verification */}
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Radar className="h-4 w-4 text-primary" />
              <CardTitle>Rescan Verification</CardTitle>
              <VerificationOutcomeBadge outcome={task.latest_verification_outcome} />
            </div>
            <CardDescription>
              Runs an authorized OWASP ZAP scan using the existing Phase 4/5 pipeline and marks the
              task RESOLVED only if the completed scan no longer detects this vulnerability.
              Requires a running Celery worker to execute queued scans.
            </CardDescription>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <select aria-label="Verification scan type" disabled={isArchived} value={verifyScanType} onChange={(e) => setVerifyScanType(e.target.value)} className="h-9 rounded-lg border border-border bg-muted/60 px-2.5 text-xs text-foreground">
              <option value="PASSIVE">Passive Scan</option>
              <option value="ACTIVE">Active Scan</option>
            </select>
            <Button onClick={handleStartVerification} disabled={isArchived || verifyStarting || hasPendingVerification || task.status === "RESOLVED"}>
              {verifyStarting ? "Queueing..." : hasPendingVerification ? "Verification Pending..." : "Start Verification Scan"}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {verifyError ? (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200" role="alert">
              {verifyError}
            </div>
          ) : null}
          {(task.verifications || []).length === 0 ? (
            <div className="rounded-lg border border-dashed border-border py-8 text-center text-xs text-muted-foreground">
              No verification rescans have been initiated yet.
            </div>
          ) : (
            <div className="space-y-2.5">
              {task.verifications.map((ver) => (
                <div key={ver.id} className="rounded-lg border border-border bg-muted/30 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <VerificationOutcomeBadge outcome={ver.outcome} />
                      {ver.scan_id ? (
                        <Link to={`/scans/${ver.scan_id}`} className="font-mono text-[11px] text-primary hover:underline">
                          Scan {ver.scan_id.slice(0, 8)} {ver.scan ? `(${ver.scan.status} ${ver.scan.progress}%)` : ""}
                        </Link>
                      ) : null}
                    </div>
                    <span className="font-mono text-[10px] text-muted-foreground">
                      {formatTimestamp(ver.verified_at || ver.created_at)}
                    </span>
                  </div>
                  {ver.explanation ? (
                    <p className="mt-1.5 text-[11px] text-muted-foreground">{ver.explanation}</p>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Comments & History */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <MessageSquare className="h-4 w-4 text-primary" />
              <CardTitle>Comments ({(task.comments || []).length})</CardTitle>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleAddComment} className="space-y-2">
              <textarea
                rows={3}
                maxLength={4000}
                disabled={isArchived}
                value={commentText}
                onChange={(e) => setCommentText(e.target.value)}
                placeholder={isArchived ? "Task is archived — comments are read-only." : "Add remediation notes or progress updates..."}
                aria-label="Remediation comment"
                className={textareaClass}
              />
              <Button type="submit" disabled={isArchived || commentSaving || !commentText.trim()}>
                {commentSaving ? "Posting..." : "Add Comment"}
              </Button>
            </form>
            <div className="space-y-2.5 border-t border-border pt-3">
              {(task.comments || []).length === 0 ? (
                <p className="text-xs text-muted-foreground">No comments yet.</p>
              ) : (
                task.comments.map((c) => (
                  <div key={c.id} className="rounded-lg border border-border bg-muted/30 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span className="font-semibold text-foreground">{c.author?.name || "User"}</span>
                      <span className="font-mono text-[10px]">{formatTimestamp(c.created_at)}</span>
                    </div>
                    <p className="mt-1.5 whitespace-pre-wrap text-foreground/90">{c.comment}</p>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Remediation History ({(task.history || []).length})</CardTitle>
            <CardDescription>Persisted audit trail of all task changes.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {(task.history || []).length === 0 ? (
              <p className="text-xs text-muted-foreground">No history recorded yet.</p>
            ) : (
              task.history.map((h) => (
                <div key={h.id} className="rounded-lg border border-border bg-muted/30 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[10px] font-semibold uppercase text-cyan-200">{h.event_type}</span>
                    <span className="font-mono text-[10px] text-muted-foreground">{formatTimestamp(h.created_at)}</span>
                  </div>
                  {h.change_reason ? <p className="mt-1 text-[11px] text-foreground/90">{h.change_reason}</p> : null}
                  <p className="mt-1 text-[10px] text-muted-foreground">By {h.changed_by?.name || "System"}</p>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>

      <ConfirmDialog
        open={statusConfirmOpen}
        title="Confirm Status Change"
        description={`Change remediation status from ${task.status} to ${nextStatus}?`}
        confirmLabel="Update Status"
        confirmVariant="primary"
        loading={statusSaving}
        error={statusError}
        onConfirm={handleConfirmStatus}
        onCancel={() => setStatusConfirmOpen(false)}
      />

      <ConfirmDialog
        open={deleteOpen}
        title="Archive Remediation Task"
        description="Archive this remediation task? It will be hidden from active lists and summaries, while all comments, history, and verification records remain preserved."
        confirmLabel="Archive Task"
        loading={deleteLoading}
        onConfirm={handleDelete}
        onCancel={() => setDeleteOpen(false)}
      />

      <Toast toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
