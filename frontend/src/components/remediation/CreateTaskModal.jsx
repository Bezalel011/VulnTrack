import React, { useEffect, useState } from "react";
import { AlertCircle, X } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { extractApiError } from "@/services/api";
import { createRemediationTask, fetchAssignees } from "@/services/remediationService";
import { fetchVulnerabilities } from "@/services/vulnerabilityService";

const fieldClass =
  "h-9 w-full rounded-lg border border-border bg-muted/60 px-3 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";

export function CreateTaskModal({
  open,
  preselectedVulnerability = null,
  onClose,
  onCreated,
}) {
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [assignees, setAssignees] = useState([]);
  const [vulnerabilityId, setVulnerabilityId] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("MEDIUM");
  const [dueDate, setDueDate] = useState("");
  const [assignedToId, setAssignedToId] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setError("");
    if (preselectedVulnerability) {
      setVulnerabilityId(preselectedVulnerability.id);
      setTitle(`Remediate: ${preselectedVulnerability.title}`.slice(0, 300));
      setDescription(preselectedVulnerability.remediation || "");
      setPriority(
        ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(preselectedVulnerability.severity)
          ? preselectedVulnerability.severity
          : "MEDIUM"
      );
    } else {
      setVulnerabilityId("");
      setTitle("");
      setDescription("");
      setPriority("MEDIUM");
    }
    setDueDate("");
    setAssignedToId("");

    fetchAssignees()
      .then((data) => setAssignees(data || []))
      .catch(() => setAssignees([]));

    if (!preselectedVulnerability) {
      fetchVulnerabilities({ page: 1, page_size: 100 })
        .then((data) => setVulnerabilities(data.items || []))
        .catch(() => setVulnerabilities([]));
    }
  }, [open, preselectedVulnerability]);

  if (!open) return null;

  function handleVulnSelect(id) {
    setVulnerabilityId(id);
    const chosen = vulnerabilities.find((v) => v.id === id);
    if (chosen && !title.trim()) {
      setTitle(`Remediate: ${chosen.title}`.slice(0, 300));
      if (!description.trim() && chosen.remediation) {
        setDescription(chosen.remediation);
      }
      if (["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(chosen.severity)) {
        setPriority(chosen.severity);
      }
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    if (!vulnerabilityId) {
      setError("Please select a vulnerability.");
      return;
    }
    if (title.trim().length < 3) {
      setError("Title must be at least 3 characters.");
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        vulnerability_id: vulnerabilityId,
        title: title.trim(),
        description: description.trim() || undefined,
        priority,
        due_date: dueDate ? new Date(`${dueDate}T23:59:59Z`).toISOString() : undefined,
        assigned_to_id: assignedToId || undefined,
      };
      const created = await createRemediationTask(payload);
      if (onCreated) onCreated(created);
      onClose();
    } catch (err) {
      setError(extractApiError(err, "Unable to create remediation task."));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-task-title"
    >
      <div className="w-full max-w-lg rounded-xl border border-border bg-card p-6 shadow-2xl shadow-black/50">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h3 id="create-task-title" className="text-sm font-semibold text-foreground">
              Create Remediation Task
            </h3>
            <p className="mt-1 text-xs text-muted-foreground">
              Track remediation progress for an identified vulnerability. Resolution requires a
              verified rescan.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-3">
          <div>
            <label htmlFor="task-vuln-select" className="mb-1 block text-[11px] font-medium text-muted-foreground">
              Vulnerability
            </label>
            {preselectedVulnerability ? (
              <div className="rounded-lg border border-border bg-muted/40 px-3 py-2 text-xs text-foreground">
                {preselectedVulnerability.title}
              </div>
            ) : (
              <select
                id="task-vuln-select"
                value={vulnerabilityId}
                onChange={(e) => handleVulnSelect(e.target.value)}
                className={fieldClass}
              >
                <option value="">Select a vulnerability...</option>
                {vulnerabilities.map((v) => (
                  <option key={v.id} value={v.id}>
                    [{v.severity}] {v.title} — {v.asset?.name}
                  </option>
                ))}
              </select>
            )}
          </div>

          <div>
            <label htmlFor="task-title-input" className="mb-1 block text-[11px] font-medium text-muted-foreground">
              Task Title
            </label>
            <input
              id="task-title-input"
              type="text"
              maxLength={300}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Enforce Content-Security-Policy header"
              className={fieldClass}
            />
          </div>

          <div>
            <label htmlFor="task-desc-input" className="mb-1 block text-[11px] font-medium text-muted-foreground">
              Description (optional)
            </label>
            <textarea
              id="task-desc-input"
              rows={3}
              maxLength={5000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Steps needed to fix the issue..."
              className="w-full rounded-lg border border-border bg-muted/60 p-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60"
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label htmlFor="task-priority-select" className="mb-1 block text-[11px] font-medium text-muted-foreground">
                Priority
              </label>
              <select
                id="task-priority-select"
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
                className={fieldClass}
              >
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>
            <div>
              <label htmlFor="task-due-input" className="mb-1 block text-[11px] font-medium text-muted-foreground">
                Due Date
              </label>
              <input
                id="task-due-input"
                type="date"
                value={dueDate}
                onChange={(e) => setDueDate(e.target.value)}
                className={fieldClass}
              />
            </div>
            <div>
              <label htmlFor="task-assignee-select" className="mb-1 block text-[11px] font-medium text-muted-foreground">
                Assignee
              </label>
              <select
                id="task-assignee-select"
                value={assignedToId}
                onChange={(e) => setAssignedToId(e.target.value)}
                className={fieldClass}
              >
                <option value="">Unassigned</option>
                {assignees.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {error ? (
            <div
              className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200"
              role="alert"
            >
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          ) : null}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={onClose} disabled={submitting}>
              Cancel
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? "Creating..." : "Create Task"}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
