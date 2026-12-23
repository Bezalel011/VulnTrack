import React, { useEffect, useState } from "react";
import { AlertCircle, Info, X } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { extractApiError } from "@/services/api";

const INITIAL_FORM = {
  name: "",
  target_url: "",
  description: "",
  environment: "DEVELOPMENT",
  asset_type: "WEB_APPLICATION",
  criticality: "MEDIUM",
};

const selectClass =
  "flex h-10 w-full rounded-lg border border-border bg-muted/60 px-3 py-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";

export function AssetFormModal({ open, initialAsset = null, onSubmit, onClose }) {
  const isEdit = Boolean(initialAsset);
  const [form, setForm] = useState(INITIAL_FORM);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setError("");
    if (initialAsset) {
      setForm({
        name: initialAsset.name || "",
        target_url: initialAsset.target_url || "",
        description: initialAsset.description || "",
        environment: initialAsset.environment || "DEVELOPMENT",
        asset_type: initialAsset.asset_type || "WEB_APPLICATION",
        criticality: initialAsset.criticality || "MEDIUM",
      });
    } else {
      setForm(INITIAL_FORM);
    }
  }, [open, initialAsset]);

  if (!open) return null;

  function updateField(key, value) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");

    if (form.name.trim().length < 2) {
      setError("Asset name must be at least 2 characters long.");
      return;
    }

    const url = form.target_url.trim();
    if (!url || !/^https?:\/\//i.test(url)) {
      setError("Target URL must start with http:// or https://.");
      return;
    }

    setSubmitting(true);
    try {
      await onSubmit({
        name: form.name.trim(),
        target_url: url,
        description: form.description.trim() || null,
        environment: form.environment,
        asset_type: form.asset_type,
        criticality: form.criticality,
      });
      onClose();
    } catch (err) {
      setError(extractApiError(err, "Unable to save asset. Please verify the inputs."));
    } finally {
      setSubmitting(false);
    }
  }

  const urlChangedWhileAuthorized =
    isEdit &&
    initialAsset?.authorization_status === "AUTHORIZED" &&
    form.target_url.trim() !== initialAsset.target_url;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="asset-modal-title"
    >
      <div className="w-full max-w-lg rounded-xl border border-border bg-card p-6 shadow-2xl shadow-black/50">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h3 id="asset-modal-title" className="text-base font-semibold text-foreground">
              {isEdit ? "Edit Asset" : "Register New Asset"}
            </h3>
            <p className="mt-1 text-xs text-muted-foreground">
              {isEdit
                ? "Update asset metadata and target URL."
                : "Register an application or API to track its authorization state."}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            aria-label="Close modal"
            className="rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground disabled:opacity-50"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
          <div className="flex items-start gap-2.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3 text-[11px] text-cyan-100">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" />
            <span>
              {urlChangedWhileAuthorized
                ? "Changing the target URL will immediately reset authorization status to PENDING until re-approved by an administrator."
                : "Registering an asset sets its authorization status to PENDING. It does NOT grant scanning permission. Only explicitly allowlisted targets approved by an ADMIN can be authorized."}
            </span>
          </div>

          {error ? (
            <div
              className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200"
              role="alert"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          ) : null}

          <Input
            id="asset-name"
            label="Asset Name"
            placeholder="OWASP Juice Shop Lab"
            value={form.name}
            onChange={(e) => updateField("name", e.target.value)}
            required
          />

          <Input
            id="asset-target-url"
            label="Target URL"
            placeholder="https://app.example.com or http://localhost:3000 (if allowlisted)"
            value={form.target_url}
            onChange={(e) => updateField("target_url", e.target.value)}
            helperText="HTTP/HTTPS only. Private, loopback, and cloud metadata targets are blocked unless explicitly allowlisted."
            required
          />

          <div className="space-y-1.5">
            <label htmlFor="asset-description" className="block text-xs font-medium text-foreground">
              Description (Optional)
            </label>
            <textarea
              id="asset-description"
              rows={3}
              maxLength={2000}
              placeholder="Purpose, scope notes, or system owner details..."
              value={form.description}
              onChange={(e) => updateField("description", e.target.value)}
              className="w-full rounded-lg border border-border bg-muted/60 px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60"
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <label htmlFor="asset-environment" className="block text-xs font-medium text-foreground">
                Environment
              </label>
              <select
                id="asset-environment"
                className={selectClass}
                value={form.environment}
                onChange={(e) => updateField("environment", e.target.value)}
              >
                <option value="DEVELOPMENT">Development</option>
                <option value="STAGING">Staging</option>
                <option value="PRODUCTION">Production</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="asset-type" className="block text-xs font-medium text-foreground">
                Asset Type
              </label>
              <select
                id="asset-type"
                className={selectClass}
                value={form.asset_type}
                onChange={(e) => updateField("asset_type", e.target.value)}
              >
                <option value="WEB_APPLICATION">Web Application</option>
                <option value="API">API</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="asset-criticality" className="block text-xs font-medium text-foreground">
                Criticality
              </label>
              <select
                id="asset-criticality"
                className={selectClass}
                value={form.criticality}
                onChange={(e) => updateField("criticality", e.target.value)}
              >
                <option value="LOW">Low</option>
                <option value="MEDIUM">Medium</option>
                <option value="HIGH">High</option>
                <option value="CRITICAL">Critical</option>
              </select>
            </div>
          </div>

          <div className="flex justify-end gap-2.5 border-t border-border pt-4">
            <Button type="button" variant="secondary" onClick={onClose} disabled={submitting}>
              Cancel
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? "Saving..." : isEdit ? "Save Changes" : "Register Asset"}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
