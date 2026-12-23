import React, { useEffect, useState } from "react";
import { AlertCircle, AlertTriangle, Radar, ShieldCheck, X } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { extractApiError } from "@/services/api";
import { fetchAssets } from "@/services/assetService";

const selectClass =
  "flex h-10 w-full rounded-lg border border-border bg-muted/60 px-3 py-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";

export function StartScanModal({ open, preselectedAsset = null, onSubmit, onClose }) {
  const [assets, setAssets] = useState([]);
  const [loadingAssets, setLoadingAssets] = useState(false);
  const [assetId, setAssetId] = useState("");
  const [scanType, setScanType] = useState("PASSIVE");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setError("");
    setScanType("PASSIVE");

    if (preselectedAsset) {
      setAssets([preselectedAsset]);
      setAssetId(preselectedAsset.id);
      return;
    }

    let active = true;
    setLoadingAssets(true);
    fetchAssets({ page: 1, page_size: 100 })
      .then((data) => {
        if (!active) return;
        const list = data.items || [];
        setAssets(list);
        const firstEligible = list.find(
          (a) => a.is_active && a.authorization_status === "AUTHORIZED" && a.allowlisted
        );
        setAssetId(firstEligible?.id || list[0]?.id || "");
      })
      .catch((err) => {
        if (active) setError(extractApiError(err, "Unable to load assets."));
      })
      .finally(() => {
        if (active) setLoadingAssets(false);
      });

    return () => {
      active = false;
    };
  }, [open, preselectedAsset]);

  if (!open) return null;

  const selectedAsset = assets.find((a) => a.id === assetId);
  const isEligible =
    selectedAsset &&
    selectedAsset.is_active &&
    selectedAsset.authorization_status === "AUTHORIZED" &&
    selectedAsset.allowlisted;

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    if (!assetId) {
      setError("Please select a target asset.");
      return;
    }
    if (!isEligible) {
      setError(
        "Selected asset must be Active, AUTHORIZED by an administrator, and listed in ALLOW_SCAN_TARGETS."
      );
      return;
    }

    setSubmitting(true);
    try {
      await onSubmit({ asset_id: assetId, scan_type: scanType });
      onClose();
    } catch (err) {
      setError(extractApiError(err, "Unable to queue vulnerability scan."));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="start-scan-modal-title"
    >
      <div className="w-full max-w-lg rounded-xl border border-border bg-card p-6 shadow-2xl shadow-black/50">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-primary">
              <Radar className="h-4 w-4" />
            </div>
            <div>
              <h3 id="start-scan-modal-title" className="text-base font-semibold text-foreground">
                Start Automated Scan
              </h3>
              <p className="text-xs text-muted-foreground">
                Runs asynchronously via Celery, Redis, and OWASP ZAP.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            aria-label="Close modal"
            className="rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          {error ? (
            <div
              className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200"
              role="alert"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          ) : null}

          <div className="space-y-1.5">
            <label htmlFor="scan-asset" className="block text-xs font-medium text-foreground">
              Target Asset
            </label>
            {loadingAssets ? (
              <p className="text-xs text-muted-foreground">Loading registered assets...</p>
            ) : (
              <select
                id="scan-asset"
                className={selectClass}
                value={assetId}
                disabled={Boolean(preselectedAsset)}
                onChange={(e) => setAssetId(e.target.value)}
              >
                {assets.length === 0 ? (
                  <option value="">No assets registered</option>
                ) : (
                  assets.map((asset) => {
                    const eligible =
                      asset.is_active &&
                      asset.authorization_status === "AUTHORIZED" &&
                      asset.allowlisted;
                    return (
                      <option key={asset.id} value={asset.id}>
                        {asset.name} ({asset.target_url}) — {eligible ? "Ready" : asset.authorization_status}
                      </option>
                    );
                  })
                )}
              </select>
            )}
          </div>

          {selectedAsset ? (
            <div
              className={`flex items-start gap-2 rounded-lg border p-3 text-[11px] ${
                isEligible
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-100"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-100"
              }`}
            >
              {isEligible ? (
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              ) : (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              )}
              <span>
                {isEligible
                  ? `Asset is Active, AUTHORIZED, and in ALLOW_SCAN_TARGETS. Scan scope is locked to ${selectedAsset.target_url}.`
                  : !selectedAsset.is_active
                    ? "This asset is inactive. Activate it before scanning."
                    : selectedAsset.authorization_status !== "AUTHORIZED"
                      ? `Authorization status is ${selectedAsset.authorization_status}. Admin approval is required before scanning.`
                      : "This target is not listed in ALLOW_SCAN_TARGETS and cannot be scanned."}
              </span>
            </div>
          ) : null}

          <div className="space-y-1.5">
            <span className="block text-xs font-medium text-foreground">Scan Type</span>
            <div className="grid gap-2.5 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setScanType("PASSIVE")}
                className={`rounded-lg border p-3 text-left transition-colors ${
                  scanType === "PASSIVE"
                    ? "border-cyan-500/60 bg-cyan-500/10 text-foreground"
                    : "border-border bg-muted/40 text-muted-foreground hover:bg-accent/60"
                }`}
              >
                <div className="text-xs font-semibold">Passive Scan</div>
                <p className="mt-1 text-[11px] opacity-85">
                  Safe observation via bounded crawl &amp; passive response inspection.
                </p>
              </button>
              <button
                type="button"
                onClick={() => setScanType("ACTIVE")}
                className={`rounded-lg border p-3 text-left transition-colors ${
                  scanType === "ACTIVE"
                    ? "border-amber-500/60 bg-amber-500/10 text-foreground"
                    : "border-border bg-muted/40 text-muted-foreground hover:bg-accent/60"
                }`}
              >
                <div className="text-xs font-semibold">Controlled Active Scan</div>
                <p className="mt-1 text-[11px] opacity-85">
                  Rate-limited probing strictly restricted to allowlisted lab targets.
                </p>
              </button>
            </div>
          </div>

          {scanType === "ACTIVE" ? (
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-[11px] text-amber-100">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <span>
                Active scans send intrusive probes with strict rate, depth, and timeout limits.
                Only run against approved isolated labs (e.g., OWASP Juice Shop or WebGoat).
              </span>
            </div>
          ) : null}

          <div className="flex justify-end gap-2.5 border-t border-border pt-4">
            <Button type="button" variant="secondary" onClick={onClose} disabled={submitting}>
              Cancel
            </Button>
            <Button type="submit" disabled={submitting || !isEligible}>
              <Radar className="h-3.5 w-3.5" />
              {submitting ? "Queueing..." : "Queue Scan"}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
