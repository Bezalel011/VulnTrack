import React, { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Pencil,
  Power,
  Radar,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from "lucide-react";
import {
  ActiveStatusBadge,
  AssetTypeBadge,
  AuthorizationBadge,
  CriticalityBadge,
  EnvironmentBadge,
} from "@/components/assets/AssetBadges";
import { AssetFormModal } from "@/components/assets/AssetFormModal";
import { ConfirmDialog } from "@/components/assets/ConfirmDialog";
import { ScanProgressBar, ScanStatusBadge, ScanTypeBadge } from "@/components/scans/ScanBadges";
import { StartScanModal } from "@/components/scans/StartScanModal";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { useAuth } from "@/contexts/AuthContext";
import { extractApiError } from "@/services/api";
import {
  deleteAsset,
  fetchAssetById,
  updateAsset,
  updateAssetAuthorization,
  updateAssetStatus,
} from "@/services/assetService";
import { fetchScans, startScan } from "@/services/scanService";
import { formatTimestamp } from "@/utils/cn";

export function AssetDetails() {
  const { assetId } = useParams();
  const navigate = useNavigate();
  const { isAdmin } = useAuth();

  const [asset, setAsset] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusMessage, setStatusMessage] = useState("");

  const [editOpen, setEditOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleteLoading, setDeleteLoading] = useState(false);
  const [deleteError, setDeleteError] = useState("");

  const [authNotes, setAuthNotes] = useState("");
  const [authUpdating, setAuthUpdating] = useState(false);
  const [authError, setAuthError] = useState("");

  const [scanModalOpen, setScanModalOpen] = useState(false);
  const [scans, setScans] = useState([]);
  const [scansLoading, setScansLoading] = useState(false);

  const loadScans = useCallback(async () => {
    setScansLoading(true);
    try {
      const data = await fetchScans({ asset_id: assetId, page: 1, page_size: 10 });
      setScans(data.items || []);
    } catch {
      setScans([]);
    } finally {
      setScansLoading(false);
    }
  }, [assetId]);

  const loadAsset = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchAssetById(assetId);
      setAsset(data);
      setAuthNotes(data.authorization_notes || "");
    } catch (err) {
      setError(extractApiError(err, "Unable to load asset details."));
    } finally {
      setLoading(false);
    }
  }, [assetId]);

  useEffect(() => {
    loadAsset();
    loadScans();
  }, [loadAsset, loadScans]);

  async function handleStartScan(payload) {
    const created = await startScan(payload);
    navigate(`/scans/${created.id}`);
  }

  async function handleUpdate(payload) {
    const updated = await updateAsset(assetId, payload);
    setAsset(updated);
    setAuthNotes(updated.authorization_notes || "");
    setStatusMessage("Asset updated successfully.");
  }

  async function handleToggleActive() {
    if (!asset) return;
    setError("");
    try {
      const updated = await updateAssetStatus(asset.id, !asset.is_active);
      setAsset(updated);
      setStatusMessage(`Asset marked ${updated.is_active ? "Active" : "Inactive"}.`);
    } catch (err) {
      setError(extractApiError(err, "Unable to update asset status."));
    }
  }

  async function handleDelete() {
    if (!asset) return;
    setDeleteLoading(true);
    setDeleteError("");
    try {
      await deleteAsset(asset.id);
      navigate("/assets", { replace: true });
    } catch (err) {
      setDeleteError(extractApiError(err, "Unable to delete asset."));
    } finally {
      setDeleteLoading(false);
    }
  }

  async function handleAuthorizationChange(newStatus) {
    if (!asset) return;
    setAuthUpdating(true);
    setAuthError("");
    setStatusMessage("");
    try {
      const updated = await updateAssetAuthorization(asset.id, {
        authorization_status: newStatus,
        authorization_notes: authNotes.trim() || null,
      });
      setAsset(updated);
      setAuthNotes(updated.authorization_notes || "");
      setStatusMessage(`Target authorization updated to ${updated.authorization_status}.`);
    } catch (err) {
      setAuthError(extractApiError(err, "Unable to update authorization status."));
    } finally {
      setAuthUpdating(false);
    }
  }

  if (loading) {
    return <div className="py-16 text-center text-xs text-muted-foreground">Loading asset...</div>;
  }

  if (error && !asset) {
    return (
      <div className="mx-auto max-w-3xl space-y-4">
        <Link
          to="/assets"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Assets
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

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <Link
            to="/assets"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Assets
          </Link>
          <h2 className="mt-2 text-xl font-bold tracking-tight text-foreground">{asset.name}</h2>
          <p className="mt-1 font-mono text-xs text-muted-foreground">{asset.target_url}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            disabled={
              !asset.is_active ||
              asset.authorization_status !== "AUTHORIZED" ||
              !asset.allowlisted
            }
            title={
              !asset.is_active
                ? "Activate this asset before scanning."
                : asset.authorization_status !== "AUTHORIZED"
                  ? "Asset must be AUTHORIZED by an administrator before scanning."
                  : !asset.allowlisted
                    ? "Target must be explicitly listed in ALLOW_SCAN_TARGETS."
                    : "Start an OWASP ZAP scan"
            }
            onClick={() => setScanModalOpen(true)}
          >
            <Radar className="h-3.5 w-3.5" />
            Start Scan
          </Button>
          <Button variant="secondary" onClick={() => setEditOpen(true)}>
            <Pencil className="h-3.5 w-3.5" />
            Edit
          </Button>
          <Button variant="secondary" onClick={handleToggleActive}>
            <Power className="h-3.5 w-3.5" />
            {asset.is_active ? "Deactivate" : "Activate"}
          </Button>
          <Button
            variant="ghost"
            className="text-rose-300 hover:bg-rose-500/15 hover:text-rose-200"
            onClick={() => {
              setDeleteError("");
              setDeleteOpen(true);
            }}
          >
            <Trash2 className="h-3.5 w-3.5" />
            Delete
          </Button>
        </div>
      </div>

      {statusMessage ? (
        <div
          className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3.5 text-xs text-emerald-200"
          role="status"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{statusMessage}</span>
        </div>
      ) : null}

      {error ? (
        <div
          className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-200"
          role="alert"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-2">
        {/* Asset Metadata */}
        <Card>
          <CardHeader>
            <CardTitle>Asset Information</CardTitle>
            <CardDescription>Registered application metadata and ownership.</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="space-y-3 text-xs">
              <div className="flex items-center justify-between gap-4">
                <dt className="text-muted-foreground">Normalized Host</dt>
                <dd className="font-mono text-foreground">{asset.normalized_host}</dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-muted-foreground">Environment</dt>
                <dd>
                  <EnvironmentBadge environment={asset.environment} />
                </dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-muted-foreground">Asset Type</dt>
                <dd>
                  <AssetTypeBadge assetType={asset.asset_type} />
                </dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-muted-foreground">Criticality</dt>
                <dd>
                  <CriticalityBadge criticality={asset.criticality} />
                </dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-muted-foreground">Active Status</dt>
                <dd>
                  <ActiveStatusBadge isActive={asset.is_active} />
                </dd>
              </div>
              <div className="flex items-start justify-between gap-4 border-t border-border/70 pt-3">
                <dt className="text-muted-foreground">Owner</dt>
                <dd className="text-right">
                  <div className="font-medium text-foreground">{asset.owner?.name}</div>
                  <div className="font-mono text-[11px] text-muted-foreground">
                    {asset.owner?.email}
                  </div>
                </dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-muted-foreground">Created</dt>
                <dd className="font-mono text-[11px] text-foreground">
                  {formatTimestamp(asset.created_at)}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-muted-foreground">Last Updated</dt>
                <dd className="font-mono text-[11px] text-foreground">
                  {formatTimestamp(asset.updated_at)}
                </dd>
              </div>
              {asset.description ? (
                <div className="border-t border-border/70 pt-3">
                  <dt className="mb-1 text-muted-foreground">Description</dt>
                  <dd className="whitespace-pre-wrap text-foreground">{asset.description}</dd>
                </div>
              ) : null}
            </dl>
          </CardContent>
        </Card>

        {/* Target Authorization Panel */}
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle>Target Authorization</CardTitle>
              <AuthorizationBadge status={asset.authorization_status} />
            </div>
            <CardDescription>
              Authorization is intentionally separate from asset registration.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            <div className="space-y-2 rounded-lg border border-border/80 bg-muted/40 p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Allowlist Match</span>
                <Badge variant={asset.allowlisted ? "success" : "warning"}>
                  {asset.allowlisted ? "In ALLOW_SCAN_TARGETS" : "Not Allowlisted"}
                </Badge>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Reviewed By</span>
                <span className="text-foreground">
                  {asset.authorized_by ? `${asset.authorized_by.name}` : "Not reviewed yet"}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Reviewed At</span>
                <span className="font-mono text-[11px] text-foreground">
                  {formatTimestamp(asset.authorized_at)}
                </span>
              </div>
              {asset.authorization_notes ? (
                <div className="border-t border-border/60 pt-2">
                  <span className="text-muted-foreground">Notes: </span>
                  <span className="text-foreground">{asset.authorization_notes}</span>
                </div>
              ) : null}
            </div>

            {isAdmin ? (
              <div className="space-y-3 border-t border-border/70 pt-3">
                <label
                  htmlFor="auth-notes"
                  className="block text-[11px] font-semibold uppercase tracking-wider text-muted-foreground"
                >
                  Admin Authorization Decision
                </label>
                {authError ? (
                  <div
                    className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200"
                    role="alert"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    <span>{authError}</span>
                  </div>
                ) : null}
                <textarea
                  id="auth-notes"
                  rows={2}
                  maxLength={1000}
                  placeholder="Optional scope or approval notes..."
                  value={authNotes}
                  onChange={(e) => setAuthNotes(e.target.value)}
                  className="w-full rounded-lg border border-border bg-muted/60 px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60"
                />
                <div className="flex flex-wrap gap-2">
                  <Button
                    disabled={authUpdating}
                    onClick={() => handleAuthorizationChange("AUTHORIZED")}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Authorize Target
                  </Button>
                  <Button
                    variant="secondary"
                    disabled={authUpdating}
                    onClick={() => handleAuthorizationChange("REVOKED")}
                  >
                    <ShieldOff className="h-3.5 w-3.5" />
                    Revoke
                  </Button>
                  <Button
                    variant="ghost"
                    disabled={authUpdating}
                    onClick={() => handleAuthorizationChange("PENDING")}
                  >
                    Reset to Pending
                  </Button>
                </div>
              </div>
            ) : (
              <p className="text-[11px] text-muted-foreground">
                Only an administrator can approve or revoke target scan authorization. Even when
                registered by you, targets cannot be scanned until approved and present in{" "}
                <code className="font-mono text-foreground">ALLOW_SCAN_TARGETS</code>.
              </p>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Scan History */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Radar className="h-4 w-4 text-primary" />
              <CardTitle>Scan History</CardTitle>
            </div>
            <CardDescription>
              Automated OWASP ZAP scan jobs linked to this asset.
            </CardDescription>
          </div>
          {scans.length > 0 ? (
            <Link to="/scans" className="text-xs font-medium text-primary hover:underline">
              View All Scans
            </Link>
          ) : null}
        </CardHeader>
        <CardContent>
          {scansLoading ? (
            <p className="py-6 text-center text-xs text-muted-foreground">Loading scan history...</p>
          ) : scans.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-10 text-center">
              <p className="text-xs font-medium text-foreground">No scans recorded yet</p>
              <p className="mt-1 max-w-md text-[11px] text-muted-foreground">
                {asset.is_active &&
                asset.authorization_status === "AUTHORIZED" &&
                asset.allowlisted
                  ? "This asset is authorized and ready. Click Start Scan above to queue an OWASP ZAP scan."
                  : "Activate this asset, obtain ADMIN authorization, and ensure it is in ALLOW_SCAN_TARGETS to start scanning."}
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[11px] uppercase tracking-wider text-muted-foreground">
                    <th className="py-2 pr-4 font-semibold">Scan ID</th>
                    <th className="py-2 pr-4 font-semibold">Type</th>
                    <th className="py-2 pr-4 font-semibold">Status</th>
                    <th className="py-2 pr-4 font-semibold">Progress</th>
                    <th className="py-2 pr-4 font-semibold">Alerts</th>
                    <th className="py-2 font-semibold">Started</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {scans.map((s) => (
                    <tr key={s.id}>
                      <td className="py-2.5 pr-4 font-mono text-[11px]">
                        <Link to={`/scans/${s.id}`} className="text-primary hover:underline">
                          {s.id.slice(0, 8)}
                        </Link>
                      </td>
                      <td className="py-2.5 pr-4">
                        <ScanTypeBadge scanType={s.scan_type} />
                      </td>
                      <td className="py-2.5 pr-4">
                        <ScanStatusBadge status={s.status} />
                      </td>
                      <td className="py-2.5 pr-4">
                        <ScanProgressBar progress={s.progress} status={s.status} />
                      </td>
                      <td className="py-2.5 pr-4 font-mono">{s.alerts_count}</td>
                      <td className="py-2.5 font-mono text-[11px] text-muted-foreground">
                        {formatTimestamp(s.started_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <StartScanModal
        open={scanModalOpen}
        preselectedAsset={asset}
        onSubmit={handleStartScan}
        onClose={() => setScanModalOpen(false)}
      />

      <AssetFormModal
        open={editOpen}
        initialAsset={asset}
        onSubmit={handleUpdate}
        onClose={() => setEditOpen(false)}
      />

      <ConfirmDialog
        open={deleteOpen}
        title="Delete Asset"
        description={`Are you sure you want to permanently delete "${asset.name}"?`}
        confirmLabel="Delete Asset"
        loading={deleteLoading}
        error={deleteError}
        onConfirm={handleDelete}
        onCancel={() => setDeleteOpen(false)}
      />
    </div>
  );
}
