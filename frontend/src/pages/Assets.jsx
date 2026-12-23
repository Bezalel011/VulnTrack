import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Eye,
  Globe,
  Pencil,
  Plus,
  Power,
  Search,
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
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { useAuth } from "@/contexts/AuthContext";
import { extractApiError } from "@/services/api";
import {
  createAsset,
  deleteAsset,
  fetchAssets,
  updateAsset,
  updateAssetStatus,
} from "@/services/assetService";
import { formatTimestamp } from "@/utils/cn";

const selectClass =
  "h-9 rounded-lg border border-border bg-muted/60 px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";

const PAGE_SIZE = 10;

export function Assets() {
  const { isAdmin } = useAuth();

  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [actionMessage, setActionMessage] = useState("");

  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [environment, setEnvironment] = useState("ALL");
  const [assetType, setAssetType] = useState("ALL");
  const [criticality, setCriticality] = useState("ALL");
  const [authStatus, setAuthStatus] = useState("ALL");
  const [activeFilter, setActiveFilter] = useState("ALL");

  const [modalOpen, setModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState(null);

  const [deletingAsset, setDeletingAsset] = useState(null);
  const [deleteLoading, setDeleteLoading] = useState(false);
  const [deleteError, setDeleteError] = useState("");

  const loadAssets = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchAssets({
        search: search || undefined,
        environment,
        asset_type: assetType,
        criticality,
        authorization_status: authStatus,
        is_active: activeFilter === "ALL" ? undefined : activeFilter === "ACTIVE",
        page,
        page_size: PAGE_SIZE,
      });
      setItems(data.items || []);
      setTotal(data.total || 0);
    } catch (err) {
      setError(extractApiError(err, "Unable to load assets."));
    } finally {
      setLoading(false);
    }
  }, [search, environment, assetType, criticality, authStatus, activeFilter, page]);

  useEffect(() => {
    loadAssets();
  }, [loadAssets]);

  function handleSearchSubmit(event) {
    event.preventDefault();
    setPage(1);
    setSearch(searchInput.trim());
  }

  function handleResetFilters() {
    setSearchInput("");
    setSearch("");
    setEnvironment("ALL");
    setAssetType("ALL");
    setCriticality("ALL");
    setAuthStatus("ALL");
    setActiveFilter("ALL");
    setPage(1);
  }

  function openAddModal() {
    setEditingAsset(null);
    setModalOpen(true);
  }

  function openEditModal(asset) {
    setEditingAsset(asset);
    setModalOpen(true);
  }

  async function handleSaveAsset(payload) {
    if (editingAsset) {
      await updateAsset(editingAsset.id, payload);
      setActionMessage("Asset updated successfully.");
    } else {
      await createAsset(payload);
      setActionMessage(
        "Asset registered with status PENDING. Authorization by an administrator is required before scanning."
      );
      setPage(1);
    }
    await loadAssets();
  }

  async function handleToggleStatus(asset) {
    setError("");
    setActionMessage("");
    try {
      await updateAssetStatus(asset.id, !asset.is_active);
      setActionMessage(
        `Asset "${asset.name}" marked ${asset.is_active ? "Inactive" : "Active"}.`
      );
      await loadAssets();
    } catch (err) {
      setError(extractApiError(err, "Unable to update asset status."));
    }
  }

  async function handleConfirmDelete() {
    if (!deletingAsset) return;
    setDeleteLoading(true);
    setDeleteError("");
    try {
      await deleteAsset(deletingAsset.id);
      setActionMessage(`Asset "${deletingAsset.name}" deleted.`);
      setDeletingAsset(null);
      if (items.length === 1 && page > 1) {
        setPage((p) => p - 1);
      } else {
        await loadAssets();
      }
    } catch (err) {
      setDeleteError(extractApiError(err, "Unable to delete asset."));
    } finally {
      setDeleteLoading(false);
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const hasFilters =
    Boolean(search) ||
    environment !== "ALL" ||
    assetType !== "ALL" ||
    criticality !== "ALL" ||
    authStatus !== "ALL" ||
    activeFilter !== "ALL";

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">Assets</h2>
          <p className="mt-1 text-xs text-muted-foreground">
            {isAdmin
              ? "Manage all registered web applications, APIs, and target authorizations."
              : "Register and manage your web applications and APIs. Target scanning requires explicit authorization."}
          </p>
        </div>
        <Button onClick={openAddModal}>
          <Plus className="h-4 w-4" />
          Add Asset
        </Button>
      </div>

      {actionMessage ? (
        <div
          className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200"
          role="status"
        >
          <span>{actionMessage}</span>
          <button
            type="button"
            onClick={() => setActionMessage("")}
            className="text-[11px] underline opacity-80 hover:opacity-100"
          >
            Dismiss
          </button>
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

      {/* Search & Filters */}
      <Card>
        <CardContent className="p-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <form onSubmit={handleSearchSubmit} className="flex flex-1 gap-2">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <input
                  type="text"
                  placeholder="Search by name, URL, host, or description..."
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  aria-label="Search assets"
                  className="h-9 w-full rounded-lg border border-border bg-muted/60 pl-9 pr-3 text-xs text-foreground placeholder:text-muted-foreground/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60"
                />
              </div>
              <Button type="submit" variant="secondary" className="h-9">
                Search
              </Button>
            </form>

            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Filter by environment"
                className={selectClass}
                value={environment}
                onChange={(e) => {
                  setEnvironment(e.target.value);
                  setPage(1);
                }}
              >
                <option value="ALL">All Environments</option>
                <option value="DEVELOPMENT">Development</option>
                <option value="STAGING">Staging</option>
                <option value="PRODUCTION">Production</option>
              </select>

              <select
                aria-label="Filter by asset type"
                className={selectClass}
                value={assetType}
                onChange={(e) => {
                  setAssetType(e.target.value);
                  setPage(1);
                }}
              >
                <option value="ALL">All Types</option>
                <option value="WEB_APPLICATION">Web Application</option>
                <option value="API">API</option>
              </select>

              <select
                aria-label="Filter by criticality"
                className={selectClass}
                value={criticality}
                onChange={(e) => {
                  setCriticality(e.target.value);
                  setPage(1);
                }}
              >
                <option value="ALL">All Criticalities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>

              <select
                aria-label="Filter by authorization status"
                className={selectClass}
                value={authStatus}
                onChange={(e) => {
                  setAuthStatus(e.target.value);
                  setPage(1);
                }}
              >
                <option value="ALL">All Authorization</option>
                <option value="PENDING">Pending</option>
                <option value="AUTHORIZED">Authorized</option>
                <option value="REVOKED">Revoked</option>
              </select>

              <select
                aria-label="Filter by active status"
                className={selectClass}
                value={activeFilter}
                onChange={(e) => {
                  setActiveFilter(e.target.value);
                  setPage(1);
                }}
              >
                <option value="ALL">All Statuses</option>
                <option value="ACTIVE">Active</option>
                <option value="INACTIVE">Inactive</option>
              </select>

              {hasFilters ? (
                <Button variant="ghost" className="h-9 px-2.5" onClick={handleResetFilters}>
                  Reset
                </Button>
              ) : null}
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Asset Table */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between pb-3">
          <div>
            <CardTitle>Registered Assets</CardTitle>
            <CardDescription>
              {total} {total === 1 ? "asset" : "assets"} found
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="py-12 text-center text-xs text-muted-foreground">
              Loading assets...
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-14 text-center">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-border bg-muted/60 text-muted-foreground">
                <Globe className="h-5 w-5" />
              </div>
              <h3 className="mt-3 text-sm font-semibold text-foreground">
                {hasFilters ? "No matching assets" : "No assets registered yet"}
              </h3>
              <p className="mt-1 max-w-sm text-xs text-muted-foreground">
                {hasFilters
                  ? "Adjust your search or filters to find registered assets."
                  : "Register a web application or API to begin tracking target authorization."}
              </p>
              {!hasFilters ? (
                <Button className="mt-4" onClick={openAddModal}>
                  <Plus className="h-3.5 w-3.5" />
                  Add Your First Asset
                </Button>
              ) : null}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[11px] uppercase tracking-wider text-muted-foreground">
                    <th className="py-2.5 pr-4 font-semibold">Asset</th>
                    <th className="py-2.5 pr-4 font-semibold">Environment</th>
                    <th className="py-2.5 pr-4 font-semibold">Type</th>
                    <th className="py-2.5 pr-4 font-semibold">Criticality</th>
                    <th className="py-2.5 pr-4 font-semibold">Owner</th>
                    <th className="py-2.5 pr-4 font-semibold">Authorization</th>
                    <th className="py-2.5 pr-4 font-semibold">Status</th>
                    <th className="py-2.5 pr-4 font-semibold">Created</th>
                    <th className="py-2.5 text-right font-semibold">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {items.map((asset) => (
                    <tr key={asset.id} className="hover:bg-accent/30">
                      <td className="py-3 pr-4">
                        <Link
                          to={`/assets/${asset.id}`}
                          className="font-semibold text-foreground hover:text-primary hover:underline"
                        >
                          {asset.name}
                        </Link>
                        <div className="mt-0.5 max-w-[260px] truncate font-mono text-[11px] text-muted-foreground">
                          {asset.target_url}
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <EnvironmentBadge environment={asset.environment} />
                      </td>
                      <td className="py-3 pr-4">
                        <AssetTypeBadge assetType={asset.asset_type} />
                      </td>
                      <td className="py-3 pr-4">
                        <CriticalityBadge criticality={asset.criticality} />
                      </td>
                      <td className="py-3 pr-4">
                        <div className="text-foreground">{asset.owner?.name}</div>
                        <div className="font-mono text-[10px] text-muted-foreground">
                          {asset.owner?.email}
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <AuthorizationBadge status={asset.authorization_status} />
                      </td>
                      <td className="py-3 pr-4">
                        <ActiveStatusBadge isActive={asset.is_active} />
                      </td>
                      <td className="py-3 pr-4 font-mono text-[11px] text-muted-foreground">
                        {formatTimestamp(asset.created_at)}
                      </td>
                      <td className="py-3 text-right">
                        <div className="inline-flex items-center gap-1">
                          <Link
                            to={`/assets/${asset.id}`}
                            title="View details"
                            aria-label={`View ${asset.name}`}
                            className="rounded-lg p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
                          >
                            <Eye className="h-3.5 w-3.5" />
                          </Link>
                          <button
                            type="button"
                            title="Edit asset"
                            aria-label={`Edit ${asset.name}`}
                            onClick={() => openEditModal(asset)}
                            className="rounded-lg p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title={asset.is_active ? "Deactivate asset" : "Activate asset"}
                            aria-label={`${asset.is_active ? "Deactivate" : "Activate"} ${asset.name}`}
                            onClick={() => handleToggleStatus(asset)}
                            className="rounded-lg p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
                          >
                            <Power className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Delete asset"
                            aria-label={`Delete ${asset.name}`}
                            onClick={() => {
                              setDeleteError("");
                              setDeletingAsset(asset);
                            }}
                            className="rounded-lg p-1.5 text-muted-foreground hover:bg-rose-500/15 hover:text-rose-300"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Pagination */}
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

      <AssetFormModal
        open={modalOpen}
        initialAsset={editingAsset}
        onSubmit={handleSaveAsset}
        onClose={() => setModalOpen(false)}
      />

      <ConfirmDialog
        open={Boolean(deletingAsset)}
        title="Delete Asset"
        description={`Are you sure you want to permanently delete "${deletingAsset?.name}"? This action cannot be undone.`}
        confirmLabel="Delete Asset"
        loading={deleteLoading}
        error={deleteError}
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeletingAsset(null)}
      />
    </div>
  );
}
