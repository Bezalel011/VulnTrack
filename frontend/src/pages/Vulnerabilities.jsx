import React, { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  Bug,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
} from "lucide-react";
import { VulnerabilityFilters } from "@/components/vulnerabilities/VulnerabilityFilters";
import { VulnerabilitySearch } from "@/components/vulnerabilities/VulnerabilitySearch";
import { VulnerabilityTable } from "@/components/vulnerabilities/VulnerabilityTable";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { extractApiError } from "@/services/api";
import { fetchAssets } from "@/services/assetService";
import { fetchVulnerabilities } from "@/services/vulnerabilityService";

const PAGE_SIZE = 15;

export function Vulnerabilities() {
  const [searchParams, setSearchParams] = useSearchParams();

  // Derive active search, filters, and page directly from URL searchParams
  // so sidebar navigation, back/forward, and dashboard deep-links stay in sync.
  const search = searchParams.get("search") || "";
  const page = Math.max(1, Number(searchParams.get("page")) || 1);
  const filters = useMemo(
    () => ({
      severity: searchParams.get("severity") || "ALL",
      category: searchParams.get("category") || "ALL",
      asset_id: searchParams.get("asset_id") || "ALL",
      scan_id: searchParams.get("scan_id") || "",
      confidence: searchParams.get("confidence") || "ALL",
      verification_status: searchParams.get("verification_status") || "ALL",
      priority: searchParams.get("priority") || "ALL",
    }),
    [searchParams]
  );

  const [searchInput, setSearchInput] = useState(search);
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [assets, setAssets] = useState([]);

  useEffect(() => {
    setSearchInput(search);
  }, [search]);

  useEffect(() => {
    let active = true;
    fetchAssets({ page: 1, page_size: 100 })
      .then((data) => {
        if (active) setAssets(data.items || []);
      })
      .catch(() => {
        // Non-blocking: asset dropdown remains empty if unavailable
      });
    return () => {
      active = false;
    };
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

  const loadVulnerabilities = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchVulnerabilities({
        search: search || undefined,
        severity: filters.severity,
        category: filters.category,
        asset_id: filters.asset_id,
        scan_id: filters.scan_id || undefined,
        confidence: filters.confidence,
        verification_status: filters.verification_status,
        priority: filters.priority,
        page,
        page_size: PAGE_SIZE,
      });
      setItems(data.items || []);
      setTotal(data.total || 0);
    } catch (err) {
      setError(extractApiError(err, "Unable to load vulnerabilities."));
    } finally {
      setLoading(false);
    }
  }, [search, filters, page]);

  useEffect(() => {
    loadVulnerabilities();
  }, [loadVulnerabilities]);

  function handleFilterChange(key, value) {
    updateParams({ [key]: value, page: 1 });
  }

  function handleSearchSubmit(event) {
    event.preventDefault();
    updateParams({ search: searchInput.trim(), page: 1 });
  }

  function handleClearSearch() {
    setSearchInput("");
    updateParams({ search: "", page: 1 });
  }

  function handleResetFilters() {
    setSearchInput("");
    setSearchParams(new URLSearchParams(), { replace: true });
  }

  const hasActiveFilters = Boolean(
    search ||
      filters.scan_id ||
      Object.entries(filters).some(([key, val]) => key !== "scan_id" && val !== "ALL")
  );
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const isOutOfRangePage = total > 0 && page > totalPages;
  const startIdx = total === 0 || isOutOfRangePage ? 0 : (page - 1) * PAGE_SIZE + 1;
  const endIdx = isOutOfRangePage ? 0 : Math.min(total, page * PAGE_SIZE);

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-foreground">Vulnerabilities</h2>
          <p className="text-xs text-muted-foreground">
            Deduplicated findings normalized from OWASP ZAP alerts with explainable risk ranking
            and verification tracking.
          </p>
        </div>
        <Button variant="secondary" onClick={loadVulnerabilities} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>

      <Card>
        <CardHeader className="space-y-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <CardTitle>Vulnerability Inventory</CardTitle>
              <CardDescription>
                {loading
                  ? "Loading deduplicated findings..."
                  : `${total} total finding${total === 1 ? "" : "s"}${
                      filters.scan_id ? ` in scan ${filters.scan_id.slice(0, 8)}` : ""
                    }`}
              </CardDescription>
            </div>
            <div className="w-full lg:max-w-md">
              <VulnerabilitySearch
                value={searchInput}
                onChange={setSearchInput}
                onSubmit={handleSearchSubmit}
                onClear={handleClearSearch}
              />
            </div>
          </div>

          <VulnerabilityFilters
            filters={filters}
            assets={assets}
            hasActiveFilters={hasActiveFilters}
            onChange={handleFilterChange}
            onReset={handleResetFilters}
          />
        </CardHeader>

        <CardContent className="space-y-4">
          {error ? (
            <div
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200"
              role="alert"
            >
              <span className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
                {error}
              </span>
              <Button variant="secondary" onClick={loadVulnerabilities} className="h-8 px-3">
                Retry
              </Button>
            </div>
          ) : loading ? (
            <div className="space-y-2.5" aria-label="Loading vulnerabilities">
              {[0, 1, 2, 3, 4].map((idx) => (
                <div key={idx} className="h-12 animate-pulse rounded-lg bg-muted/50" />
              ))}
            </div>
          ) : isOutOfRangePage ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-14 text-center">
              <Bug className="mb-2 h-8 w-8 text-muted-foreground/60" />
              <p className="text-sm font-semibold text-foreground">
                Page {page} is out of range
              </p>
              <p className="mt-1 max-w-md text-xs text-muted-foreground">
                There are only {totalPages} page{totalPages === 1 ? "" : "s"} ({total} total
                findings).
              </p>
              <Button
                variant="secondary"
                onClick={() => updateParams({ page: 1 })}
                className="mt-4"
              >
                Return to Page 1
              </Button>
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-14 text-center">
              <Bug className="mb-2 h-8 w-8 text-muted-foreground/60" />
              <p className="text-sm font-semibold text-foreground">
                {hasActiveFilters
                  ? "No vulnerabilities match your current search or filters"
                  : "No vulnerabilities recorded yet"}
              </p>
              <p className="mt-1 max-w-md text-xs text-muted-foreground">
                {hasActiveFilters
                  ? "Try clearing or relaxing one or more filters to view other findings."
                  : "Run an authorized OWASP ZAP scan to populate the vulnerability inventory."}
              </p>
              {hasActiveFilters ? (
                <Button variant="secondary" onClick={handleResetFilters} className="mt-4">
                  Clear Filters
                </Button>
              ) : null}
            </div>
          ) : (
            <VulnerabilityTable items={items} />
          )}

          {/* Server-side Pagination */}
          {!error && total > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4 text-xs text-muted-foreground">
              <span>
                {isOutOfRangePage ? (
                  <>
                    Showing <span className="font-mono text-foreground">0</span> of{" "}
                    <span className="font-mono text-foreground">{total}</span> (page size{" "}
                    {PAGE_SIZE})
                  </>
                ) : (
                  <>
                    Showing <span className="font-mono text-foreground">{startIdx}</span>–
                    <span className="font-mono text-foreground">{endIdx}</span> of{" "}
                    <span className="font-mono text-foreground">{total}</span> (page size{" "}
                    {PAGE_SIZE})
                  </>
                )}
              </span>
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  className="h-8 px-2.5 text-[11px]"
                  disabled={page <= 1 || loading}
                  onClick={() => updateParams({ page: Math.max(1, page - 1) })}
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  Previous
                </Button>
                <span className="font-mono text-[11px] text-foreground">
                  Page {page} / {totalPages}
                </span>
                <Button
                  variant="secondary"
                  className="h-8 px-2.5 text-[11px]"
                  disabled={page >= totalPages || loading}
                  onClick={() => updateParams({ page: Math.min(totalPages, page + 1) })}
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
