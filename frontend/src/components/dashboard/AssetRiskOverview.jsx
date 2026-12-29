import React from "react";
import { Link } from "react-router-dom";
import { RiskPriorityIndicator } from "@/components/vulnerabilities/RiskPriorityIndicator";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";

export function AssetRiskOverview({ assets = [], loading = false, error = "" }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Asset-Wise Risk Overview</CardTitle>
        <CardDescription>
          Aggregated SQL vulnerability counts and highest existing Phase 5 internal risk priority
          per asset (0–100, NOT an official CVSS score).
        </CardDescription>
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="space-y-2.5">
            {[0, 1, 2].map((idx) => (
              <div key={idx} className="h-12 animate-pulse rounded-lg bg-muted/50" />
            ))}
          </div>
        ) : error ? (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200">
            {error}
          </div>
        ) : assets.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border py-10 text-center text-xs text-muted-foreground">
            No registered assets available for risk overview.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="pb-2.5 pr-4 font-medium">Asset</th>
                  <th className="pb-2.5 pr-3 text-right font-medium">Total</th>
                  <th className="pb-2.5 pr-3 text-right font-medium text-rose-300">Crit</th>
                  <th className="pb-2.5 pr-3 text-right font-medium text-orange-300">High</th>
                  <th className="pb-2.5 pr-3 text-right font-medium text-amber-300">Med</th>
                  <th className="pb-2.5 pr-3 text-right font-medium text-sky-300">Low</th>
                  <th className="pb-2.5 pr-4 font-medium">Highest Priority</th>
                  <th className="pb-2.5 text-right font-medium">Overall Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {assets.map((row) => (
                  <tr key={row.asset_id} className="hover:bg-accent/40">
                    <td className="py-3 pr-4">
                      <Link
                        to={`/assets/${row.asset_id}`}
                        className="font-semibold text-primary hover:underline"
                      >
                        {row.asset_name}
                      </Link>
                      <div className="max-w-[260px] truncate font-mono text-[10px] text-muted-foreground">
                        {row.target_url}
                      </div>
                    </td>
                    <td className="py-3 pr-3 text-right font-mono font-semibold text-foreground">
                      <Link
                        to={`/vulnerabilities?asset_id=${row.asset_id}`}
                        className="hover:text-primary hover:underline"
                      >
                        {row.total_vulnerabilities}
                      </Link>
                    </td>
                    <td className="py-3 pr-3 text-right font-mono text-rose-300">
                      {row.critical_count}
                    </td>
                    <td className="py-3 pr-3 text-right font-mono text-orange-300">
                      {row.high_count}
                    </td>
                    <td className="py-3 pr-3 text-right font-mono text-amber-300">
                      {row.medium_count}
                    </td>
                    <td className="py-3 pr-3 text-right font-mono text-sky-300">
                      {row.low_count}
                    </td>
                    <td className="py-3 pr-4">
                      <RiskPriorityIndicator
                        compact
                        priority={row.highest_priority}
                        score={row.highest_priority_score}
                      />
                    </td>
                    <td className="py-3 text-right">
                      <span className="rounded-full border border-border bg-muted/60 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-foreground">
                        {row.overall_risk}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
