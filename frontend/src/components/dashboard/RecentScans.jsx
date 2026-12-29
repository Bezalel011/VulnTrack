import React from "react";
import { Link } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import { ScanStatusBadge, ScanTypeBadge } from "@/components/scans/ScanBadges";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { formatTimestamp } from "@/utils/cn";

export function RecentScans({ scans = [], loading = false, error = "" }) {
  return (
    <Card className="h-full">
      <CardHeader className="flex flex-row items-center justify-between gap-2 space-y-0">
        <div>
          <CardTitle>Recent Scans</CardTitle>
          <CardDescription>Latest automated OWASP ZAP scan jobs.</CardDescription>
        </div>
        <Link
          to="/scans"
          className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline"
        >
          View all <ArrowRight className="h-3 w-3" />
        </Link>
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
        ) : scans.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border py-10 text-center text-xs text-muted-foreground">
            No scans have been initiated yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="pb-2 pr-3 font-medium">Scan / Asset</th>
                  <th className="pb-2 pr-3 font-medium">Type</th>
                  <th className="pb-2 pr-3 font-medium">Status</th>
                  <th className="pb-2 pr-3 font-medium">Started</th>
                  <th className="pb-2 pr-3 font-medium">Completed</th>
                  <th className="pb-2 text-right font-medium">Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-accent/40">
                    <td className="py-2.5 pr-3">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="font-mono text-[11px] font-semibold text-primary hover:underline"
                      >
                        {scan.id.slice(0, 8)}
                      </Link>
                      <div className="truncate text-[11px] text-foreground">{scan.asset_name}</div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <ScanTypeBadge scanType={scan.scan_type} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <ScanStatusBadge status={scan.status} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-muted-foreground">
                      {formatTimestamp(scan.started_at)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-muted-foreground">
                      {formatTimestamp(scan.completed_at)}
                    </td>
                    <td className="py-2.5 text-right font-mono text-[11px] text-foreground">
                      {scan.vulnerabilities_found}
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
