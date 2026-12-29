import React from "react";
import { Link } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import {
  CategoryBadge,
  CvssPill,
  SeverityBadge,
  VerificationBadge,
} from "@/components/vulnerabilities/VulnerabilityBadges";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { formatTimestamp } from "@/utils/cn";

export function RecentVulnerabilities({ vulnerabilities = [], loading = false, error = "" }) {
  return (
    <Card className="h-full">
      <CardHeader className="flex flex-row items-center justify-between gap-2 space-y-0">
        <div>
          <CardTitle>Recent Vulnerability Findings</CardTitle>
          <CardDescription>Most recently detected deduplicated findings.</CardDescription>
        </div>
        <Link
          to="/vulnerabilities"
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
        ) : vulnerabilities.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border py-10 text-center text-xs text-muted-foreground">
            No deduplicated vulnerabilities recorded yet.
          </div>
        ) : (
          <div className="divide-y divide-border/60">
            {vulnerabilities.map((vuln) => (
              <Link
                key={vuln.id}
                to={`/vulnerabilities/${vuln.id}`}
                className="flex flex-col gap-2 py-3 transition-colors hover:bg-accent/40 sm:flex-row sm:items-center sm:justify-between rounded-md px-2 -mx-2"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={vuln.severity} />
                    <span className="truncate text-xs font-semibold text-foreground">
                      {vuln.title}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                    <span>{vuln.asset_name}</span>
                    <span>•</span>
                    <CategoryBadge category={vuln.category} />
                    <span>•</span>
                    <span className="font-mono text-[10px]">
                      {formatTimestamp(vuln.last_detected_at)}
                    </span>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2.5">
                  <CvssPill
                    score={vuln.effective_cvss_score}
                    source={vuln.effective_cvss_source}
                  />
                  <VerificationBadge status={vuln.verification_status} />
                </div>
              </Link>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
