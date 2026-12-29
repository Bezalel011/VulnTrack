import React from "react";
import { ArrowRight } from "lucide-react";
import { VerificationBadge } from "@/components/vulnerabilities/VulnerabilityBadges";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { formatTimestamp } from "@/utils/cn";

export function VerificationHistory({ history = [] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Verification History ({history.length})</CardTitle>
        <CardDescription>
          Immutable audit trail of analyst and administrator verification status changes.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {history.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border py-8 text-center text-xs text-muted-foreground">
            No status transitions recorded yet. New findings start as UNVERIFIED.
          </div>
        ) : (
          <div className="space-y-3">
            {history.map((entry) => (
              <div
                key={entry.id}
                className="rounded-lg border border-border bg-muted/30 p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <VerificationBadge status={entry.previous_status || "UNVERIFIED"} />
                    <ArrowRight className="h-3.5 w-3.5 text-muted-foreground" />
                    <VerificationBadge status={entry.new_status} />
                  </div>
                  <span className="font-mono text-[10px] text-muted-foreground">
                    {formatTimestamp(entry.changed_at)}
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] text-muted-foreground">
                  Changed by:{" "}
                  <span className="font-medium text-foreground">
                    {entry.changed_by ? `${entry.changed_by.name} (${entry.changed_by.email})` : "System"}
                  </span>
                </p>
                {entry.notes ? (
                  <p className="mt-1.5 rounded bg-background/60 px-2.5 py-1.5 text-[11px] text-foreground/90">
                    {entry.notes}
                  </p>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
