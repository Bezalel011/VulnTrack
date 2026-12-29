import React from "react";
import { Link } from "react-router-dom";
import { Radar } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { formatTimestamp } from "@/utils/cn";

export function DetectionHistory({ detections = [] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Detection History ({detections.length})</CardTitle>
        <CardDescription>
          Individual scan observations merged under this vulnerability fingerprint.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {detections.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border py-8 text-center text-xs text-muted-foreground">
            No detection records found.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="pb-2 pr-3 font-medium">Scan ID</th>
                  <th className="pb-2 pr-3 font-medium">Detected At</th>
                  <th className="pb-2 pr-3 font-medium">Scanner</th>
                  <th className="pb-2 pr-3 font-medium">Alert Risk / Confidence</th>
                  <th className="pb-2 font-medium">Observed URL &amp; Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {detections.map((det) => {
                  const snap = det.alert_snapshot || {};
                  return (
                    <tr key={det.id} className="hover:bg-accent/30">
                      <td className="py-2.5 pr-3">
                        <Link
                          to={`/scans/${det.scan_id}`}
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-primary hover:underline"
                        >
                          <Radar className="h-3 w-3" />
                          {det.scan_id.slice(0, 8)}
                        </Link>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[10px] text-muted-foreground">
                        {formatTimestamp(det.detected_at)}
                      </td>
                      <td className="py-2.5 pr-3 text-[11px] text-foreground">OWASP ZAP</td>
                      <td className="py-2.5 pr-3 text-[11px] text-muted-foreground">
                        {snap.risk || "—"} / {snap.confidence || "—"}
                      </td>
                      <td className="max-w-[340px] py-2.5">
                        <p className="truncate font-mono text-[10px] text-foreground">
                          {snap.url || "—"}
                        </p>
                        {snap.evidence ? (
                          <p className="mt-0.5 truncate font-mono text-[10px] text-cyan-200/90">
                            Evidence: {snap.evidence}
                          </p>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
