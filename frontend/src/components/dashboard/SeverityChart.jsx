import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { SEVERITY_META } from "@/components/vulnerabilities/VulnerabilityBadges";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";

function CustomTooltip({ active, payload }) {
  if (!active || !payload || payload.length === 0) return null;
  const item = payload[0].payload;
  return (
    <div className="rounded-lg border border-border bg-card px-3 py-2 text-xs shadow-xl shadow-black/50">
      <p className="font-semibold text-foreground">{item.label}</p>
      <p className="mt-0.5 font-mono text-cyan-200">{item.count} finding(s)</p>
    </div>
  );
}

export function SeverityChart({
  data = [],
  informationalCount = 0,
  loading = false,
  error = "",
}) {
  const totalPrimary = data.reduce((sum, item) => sum + (Number(item.count) || 0), 0);

  return (
    <Card className="h-full">
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle>Vulnerability Severity Distribution</CardTitle>
            <CardDescription>
              Live counts for Critical, High, Medium, and Low findings.
              {informationalCount > 0 ? ` (${informationalCount} Informational stored separately.)` : ""}
            </CardDescription>
          </div>
          {!loading && !error ? (
            <span className="rounded-md border border-border bg-muted/60 px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
              {totalPrimary} total
            </span>
          ) : null}
        </div>
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="h-64 animate-pulse rounded-lg bg-muted/50" />
        ) : error ? (
          <div className="flex h-64 items-center justify-center rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-center text-xs text-rose-200">
            {error}
          </div>
        ) : totalPrimary === 0 ? (
          <div className="flex h-64 flex-col items-center justify-center rounded-lg border border-dashed border-border p-4 text-center text-xs text-muted-foreground">
            <p className="font-medium text-foreground">No Critical, High, Medium, or Low findings yet</p>
            <p className="mt-1">
              {informationalCount > 0
                ? `${informationalCount} Informational finding(s) exist in the inventory.`
                : "Run an authorized scan to populate severity metrics."}
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                <BarChart data={data} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                  <XAxis
                    dataKey="label"
                    tick={{ fill: "#94a3b8", fontSize: 11 }}
                    axisLine={{ stroke: "rgba(148,163,184,0.2)" }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: "#94a3b8", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<CustomTooltip />} cursor={{ fill: "rgba(148,163,184,0.08)" }} />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={56}>
                    {data.map((entry) => (
                      <Cell
                        key={entry.severity}
                        fill={SEVERITY_META[entry.severity]?.color || "#64748b"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="grid grid-cols-2 gap-2 border-t border-border pt-3 sm:grid-cols-4">
              {data.map((item) => (
                <div
                  key={item.severity}
                  className="flex items-center justify-between rounded-lg border border-border/70 bg-muted/40 px-2.5 py-1.5 text-xs"
                >
                  <span className="flex items-center gap-1.5 text-muted-foreground">
                    <span
                      className="h-2 w-2 rounded-full"
                      style={{ backgroundColor: SEVERITY_META[item.severity]?.color || "#64748b" }}
                    />
                    {item.label}
                  </span>
                  <span className="font-mono font-semibold text-foreground">{item.count}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
