import React from "react";
import { cn } from "@/utils/cn";
import { Badge } from "@/components/ui/Badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";

const STATUS_META = {
  connected: { badge: "success", label: "Connected", dot: "bg-emerald-400" },
  ready: { badge: "success", label: "Ready", dot: "bg-emerald-400" },
  ok: { badge: "success", label: "Online", dot: "bg-emerald-400" },
  checking: { badge: "info", label: "Checking", dot: "bg-cyan-400 animate-pulse" },
  degraded: { badge: "warning", label: "Degraded", dot: "bg-amber-400" },
  disconnected: { badge: "danger", label: "Disconnected", dot: "bg-rose-400" },
  error: { badge: "danger", label: "Unreachable", dot: "bg-rose-400" },
};

export function StatusCard({ title, icon: Icon, status = "checking", subtitle, details = [] }) {
  const meta = STATUS_META[status] || STATUS_META.error;

  return (
    <Card className="transition-colors hover:border-slate-600/80">
      <CardHeader className="flex flex-row items-start justify-between space-y-0 pb-3">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-muted/70 text-primary">
            {Icon ? <Icon className="h-4 w-4" /> : null}
          </div>
          <div>
            <CardTitle>{title}</CardTitle>
            {subtitle ? (
              <p className="mt-0.5 text-[11px] text-muted-foreground">{subtitle}</p>
            ) : null}
          </div>
        </div>
        <Badge variant={meta.badge}>
          <span className={cn("h-1.5 w-1.5 rounded-full", meta.dot)} />
          {meta.label}
        </Badge>
      </CardHeader>
      <CardContent>
        <dl className="space-y-2 border-t border-border/70 pt-3 text-xs">
          {details.map((item) => (
            <div key={item.label} className="flex items-start justify-between gap-4">
              <dt className="text-muted-foreground">{item.label}</dt>
              <dd
                className={cn(
                  "max-w-[65%] break-words text-right font-mono text-[11px] text-foreground",
                  item.tone === "error" && "text-rose-300",
                  item.tone === "warn" && "text-amber-300",
                  item.tone === "ok" && "text-emerald-300"
                )}
              >
                {item.value}
              </dd>
            </div>
          ))}
        </dl>
      </CardContent>
    </Card>
  );
}
