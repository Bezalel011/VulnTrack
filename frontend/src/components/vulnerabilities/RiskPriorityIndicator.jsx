import React from "react";
import { cn } from "@/utils/cn";

const PRIORITY_STYLE = {
  CRITICAL: { bar: "bg-rose-500", text: "text-rose-300", badge: "border-rose-500/35 bg-rose-500/15 text-rose-200" },
  HIGH: { bar: "bg-orange-500", text: "text-orange-300", badge: "border-orange-500/35 bg-orange-500/15 text-orange-200" },
  MEDIUM: { bar: "bg-amber-400", text: "text-amber-300", badge: "border-amber-500/35 bg-amber-500/15 text-amber-200" },
  LOW: { bar: "bg-sky-400", text: "text-sky-300", badge: "border-sky-500/35 bg-sky-500/15 text-sky-200" },
  INFO: { bar: "bg-slate-500", text: "text-slate-300", badge: "border-border bg-muted text-muted-foreground" },
};

export function RiskPriorityIndicator({ priority = "INFO", score = 0, compact = false }) {
  const style = PRIORITY_STYLE[priority] || PRIORITY_STYLE.INFO;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));

  if (compact) {
    return (
      <div
        className="flex min-w-[96px] flex-col gap-1"
        title="Internal risk priority (0-100) — NOT an official CVSS score"
      >
        <div className="flex items-center justify-between gap-2 text-[10px]">
          <span className={cn("font-semibold uppercase tracking-wide", style.text)}>
            {priority}
          </span>
          <span className="font-mono text-muted-foreground">{clamped}/100</span>
        </div>
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
          <div className={cn("h-full rounded-full", style.bar)} style={{ width: `${clamped}%` }} />
        </div>
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-border bg-muted/40 p-3">
      <div className="flex items-center justify-between gap-2">
        <span className={cn("rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide", style.badge)}>
          {priority}
        </span>
        <span className="font-mono text-xs font-semibold text-foreground">{clamped} / 100</span>
      </div>
      <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-background/80">
        <div className={cn("h-full rounded-full transition-all", style.bar)} style={{ width: `${clamped}%` }} />
      </div>
      <p className="mt-1.5 text-[10px] text-muted-foreground">
        Internal risk ranking score (0–100) — NOT an official CVSS score.
      </p>
    </div>
  );
}
