import React from "react";
import { Link } from "react-router-dom";
import { ArrowUpRight } from "lucide-react";
import { cn } from "@/utils/cn";

const ACCENT_STYLES = {
  cyan: "border-cyan-500/25 hover:border-cyan-500/50 text-cyan-300 bg-cyan-500/10",
  emerald: "border-emerald-500/25 hover:border-emerald-500/50 text-emerald-300 bg-emerald-500/10",
  rose: "border-rose-500/30 hover:border-rose-500/60 text-rose-300 bg-rose-500/10",
  orange: "border-orange-500/30 hover:border-orange-500/60 text-orange-300 bg-orange-500/10",
  amber: "border-amber-500/30 hover:border-amber-500/60 text-amber-300 bg-amber-500/10",
  sky: "border-sky-500/30 hover:border-sky-500/60 text-sky-300 bg-sky-500/10",
  slate: "border-border hover:border-primary/40 text-slate-300 bg-muted/60",
};

export function StatCard({ label, value, subtitle, icon: Icon, to, accent = "slate", loading = false }) {
  const style = ACCENT_STYLES[accent] || ACCENT_STYLES.slate;
  const content = (
    <div
      className={cn(
        "group relative flex h-full flex-col justify-between rounded-xl border bg-card/90 p-4 shadow-lg shadow-black/20 transition-colors",
        to ? "cursor-pointer hover:bg-card" : "",
        style.split(" ").slice(0, 2).join(" ")
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
          {label}
        </span>
        <div
          className={cn(
            "flex h-8 w-8 shrink-0 items-center justify-center rounded-lg",
            style.split(" ").slice(2).join(" ")
          )}
        >
          {Icon ? <Icon className="h-4 w-4" /> : null}
        </div>
      </div>

      <div className="mt-3">
        {loading ? (
          <div className="h-7 w-16 animate-pulse rounded bg-muted" />
        ) : (
          <div className="font-mono text-2xl font-bold tracking-tight text-foreground">
            {value ?? 0}
          </div>
        )}
        <div className="mt-1 flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
          <span className="truncate">{subtitle || ""}</span>
          {to ? (
            <ArrowUpRight className="h-3.5 w-3.5 shrink-0 opacity-60 transition-transform group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-primary group-hover:opacity-100" />
          ) : null}
        </div>
      </div>
    </div>
  );

  if (to) {
    return (
      <Link to={to} className="block h-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60 rounded-xl">
        {content}
      </Link>
    );
  }
  return content;
}
