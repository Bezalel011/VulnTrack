import React from "react";
import { cn } from "@/utils/cn";

const badgeVariants = {
  neutral: "border-border bg-muted/70 text-muted-foreground",
  success: "border-emerald-500/30 bg-emerald-500/15 text-emerald-300",
  warning: "border-amber-500/30 bg-amber-500/15 text-amber-300",
  danger: "border-rose-500/30 bg-rose-500/15 text-rose-300",
  info: "border-cyan-500/30 bg-cyan-500/15 text-cyan-300",
};

export function Badge({ variant = "neutral", className, ...props }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium uppercase tracking-wide",
        badgeVariants[variant] || badgeVariants.neutral,
        className
      )}
      {...props}
    />
  );
}
