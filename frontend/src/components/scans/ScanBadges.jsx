import React from "react";
import {
  Ban,
  CheckCircle2,
  Clock,
  Loader2,
  TimerOff,
  XCircle,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";

const SCAN_STATUS_META = {
  QUEUED: { variant: "info", label: "Queued", icon: Clock },
  RUNNING: { variant: "info", label: "Running", icon: Loader2, spin: true },
  COMPLETED: { variant: "success", label: "Completed", icon: CheckCircle2 },
  FAILED: { variant: "danger", label: "Failed", icon: XCircle },
  CANCELLED: { variant: "neutral", label: "Cancelled", icon: Ban },
  TIMED_OUT: { variant: "warning", label: "Timed Out", icon: TimerOff },
};

const RISK_VARIANT = {
  High: "danger",
  Medium: "warning",
  Low: "info",
  Informational: "neutral",
};

export const TERMINAL_SCAN_STATUSES = new Set(["COMPLETED", "FAILED", "CANCELLED", "TIMED_OUT"]);

export function ScanStatusBadge({ status }) {
  const meta = SCAN_STATUS_META[status] || SCAN_STATUS_META.QUEUED;
  const Icon = meta.icon;
  return (
    <Badge variant={meta.variant}>
      <Icon className={`h-3 w-3 ${meta.spin ? "animate-spin" : ""}`} />
      {meta.label}
    </Badge>
  );
}

export function ScanTypeBadge({ scanType }) {
  return (
    <Badge variant={scanType === "ACTIVE" ? "warning" : "neutral"}>
      {scanType === "ACTIVE" ? "Active" : "Passive"}
    </Badge>
  );
}

export function AlertRiskBadge({ risk }) {
  return <Badge variant={RISK_VARIANT[risk] || "neutral"}>{risk || "Unknown"}</Badge>;
}

export function ScanProgressBar({ progress = 0, status }) {
  const clamped = Math.max(0, Math.min(100, Number(progress) || 0));
  const barColor =
    status === "FAILED"
      ? "bg-rose-500"
      : status === "TIMED_OUT"
        ? "bg-amber-500"
        : status === "CANCELLED"
          ? "bg-slate-500"
          : status === "COMPLETED"
            ? "bg-emerald-500"
            : "bg-primary";

  return (
    <div className="flex min-w-[110px] items-center gap-2">
      <div className="h-2 flex-1 overflow-hidden rounded-full bg-muted">
        <div
          className={`h-full rounded-full transition-all duration-300 ${barColor}`}
          style={{ width: `${clamped}%` }}
        />
      </div>
      <span className="w-9 text-right font-mono text-[11px] text-muted-foreground">{clamped}%</span>
    </div>
  );
}
