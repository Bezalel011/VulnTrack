import React from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Loader2,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";

const STATUS_META = {
  OPEN: { variant: "info", label: "Open", icon: Clock },
  IN_PROGRESS: { variant: "warning", label: "In Progress", icon: Loader2 },
  RESOLVED: { variant: "success", label: "Resolved", icon: CheckCircle2 },
  ACCEPTED_RISK: { variant: "neutral", label: "Accepted Risk", icon: ShieldAlert },
};

const PRIORITY_META = {
  CRITICAL: {
    variant: "danger",
    label: "Critical",
    className: "border-rose-500/40 bg-rose-500/20 text-rose-200",
  },
  HIGH: {
    variant: "warning",
    label: "High",
    className: "border-orange-500/35 bg-orange-500/15 text-orange-300",
  },
  MEDIUM: { variant: "warning", label: "Medium" },
  LOW: { variant: "info", label: "Low" },
};

const OUTCOME_META = {
  PENDING: { variant: "info", label: "Verification Pending", icon: Loader2, spin: true },
  PASSED: { variant: "success", label: "Verified Resolved", icon: CheckCircle2 },
  FAILED: { variant: "danger", label: "Still Detected", icon: XCircle },
  INCONCLUSIVE: { variant: "warning", label: "Inconclusive Coverage", icon: AlertTriangle },
  SCAN_FAILED: { variant: "danger", label: "Scan Failed", icon: AlertTriangle },
  CANCELLED: { variant: "neutral", label: "Scan Cancelled", icon: Ban },
};

export function RemediationStatusBadge({ status }) {
  const meta = STATUS_META[status] || STATUS_META.OPEN;
  const Icon = meta.icon;
  return (
    <Badge variant={meta.variant}>
      <Icon className="h-3 w-3" />
      {meta.label}
    </Badge>
  );
}

export function RemediationPriorityBadge({ priority }) {
  const meta = PRIORITY_META[priority] || PRIORITY_META.MEDIUM;
  return (
    <Badge variant={meta.variant} className={meta.className}>
      {meta.label}
    </Badge>
  );
}

export function VerificationOutcomeBadge({ outcome }) {
  if (!outcome) return <span className="text-[11px] text-muted-foreground">—</span>;
  const meta = OUTCOME_META[outcome] || OUTCOME_META.PENDING;
  const Icon = meta.icon;
  return (
    <Badge variant={meta.variant}>
      <Icon className={`h-3 w-3 ${meta.spin ? "animate-spin" : ""}`} />
      {meta.label}
    </Badge>
  );
}

export function OverdueBadge() {
  return (
    <Badge variant="danger" className="px-1.5 py-0 text-[9px]">
      Overdue
    </Badge>
  );
}
