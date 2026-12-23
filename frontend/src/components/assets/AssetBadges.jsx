import React from "react";
import { CheckCircle2, Clock, ShieldOff } from "lucide-react";
import { Badge } from "@/components/ui/Badge";

const AUTH_META = {
  AUTHORIZED: { variant: "success", label: "Authorized", icon: CheckCircle2 },
  PENDING: { variant: "warning", label: "Pending", icon: Clock },
  REVOKED: { variant: "danger", label: "Revoked", icon: ShieldOff },
};

const CRITICALITY_VARIANT = {
  CRITICAL: "danger",
  HIGH: "warning",
  MEDIUM: "info",
  LOW: "neutral",
};

const ENV_LABEL = {
  DEVELOPMENT: "Dev",
  STAGING: "Staging",
  PRODUCTION: "Prod",
};

const TYPE_LABEL = {
  WEB_APPLICATION: "Web App",
  API: "API",
};

export function AuthorizationBadge({ status }) {
  const meta = AUTH_META[status] || AUTH_META.PENDING;
  const Icon = meta.icon;
  return (
    <Badge variant={meta.variant}>
      <Icon className="h-3 w-3" />
      {meta.label}
    </Badge>
  );
}

export function CriticalityBadge({ criticality }) {
  return <Badge variant={CRITICALITY_VARIANT[criticality] || "neutral"}>{criticality}</Badge>;
}

export function EnvironmentBadge({ environment }) {
  return <Badge variant="neutral">{ENV_LABEL[environment] || environment}</Badge>;
}

export function AssetTypeBadge({ assetType }) {
  return <Badge variant="info">{TYPE_LABEL[assetType] || assetType}</Badge>;
}

export function ActiveStatusBadge({ isActive }) {
  return <Badge variant={isActive ? "success" : "danger"}>{isActive ? "Active" : "Inactive"}</Badge>;
}
