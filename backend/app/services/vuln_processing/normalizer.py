"""Safe OWASP ZAP alert parsing, normalization, and deterministic fingerprinting."""

import hashlib
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.models.vulnerability import (
    ScannerConfidence,
    VulnerabilityCategory,
    VulnerabilitySeverity,
)
from app.services.vuln_processing.classifier import classify_vulnerability

_RISK_MAP: dict[str, VulnerabilitySeverity] = {
    "critical": VulnerabilitySeverity.CRITICAL,
    "4": VulnerabilitySeverity.CRITICAL,
    "high": VulnerabilitySeverity.HIGH,
    "3": VulnerabilitySeverity.HIGH,
    "medium": VulnerabilitySeverity.MEDIUM,
    "2": VulnerabilitySeverity.MEDIUM,
    "low": VulnerabilitySeverity.LOW,
    "1": VulnerabilitySeverity.LOW,
    "informational": VulnerabilitySeverity.INFORMATIONAL,
    "info": VulnerabilitySeverity.INFORMATIONAL,
    "0": VulnerabilitySeverity.INFORMATIONAL,
}

_CONFIDENCE_MAP: dict[str, ScannerConfidence] = {
    "user confirmed": ScannerConfidence.USER_CONFIRMED,
    "confirmed": ScannerConfidence.USER_CONFIRMED,
    "4": ScannerConfidence.USER_CONFIRMED,
    "high": ScannerConfidence.HIGH,
    "3": ScannerConfidence.HIGH,
    "medium": ScannerConfidence.MEDIUM,
    "2": ScannerConfidence.MEDIUM,
    "low": ScannerConfidence.LOW,
    "1": ScannerConfidence.LOW,
    "false positive": ScannerConfidence.FALSE_POSITIVE,
    "0": ScannerConfidence.FALSE_POSITIVE,
}


@dataclass(frozen=True)
class NormalizedFinding:
    """Structured normalized representation parsed from a raw ScanAlert."""

    title: str
    category: VulnerabilityCategory
    description: str | None
    affected_url: str
    normalized_endpoint: str
    http_method: str | None
    parameter: str | None
    zap_plugin_id: str | None
    cwe_id: str | None
    wasc_id: str | None
    severity: VulnerabilitySeverity
    original_risk: str | None
    confidence: ScannerConfidence
    original_confidence: str | None
    evidence: str | None
    remediation: str | None
    reference_links: list[str]
    fingerprint: str
    raw_payload: dict[str, Any]


def _clean_text(value: Any, max_len: int | None = None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:max_len] if max_len is not None else text


def _clean_identifier(
    value: Any,
    max_len: int = 32,
    *,
    treat_zero_as_missing: bool = True,
) -> str | None:
    """Normalize ZAP IDs such as cweid/wascid, treating '-1', empty, or '0' as unavailable."""
    text = _clean_text(value, max_len)
    if text is None or text == "-1" or (treat_zero_as_missing and text == "0"):
        return None
    return text


def normalize_severity(raw_risk: Any) -> tuple[VulnerabilitySeverity, str | None]:
    """Map scanner risk string to normalized VulnerabilitySeverity while preserving original."""
    original = _clean_text(raw_risk, 32)
    if original is None:
        return VulnerabilitySeverity.INFORMATIONAL, None
    mapped = _RISK_MAP.get(original.lower(), VulnerabilitySeverity.INFORMATIONAL)
    return mapped, original


def normalize_confidence(raw_confidence: Any) -> tuple[ScannerConfidence, str | None]:
    """Map scanner confidence string separately from severity while preserving original."""
    original = _clean_text(raw_confidence, 32)
    if original is None:
        return ScannerConfidence.UNKNOWN, None
    mapped = _CONFIDENCE_MAP.get(original.lower(), ScannerConfidence.UNKNOWN)
    return mapped, original


def parse_reference_links(raw_reference: Any) -> list[str]:
    """Split ZAP newline-separated references into a deduplicated list of clean links."""
    if raw_reference is None:
        return []
    if isinstance(raw_reference, list):
        candidates = [str(item) for item in raw_reference]
    else:
        candidates = str(raw_reference).replace("\r", "\n").split("\n")

    links: list[str] = []
    seen: set[str] = set()
    for line in candidates:
        cleaned = line.strip()
        if not cleaned:
            continue
        if cleaned.startswith(("http://", "https://")) and cleaned not in seen:
            seen.add(cleaned)
            links.append(cleaned[:2048])
    return links


def normalize_endpoint(url: str | None) -> str:
    """Canonicalize an affected endpoint URL for deterministic deduplication.

    Keeps scheme, normalized host, non-default port, and path.
    Drops query parameter values (which vary per attack payload) and fragments.
    """
    raw = _clean_text(url, 2048)
    if not raw:
        return "unknown-endpoint"

    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw.lower()

    if not parts.scheme or not parts.hostname:
        return raw.split("#", 1)[0].split("?", 1)[0].rstrip("/").lower() or "/"

    scheme = parts.scheme.lower()
    host = parts.hostname.lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None

    default_port = 443 if scheme == "https" else 80
    display_host = f"[{host}]" if ":" in host else host
    netloc = display_host if port is None or port == default_port else f"{display_host}:{port}"

    path = parts.path or ""
    if path == "/":
        path = ""
    elif len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    return urlunsplit((scheme, netloc, path, "", ""))[:2048]


def compute_fingerprint(
    *,
    asset_id: uuid.UUID,
    plugin_id: str | None,
    title: str,
    normalized_endpoint: str,
    http_method: str | None,
    parameter: str | None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication.

    Explicitly includes:
      - asset_id (findings on different assets never merge)
      - plugin_id (or normalized title fallback when pluginId missing)
      - normalized_endpoint (distinct paths remain distinct)
      - http_method
      - parameter (distinct parameters remain distinguishable)

    Explicitly EXCLUDES scan_id, timestamps, evidence, and description.
    """
    identity = f"plugin:{plugin_id.strip()}" if plugin_id else f"title:{title.strip().lower()}"
    method = (http_method or "").strip().upper()
    param = (parameter or "").strip()
    canonical = "|".join(
        [
            str(asset_id),
            identity,
            normalized_endpoint,
            method,
            param,
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_raw_alert(
    *,
    asset_id: uuid.UUID,
    fallback_url: str,
    alert_fields: dict[str, Any],
    raw_payload: Any,
) -> NormalizedFinding:
    """Safely parse a stored ScanAlert and its raw JSON payload into a NormalizedFinding."""
    payload = raw_payload if isinstance(raw_payload, dict) else {}

    title = (
        _clean_text(alert_fields.get("title"), 500)
        or _clean_text(payload.get("name"), 500)
        or _clean_text(payload.get("alert"), 500)
        or "Untitled Scanner Alert"
    )
    plugin_id = _clean_text(alert_fields.get("plugin_id") or payload.get("pluginId"), 64)
    cwe_id = _clean_identifier(alert_fields.get("cwe_id") or payload.get("cweid"), 32)
    wasc_id = _clean_identifier(alert_fields.get("wasc_id") or payload.get("wascid"), 32)

    tags = payload.get("tags") if isinstance(payload.get("tags"), dict) else None
    category = classify_vulnerability(plugin_id=plugin_id, cwe_id=cwe_id, tags=tags)

    severity, original_risk = normalize_severity(alert_fields.get("risk") or payload.get("risk"))
    confidence, original_confidence = normalize_confidence(
        alert_fields.get("confidence") or payload.get("confidence")
    )

    affected_url = (
        _clean_text(alert_fields.get("url"), 2048)
        or _clean_text(payload.get("url"), 2048)
        or _clean_text(fallback_url, 2048)
        or "unknown-endpoint"
    )
    endpoint = normalize_endpoint(affected_url)

    method_raw = _clean_text(alert_fields.get("method") or payload.get("method"), 16)
    http_method = method_raw.upper() if method_raw else None
    parameter = _clean_text(alert_fields.get("param") or payload.get("param"), 255)

    description = _clean_text(alert_fields.get("description") or payload.get("description"))
    evidence = _clean_text(alert_fields.get("evidence") or payload.get("evidence"))
    remediation = _clean_text(alert_fields.get("solution") or payload.get("solution"))
    reference_links = parse_reference_links(
        alert_fields.get("reference") or payload.get("reference")
    )

    fingerprint = compute_fingerprint(
        asset_id=asset_id,
        plugin_id=plugin_id,
        title=title,
        normalized_endpoint=endpoint,
        http_method=http_method,
        parameter=parameter,
    )

    return NormalizedFinding(
        title=title,
        category=category,
        description=description,
        affected_url=affected_url,
        normalized_endpoint=endpoint,
        http_method=http_method,
        parameter=parameter,
        zap_plugin_id=plugin_id,
        cwe_id=cwe_id,
        wasc_id=wasc_id,
        severity=severity,
        original_risk=original_risk,
        confidence=confidence,
        original_confidence=original_confidence,
        evidence=evidence,
        remediation=remediation,
        reference_links=reference_links,
        fingerprint=fingerprint,
        raw_payload=payload,
    )
