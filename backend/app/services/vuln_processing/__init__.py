"""Vulnerability parsing, classification, deduplication, CVSS, and risk engine."""

from app.services.vuln_processing.classifier import classify_vulnerability
from app.services.vuln_processing.cvss_risk import (
    calculate_risk_priority,
    extract_scanner_cvss,
    validate_cvss_input,
)
from app.services.vuln_processing.normalizer import (
    compute_fingerprint,
    normalize_confidence,
    normalize_endpoint,
    normalize_severity,
    parse_raw_alert,
)
from app.services.vuln_processing.processor import ProcessingSummary, process_scan_alerts

__all__ = [
    "ProcessingSummary",
    "calculate_risk_priority",
    "classify_vulnerability",
    "compute_fingerprint",
    "extract_scanner_cvss",
    "normalize_confidence",
    "normalize_endpoint",
    "normalize_severity",
    "parse_raw_alert",
    "process_scan_alerts",
    "validate_cvss_input",
]
