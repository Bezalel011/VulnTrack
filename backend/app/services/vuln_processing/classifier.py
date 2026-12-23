"""Centralized, extensible OWASP ZAP vulnerability classification mappings.

Priority order:
1. Exact ZAP pluginId mapping (most reliable).
2. CWE ID mapping (reliable cross-scanner fallback).
3. Structured OWASP Top 10 tag hints (when present in ZAP raw payload).
4. Conservative fallback to OTHER (never discards unknown alerts).
"""

from typing import Any

from app.models.vulnerability import VulnerabilityCategory

# Authoritative OWASP ZAP pluginId -> VulnerabilityCategory mapping.
# Extend this dictionary as additional scan rules are enabled.
ZAP_PLUGIN_CATEGORY_MAP: dict[str, VulnerabilityCategory] = {
    # --- SQL Injection ---
    "40018": VulnerabilityCategory.SQL_INJECTION,  # SQL Injection
    "40019": VulnerabilityCategory.SQL_INJECTION,  # SQL Injection - MySQL
    "40020": VulnerabilityCategory.SQL_INJECTION,  # SQL Injection - Hypersonic SQL
    "40021": VulnerabilityCategory.SQL_INJECTION,  # SQL Injection - Oracle
    "40022": VulnerabilityCategory.SQL_INJECTION,  # SQL Injection - PostgreSQL
    "40024": VulnerabilityCategory.SQL_INJECTION,  # SQL Injection - SQLite
    "40027": VulnerabilityCategory.SQL_INJECTION,  # SQL Injection - MsSQL
    "90018": VulnerabilityCategory.SQL_INJECTION,  # Advanced SQL Injection
    # --- Cross-Site Scripting (XSS) ---
    "40012": VulnerabilityCategory.XSS,  # Cross Site Scripting (Reflected)
    "40014": VulnerabilityCategory.XSS,  # Cross Site Scripting (Persistent)
    "40016": VulnerabilityCategory.XSS,  # Cross Site Scripting (Persistent) - Prime
    "40017": VulnerabilityCategory.XSS,  # Cross Site Scripting (Persistent) - Spider
    "40026": VulnerabilityCategory.XSS,  # Cross Site Scripting (DOM Based)
    "40031": VulnerabilityCategory.XSS,  # Out of Band XSS
    # --- Missing Security Headers ---
    "10020": VulnerabilityCategory.MISSING_SECURITY_HEADERS,  # Missing Anti-clickjacking Header
    "10021": VulnerabilityCategory.MISSING_SECURITY_HEADERS,  # X-Content-Type-Options Header Missing
    "10035": VulnerabilityCategory.MISSING_SECURITY_HEADERS,  # Strict-Transport-Security Header Not Set
    "10038": VulnerabilityCategory.MISSING_SECURITY_HEADERS,  # Content Security Policy (CSP) Header Not Set
    "10055": VulnerabilityCategory.MISSING_SECURITY_HEADERS,  # CSP: Failure to Define Directive / Wildcard
    "10063": VulnerabilityCategory.MISSING_SECURITY_HEADERS,  # Permissions Policy Header Not Set
    "10049": VulnerabilityCategory.MISSING_SECURITY_HEADERS,  # Storable and Cacheable Content (header policy)
    # --- Security Misconfiguration ---
    "10098": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # Cross-Domain Misconfiguration (CORS)
    "10017": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # Cross-Domain JavaScript Source File Inclusion
    "10015": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # Re-examine Cache-control Directives
    "10050": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # Retrieved from Cache
    "10052": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # X-ChromeLogger-Data
    "10058": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # GET for POST
    "10095": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # Backup File Disclosure
    "10202": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # Absence of Anti-CSRF Tokens
    "40003": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # CRLF Injection
    "40015": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # LDAP Injection
    "40035": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # Hidden File Found
    "90022": VulnerabilityCategory.SECURITY_MISCONFIGURATION,  # Application Error Disclosure
    # --- Information Disclosure ---
    "10023": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Information Disclosure - Debug Error Messages
    "10024": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Information Disclosure - Sensitive Info in URL
    "10025": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Information Disclosure - Sensitive Info in Referrer
    "10027": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Information Disclosure - Suspicious Comments
    "10036": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Server Leaks Version via "Server" Header
    "10037": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Server Leaks Info via "X-Powered-By" Header
    "10040": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Secure Pages Include Mixed Content
    "10056": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # X-Debug-Token Information Leak
    "10061": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # X-AspNet-Version Response Header
    "10062": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # PII Disclosure
    "10096": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Timestamp Disclosure
    "10097": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Hash Disclosure
    "10099": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Source Code Disclosure
    "10104": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # User Agent Fuzzer
    "2": VulnerabilityCategory.INFORMATION_DISCLOSURE,      # Private IP Disclosure
    "3": VulnerabilityCategory.INFORMATION_DISCLOSURE,      # Session ID in URL Rewrite
    # --- Authentication & Session Management ---
    "10010": VulnerabilityCategory.AUTHENTICATION,  # Cookie No HttpOnly Flag
    "10011": VulnerabilityCategory.AUTHENTICATION,  # Cookie Without Secure Flag
    "10054": VulnerabilityCategory.AUTHENTICATION,  # Cookie without SameSite Attribute
    "10057": VulnerabilityCategory.AUTHENTICATION,  # Username Hash Found
    "10111": VulnerabilityCategory.AUTHENTICATION,  # Authentication Request Identified
    "10112": VulnerabilityCategory.AUTHENTICATION,  # Session Management Response Identified
    "10113": VulnerabilityCategory.AUTHENTICATION,  # Verification Request Identified
    "10105": VulnerabilityCategory.AUTHENTICATION,  # Weak Authentication Method
    "10034": VulnerabilityCategory.AUTHENTICATION,  # Heartbleed (skip -> auth? no, leave out)
}
# Ensure Heartbleed isn't misclassified under Authentication
ZAP_PLUGIN_CATEGORY_MAP.pop("10034", None)

# CWE fallback mapping (used only when pluginId is absent or unmapped)
CWE_CATEGORY_MAP: dict[str, VulnerabilityCategory] = {
    "89": VulnerabilityCategory.SQL_INJECTION,
    "564": VulnerabilityCategory.SQL_INJECTION,
    "79": VulnerabilityCategory.XSS,
    "80": VulnerabilityCategory.XSS,
    "87": VulnerabilityCategory.XSS,
    "693": VulnerabilityCategory.MISSING_SECURITY_HEADERS,
    "1021": VulnerabilityCategory.MISSING_SECURITY_HEADERS,
    "16": VulnerabilityCategory.SECURITY_MISCONFIGURATION,
    "264": VulnerabilityCategory.SECURITY_MISCONFIGURATION,
    "352": VulnerabilityCategory.SECURITY_MISCONFIGURATION,
    "200": VulnerabilityCategory.INFORMATION_DISCLOSURE,
    "209": VulnerabilityCategory.INFORMATION_DISCLOSURE,
    "311": VulnerabilityCategory.INFORMATION_DISCLOSURE,
    "359": VulnerabilityCategory.INFORMATION_DISCLOSURE,
    "532": VulnerabilityCategory.INFORMATION_DISCLOSURE,
    "538": VulnerabilityCategory.INFORMATION_DISCLOSURE,
    "287": VulnerabilityCategory.AUTHENTICATION,
    "288": VulnerabilityCategory.AUTHENTICATION,
    "306": VulnerabilityCategory.AUTHENTICATION,
    "307": VulnerabilityCategory.AUTHENTICATION,
    "384": VulnerabilityCategory.AUTHENTICATION,
    "521": VulnerabilityCategory.AUTHENTICATION,
    "614": VulnerabilityCategory.AUTHENTICATION,
    "798": VulnerabilityCategory.AUTHENTICATION,
    "1004": VulnerabilityCategory.AUTHENTICATION,
    "1275": VulnerabilityCategory.AUTHENTICATION,
}

# Fallback OWASP Top 10 tag hints (checked only if pluginId and CWE did not match)
_TAG_CATEGORY_HINTS: tuple[tuple[str, VulnerabilityCategory], ...] = (
    ("Security_Misconfiguration", VulnerabilityCategory.SECURITY_MISCONFIGURATION),
    ("Identification_and_Authentication_Failures", VulnerabilityCategory.AUTHENTICATION),
    ("Broken_Authentication", VulnerabilityCategory.AUTHENTICATION),
    ("Sensitive_Data_Exposure", VulnerabilityCategory.INFORMATION_DISCLOSURE),
)


def classify_vulnerability(
    *,
    plugin_id: str | None = None,
    cwe_id: str | None = None,
    tags: dict[str, Any] | None = None,
) -> VulnerabilityCategory:
    """Classify a scanner finding using plugin ID, CWE, and structured metadata tags.

    Never discards unknown findings; defaults conservatively to VulnerabilityCategory.OTHER.
    """
    if plugin_id:
        mapped = ZAP_PLUGIN_CATEGORY_MAP.get(str(plugin_id).strip())
        if mapped is not None:
            return mapped

    if cwe_id:
        cleaned_cwe = str(cwe_id).strip().upper().removeprefix("CWE-")
        if cleaned_cwe and cleaned_cwe != "-1":
            mapped = CWE_CATEGORY_MAP.get(cleaned_cwe)
            if mapped is not None:
                return mapped

    if isinstance(tags, dict):
        combined_values = " ".join(str(v) for v in tags.values() if v)
        for token, category in _TAG_CATEGORY_HINTS:
            if token.lower() in combined_values.lower():
                return category

    return VulnerabilityCategory.OTHER
