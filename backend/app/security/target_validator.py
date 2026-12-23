"""Dedicated target URL validation, SSRF protection, allowlisting, and rebinding defense.

Phase 3 keeps target authorization strictly separated from asset registration and
does NOT perform any OWASP ZAP or active scanning.
"""

import ipaddress
import logging
import re
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

from app.utils.config import Settings, get_settings
from app.utils.exceptions import AppError

logger = logging.getLogger("vulntrack.target_validator")

ALLOWED_SCHEMES = frozenset({"http", "https"})
MAX_URL_LENGTH = 2048
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\s]")

# Cloud metadata endpoints are ALWAYS blocked regardless of allowlist configuration.
BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.internal",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

BLOCKED_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS / GCP / Azure IMDS
        ipaddress.ip_address("169.254.170.2"),    # AWS ECS task metadata
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud metadata
        ipaddress.ip_address("fd00:ec2::254"),    # AWS IPv6 IMDS
    }
)


@dataclass(frozen=True)
class ValidatedTarget:
    """Normalized representation of a validated target URL."""

    normalized_url: str
    scheme: str
    normalized_host: str
    port: int
    canonical_origin: str
    is_allowlisted: bool
    is_ip_literal: bool


def _effective_port(scheme: str, port: int | None) -> int:
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


def _format_origin(scheme: str, host: str, port: int) -> str:
    display_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return f"{scheme}://{display_host}"
    return f"{scheme}://{display_host}:{port}"


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard and IPv4-mapped IPv6 literals cleanly."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _normalize_hostname(raw_host: str) -> str:
    """Lowercase, strip trailing dot, and IDNA-encode hostnames safely."""
    host = raw_host.strip().rstrip(".").lower()
    if not host:
        raise AppError(
            message="Target URL must include a valid hostname.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )
    # Reject IPv6 zone identifiers (e.g., fe80::1%eth0)
    if "%" in host:
        raise AppError(
            message="IPv6 zone identifiers are not permitted in target URLs.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )

    # Check if IP literal first
    ip = _parse_ip_literal(host)
    if ip is not None:
        return str(ip)

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise AppError(
            message="Target hostname contains invalid characters.",
            status_code=400,
            code="INVALID_TARGET_URL",
        ) from exc

    # Reject non-canonical numeric IPv4 shorthand (decimal/hex/octal like 0x7f000001 or 2130706433)
    if re.fullmatch(r"(0x[0-9a-f]+|[0-9]+)", ascii_host):
        raise AppError(
            message="Numeric shorthand IP hostnames are not permitted.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )
    labels = ascii_host.split(".")
    if all(re.fullmatch(r"(0x[0-9a-f]+|0[0-7]+|[0-9]+)", label) for label in labels):
        raise AppError(
            message="Obfuscated or octal/hex IPv4 hostnames are not permitted.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )

    if len(ascii_host) > 255:
        raise AppError(
            message="Target hostname exceeds maximum length.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )
    return ascii_host


def _parse_allowlist(entries: list[str]) -> set[str]:
    """Convert configured ALLOW_SCAN_TARGETS into canonical origins."""
    origins: set[str] = set()
    for entry in entries:
        try:
            parsed = _parse_basic_url(entry)
        except AppError:
            continue
        if _is_cloud_metadata_host(parsed["host"]):
            continue
        origins.add(parsed["origin"])
    return origins


def _is_cloud_metadata_host(host: str) -> bool:
    if host in BLOCKED_METADATA_HOSTS:
        return True
    ip = _parse_ip_literal(host)
    if ip is not None and ip in BLOCKED_METADATA_IPS:
        return True
    return False


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return a reason string if an IP is metadata/loopback/private/link-local/reserved."""
    if ip in BLOCKED_METADATA_IPS:
        return "cloud metadata endpoint"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_loopback:
        return "loopback address"
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_private:
        return "private network address"
    if ip.is_reserved:
        return "reserved address"
    return None


def _is_localhost_name(host: str) -> bool:
    return host == "localhost" or host.endswith(".localhost") or host.endswith(".local")


def _parse_basic_url(raw_url: str) -> dict:
    if not isinstance(raw_url, str):
        raise AppError(message="Target URL must be a string.", status_code=400, code="INVALID_TARGET_URL")

    url = raw_url.strip()
    if not url:
        raise AppError(message="Target URL is required.", status_code=400, code="INVALID_TARGET_URL")
    if len(url) > MAX_URL_LENGTH:
        raise AppError(
            message=f"Target URL must not exceed {MAX_URL_LENGTH} characters.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )
    if _CONTROL_CHAR_RE.search(url):
        raise AppError(
            message="Target URL must not contain whitespace or control characters.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise AppError(
            message="Only HTTP and HTTPS protocols are permitted for target URLs.",
            status_code=400,
            code="UNSUPPORTED_PROTOCOL",
        )

    if parts.username is not None or parts.password is not None:
        raise AppError(
            message="Embedded credentials in target URLs are not permitted.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )

    if not parts.hostname:
        raise AppError(
            message="Target URL must include a valid hostname.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )

    try:
        raw_port = parts.port
    except ValueError as exc:
        raise AppError(
            message="Target URL contains an invalid port number.",
            status_code=400,
            code="INVALID_TARGET_URL",
        ) from exc

    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise AppError(
            message="Target port must be between 1 and 65535.",
            status_code=400,
            code="INVALID_TARGET_URL",
        )

    host = _normalize_hostname(parts.hostname)
    port = _effective_port(scheme, raw_port)
    origin = _format_origin(scheme, host, port)

    # Canonicalize path: strip fragment and trailing slash on root path only
    path = parts.path or ""
    if path == "/":
        path = ""
    elif len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    netloc = origin.split("://", 1)[1]
    normalized_url = urlunsplit((scheme, netloc, path, parts.query, ""))

    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "origin": origin,
        "normalized_url": normalized_url,
    }


def is_origin_allowlisted(canonical_origin: str, settings: Settings | None = None) -> bool:
    """Return True if the canonical origin appears in ALLOW_SCAN_TARGETS."""
    cfg = settings or get_settings()
    allowlist = _parse_allowlist(cfg.allow_scan_target_list)
    return canonical_origin in allowlist


def _resolve_host_ips(hostname: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve all A/AAAA addresses for a hostname using socket.getaddrinfo."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise AppError(
            message="Unable to resolve target hostname via DNS.",
            status_code=400,
            code="TARGET_DNS_RESOLUTION_FAILED",
        ) from exc

    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = sockaddr[0]
        ip = _parse_ip_literal(raw_ip)
        if ip is not None and str(ip) not in seen:
            seen.add(str(ip))
            ips.append(ip)
    if not ips:
        raise AppError(
            message="Target hostname did not resolve to any IP address.",
            status_code=400,
            code="TARGET_DNS_RESOLUTION_FAILED",
        )
    return ips


def validate_target_for_registration(
    raw_url: str,
    *,
    settings: Settings | None = None,
) -> ValidatedTarget:
    """Validate and normalize a target URL when registering or updating an asset.

    - Cloud metadata hosts/IPs are ALWAYS blocked.
    - Loopback, private, link-local, reserved, and unspecified addresses are blocked
      unless the canonical origin is explicitly listed in ALLOW_SCAN_TARGETS.
    - Valid public URLs may be registered, but always start as PENDING (never auto-authorized).
    """
    cfg = settings or get_settings()
    parsed = _parse_basic_url(raw_url)
    host = parsed["host"]
    origin = parsed["origin"]

    if _is_cloud_metadata_host(host):
        raise AppError(
            message="Cloud metadata endpoints are strictly forbidden.",
            status_code=400,
            code="TARGET_METADATA_BLOCKED",
        )

    allowlisted = is_origin_allowlisted(origin, cfg)
    ip = _parse_ip_literal(host)

    if not allowlisted:
        if _is_localhost_name(host):
            raise AppError(
                message=(
                    "Localhost targets are blocked unless explicitly approved in ALLOW_SCAN_TARGETS."
                ),
                status_code=400,
                code="TARGET_BLOCKED_HOST",
            )
        if ip is not None:
            reason = _is_disallowed_ip(ip)
            if reason is not None:
                raise AppError(
                    message=f"Target IP is blocked ({reason}) unless explicitly approved in ALLOW_SCAN_TARGETS.",
                    status_code=400,
                    code="TARGET_BLOCKED_IP",
                )

    return ValidatedTarget(
        normalized_url=parsed["normalized_url"],
        scheme=parsed["scheme"],
        normalized_host=host,
        port=parsed["port"],
        canonical_origin=origin,
        is_allowlisted=allowlisted,
        is_ip_literal=ip is not None,
    )


def ensure_target_can_be_authorized(
    raw_url: str,
    *,
    settings: Settings | None = None,
) -> ValidatedTarget:
    """Enforce that only explicitly allowlisted targets can transition to AUTHORIZED."""
    target = validate_target_for_registration(raw_url, settings=settings)
    if not target.is_allowlisted:
        raise AppError(
            message=(
                "Only explicitly allowlisted targets in ALLOW_SCAN_TARGETS may be marked AUTHORIZED. "
                "Arbitrary public or unapproved targets cannot be authorized for scanning."
            ),
            status_code=400,
            code="TARGET_NOT_ALLOWLISTED",
        )
    return target


def revalidate_target_before_scan(
    raw_url: str,
    *,
    is_authorized: bool,
    is_active: bool,
    settings: Settings | None = None,
) -> ValidatedTarget:
    """Revalidate authorization, allowlist, and live DNS resolution before scanning (Phase 4 hook).

    Protects against DNS rebinding and revoked/inactive targets.
    """
    if not is_active:
        raise AppError(
            message="Asset is inactive and cannot be scanned.",
            status_code=403,
            code="ASSET_INACTIVE",
        )
    if not is_authorized:
        raise AppError(
            message="Asset is not AUTHORIZED for scanning.",
            status_code=403,
            code="TARGET_NOT_AUTHORIZED",
        )

    cfg = settings or get_settings()
    target = ensure_target_can_be_authorized(raw_url, settings=cfg)

    # Resolve DNS and verify every returned IP address to defend against DNS rebinding.
    try:
        resolved_ips = _resolve_host_ips(target.normalized_host, target.port)
    except AppError:
        # In non-production dev environments, allow single-label Docker-internal lab service
        # names (e.g., juice-shop, webgoat) that are explicitly allowlisted to be resolved by
        # the isolated ZAP container on vulntrack-lab. FQDNs and production ALWAYS fail closed.
        if not cfg.is_production and "." not in target.normalized_host and target.is_allowlisted:
            logger.info(
                "Skipping host-side DNS lookup for allowlisted single-label Docker lab target %s",
                target.normalized_host,
            )
            return target
        raise

    for resolved_ip in resolved_ips:
        if resolved_ip in BLOCKED_METADATA_IPS or resolved_ip.is_link_local:
            raise AppError(
                message="Resolved target IP points to a forbidden link-local or cloud metadata address.",
                status_code=400,
                code="TARGET_DNS_REBINDING_BLOCKED",
            )
        # If the hostname is NOT a loopback/lab hostname on the allowlist, block private/loopback DNS results.
        reason = _is_disallowed_ip(resolved_ip)
        if reason is not None and not _is_allowlisted_lab_resolution(target.normalized_host, resolved_ip, cfg):
            raise AppError(
                message=f"DNS resolution rejected ({reason}) to prevent SSRF / DNS rebinding.",
                status_code=400,
                code="TARGET_DNS_REBINDING_BLOCKED",
            )

    return target


def _is_allowlisted_lab_resolution(
    hostname: str,
    resolved_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    settings: Settings | None = None,
) -> bool:
    """Allow private/loopback DNS resolution strictly for explicit local lab hosts.

    Public FQDNs (containing a dot and not localhost) may NEVER resolve to
    loopback/private IPs even if allowlisted, preventing DNS rebinding attacks.
    """
    cfg = settings or get_settings()
    allowlist_origins = _parse_allowlist(cfg.allow_scan_target_list)
    allowlisted_hosts = {urlsplit(o).hostname for o in allowlist_origins}
    if hostname not in allowlisted_hosts:
        return False
    # Never allow metadata, link-local, unspecified, or multicast even for allowlisted hosts
    if (
        resolved_ip in BLOCKED_METADATA_IPS
        or resolved_ip.is_link_local
        or resolved_ip.is_multicast
        or resolved_ip.is_unspecified
    ):
        return False
    # Only explicit localhost or single-label Docker service hostnames (e.g., juice-shop, webgoat)
    # may resolve to loopback or private lab network addresses.
    is_local_lab_name = _is_localhost_name(hostname) or ("." not in hostname)
    ip_literal = _parse_ip_literal(hostname)
    if ip_literal is not None:
        return resolved_ip == ip_literal
    if not is_local_lab_name:
        return False
    return resolved_ip.is_loopback or resolved_ip.is_private


def validate_redirect_target(
    current_url: str,
    location: str,
    *,
    redirect_count: int,
    settings: Settings | None = None,
) -> ValidatedTarget:
    """Validate an HTTP redirect destination to block open/SSRF redirects and HTTPS downgrades."""
    cfg = settings or get_settings()
    if redirect_count >= cfg.max_target_redirects:
        raise AppError(
            message=f"Target exceeded maximum allowed redirects ({cfg.max_target_redirects}).",
            status_code=400,
            code="TOO_MANY_REDIRECTS",
        )

    cleaned_location = (location or "").strip()
    if not cleaned_location:
        raise AppError(
            message="Redirect Location header is empty.",
            status_code=400,
            code="INVALID_REDIRECT",
        )

    current = _parse_basic_url(current_url)
    resolved_location = urljoin(current["normalized_url"], cleaned_location)
    parsed_next = _parse_basic_url(resolved_location)

    if current["scheme"] == "https" and parsed_next["scheme"] != "https":
        raise AppError(
            message="Unsafe redirect from HTTPS to HTTP is not permitted.",
            status_code=400,
            code="UNSAFE_REDIRECT_DOWNGRADE",
        )

    next_target = ensure_target_can_be_authorized(resolved_location, settings=cfg)

    if next_target.canonical_origin != current["canonical_origin"]:
        raise AppError(
            message="Cross-origin redirects outside the authorized target origin are blocked.",
            status_code=400,
            code="UNSAFE_CROSS_ORIGIN_REDIRECT",
        )

    return revalidate_target_before_scan(
        next_target.normalized_url,
        is_authorized=True,
        is_active=True,
        settings=cfg,
    )
