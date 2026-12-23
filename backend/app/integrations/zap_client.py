"""Modular OWASP ZAP REST API client (strictly scoped, timeout-bounded, no secret leakage)."""

import logging
import re
import time
from typing import Any

import httpx

from app.utils.config import Settings, get_settings

logger = logging.getLogger("vulntrack.zap")


class ZapError(Exception):
    """Base error for OWASP ZAP integration failures."""


class ZapConnectionError(ZapError):
    """Raised when the ZAP daemon cannot be reached."""


class ZapTimeoutError(ZapError):
    """Raised when a ZAP API request times out."""


class ZapApiError(ZapError):
    """Raised when ZAP returns an unexpected HTTP status or payload."""


class ZapClient:
    """Thin, typed httpx wrapper around the OWASP ZAP JSON API.

    Passes the API key via the X-ZAP-API-Key HTTP header so secrets never appear
    in query strings or access logs.
    """

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: float | None = None,
        settings: Settings | None = None,
    ) -> None:
        cfg = settings or get_settings()
        self.base_url = (base_url or cfg.zap_base_url).rstrip("/")
        self._api_key = api_key if api_key is not None else cfg.zap_api_key.strip()
        self.timeout = timeout if timeout is not None else cfg.zap_request_timeout_seconds

    def _headers(self) -> dict[str, str]:
        # ZAP's magic Host "zap" ensures requests are routed to the API endpoint even
        # when forwarded through a host port mapping (e.g., 127.0.0.1:8090 -> :8080).
        headers = {"Accept": "application/json", "Host": "zap"}
        if self._api_key:
            headers["X-ZAP-API-Key"] = self._api_key
        return headers

    def _request(self, path: str, params: dict[str, Any] | None = None, *, timeout: float | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        req_timeout = timeout if timeout is not None else self.timeout
        try:
            with httpx.Client(timeout=req_timeout) as client:
                response = client.get(url, params=params, headers=self._headers())
        except httpx.TimeoutException as exc:
            raise ZapTimeoutError(f"OWASP ZAP API request timed out ({path}).") from exc
        except httpx.RequestError as exc:
            raise ZapConnectionError(
                "Unable to connect to OWASP ZAP daemon. Ensure ZAP is running and ZAP_BASE_URL is correct."
            ) from exc

        if response.status_code == 403:
            raise ZapApiError("OWASP ZAP rejected the API key. Check ZAP_API_KEY configuration.")
        if response.status_code >= 400:
            raise ZapApiError(f"OWASP ZAP returned HTTP {response.status_code} for {path}.")

        try:
            data = response.json()
        except ValueError as exc:
            raise ZapApiError(f"OWASP ZAP returned invalid JSON for {path}.") from exc

        if not isinstance(data, dict):
            raise ZapApiError(f"Unexpected OWASP ZAP response structure for {path}.")
        return data

    def check_health(self) -> dict[str, Any]:
        """Verify ZAP daemon reachability and version."""
        start = time.perf_counter()
        try:
            data = self._request("/JSON/core/view/version/", timeout=3.0)
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "status": "connected",
                "version": str(data.get("version") or "unknown"),
                "latency_ms": latency_ms,
                "error": None,
            }
        except ZapError as exc:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.warning("ZAP health check failed: %s", exc)
            return {
                "status": "disconnected",
                "version": None,
                "latency_ms": latency_ms,
                "error": str(exc),
            }

    def create_scoped_context(self, context_name: str, canonical_origin: str) -> str:
        """Create a ZAP context strictly scoped to a single approved origin."""
        res = self._request("/JSON/context/action/newContext/", {"contextName": context_name})
        context_id = str(res.get("contextId") or "")
        # Restrict scope strictly to the approved asset origin (prevents wandering to other hosts)
        escaped_origin = re.escape(canonical_origin.rstrip("/"))
        include_regex = f"^{escaped_origin}(/.*)?$"
        self._request(
            "/JSON/context/action/includeInContext/",
            {"contextName": context_name, "regex": include_regex},
        )
        return context_id

    def remove_context(self, context_name: str) -> None:
        """Best-effort cleanup of a temporary scan context."""
        try:
            self._request("/JSON/context/action/removeContext/", {"contextName": context_name})
        except ZapError as exc:
            logger.warning("Failed to remove ZAP context %s: %s", context_name, exc)

    def configure_safe_limits(
        self,
        *,
        rate_limit_rps: int = 5,
        max_children: int = 10,
        max_rule_duration_mins: int = 2,
    ) -> None:
        """Apply conservative spider and active-scan rate/depth limits for safe lab scanning."""
        delay_ms = max(0, int(1000 / max(1, rate_limit_rps)))
        self._request("/JSON/spider/action/setOptionMaxChildren/", {"Integer": max(1, max_children)})
        self._request("/JSON/spider/action/setOptionMaxDepth/", {"Integer": 3})
        self._request("/JSON/spider/action/setOptionThreadCount/", {"Integer": 2})
        self._request("/JSON/ascan/action/setOptionDelayInMs/", {"Integer": delay_ms})
        self._request("/JSON/ascan/action/setOptionThreadPerHost/", {"Integer": 2})
        self._request("/JSON/ascan/action/setOptionMaxRuleDurationInMins/", {"Integer": max(1, max_rule_duration_mins)})
        self._request("/JSON/ascan/action/setOptionMaxScanDurationInMins/", {"Integer": max(1, max_rule_duration_mins * 2)})

    def access_url(self, target_url: str) -> None:
        """Seed the target URL through ZAP's passive observation pipeline."""
        self._request("/JSON/core/action/accessUrl/", {"url": target_url, "followRedirects": "false"})

    def start_spider(self, target_url: str, *, context_name: str, max_children: int = 10) -> str:
        res = self._request(
            "/JSON/spider/action/scan/",
            {
                "url": target_url,
                "maxChildren": max(1, max_children),
                "recurse": "true",
                "contextName": context_name,
                "subtreeOnly": "true",
            },
        )
        scan_id = res.get("scan")
        if scan_id is None:
            raise ZapApiError("OWASP ZAP did not return a spider scan ID.")
        return str(scan_id)

    def get_spider_status(self, spider_id: str) -> int:
        res = self._request("/JSON/spider/view/status/", {"scanId": spider_id})
        try:
            return max(0, min(100, int(res.get("status", 0))))
        except (TypeError, ValueError):
            return 0

    def stop_spider(self, spider_id: str) -> None:
        try:
            self._request("/JSON/spider/action/stop/", {"scanId": spider_id})
        except ZapError as exc:
            logger.warning("Failed to stop ZAP spider %s: %s", spider_id, exc)

    def get_passive_records_to_scan(self) -> int:
        res = self._request("/JSON/pscan/view/recordsToScan/")
        try:
            return max(0, int(res.get("recordsToScan", 0)))
        except (TypeError, ValueError):
            return 0

    def start_active_scan(self, target_url: str, *, context_id: str) -> str:
        res = self._request(
            "/JSON/ascan/action/scan/",
            {
                "url": target_url,
                "recurse": "true",
                "inScopeOnly": "true",
                "contextId": context_id,
            },
        )
        scan_id = res.get("scan")
        if scan_id is None:
            raise ZapApiError("OWASP ZAP did not return an active scan ID.")
        return str(scan_id)

    def get_active_scan_status(self, ascan_id: str) -> int:
        res = self._request("/JSON/ascan/view/status/", {"scanId": ascan_id})
        try:
            return max(0, min(100, int(res.get("status", 0))))
        except (TypeError, ValueError):
            return 0

    def stop_active_scan(self, ascan_id: str) -> None:
        try:
            self._request("/JSON/ascan/action/stop/", {"scanId": ascan_id})
        except ZapError as exc:
            logger.warning("Failed to stop ZAP active scan %s: %s", ascan_id, exc)

    def get_alerts(self, base_url: str, *, start: int = 0, count: int = 500) -> list[dict[str, Any]]:
        """Retrieve raw OWASP ZAP alerts scoped to the approved target base URL."""
        all_alerts: list[dict[str, Any]] = []
        offset = start
        page_size = max(1, min(count, 500))

        while True:
            res = self._request(
                "/JSON/core/view/alerts/",
                {"baseurl": base_url, "start": offset, "count": page_size},
            )
            batch = res.get("alerts") or []
            if not isinstance(batch, list) or not batch:
                break
            all_alerts.extend(item for item in batch if isinstance(item, dict))
            if len(batch) < page_size:
                break
            offset += page_size
            # Safety cap to avoid unbounded memory growth on huge lab crawls
            if len(all_alerts) >= 2000:
                logger.warning("Alert collection capped at 2000 alerts for %s", base_url)
                break

        return all_alerts
