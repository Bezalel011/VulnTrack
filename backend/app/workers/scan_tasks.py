"""Celery background task executing authorized OWASP ZAP passive/active scans."""

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.database.session import SessionLocal
from app.integrations.zap_client import ZapClient, ZapError
from app.models.asset import Asset, AuthorizationStatus
from app.models.scan import Scan, ScanAlert, ScanStatus, ScanType
from app.security.target_validator import revalidate_target_before_scan
from app.services.vuln_processing import process_scan_alerts
from app.utils.config import get_settings
from app.utils.exceptions import AppError
from app.workers.celery_app import celery_app

logger = logging.getLogger("vulntrack.scan_worker")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def save_scan_alerts(db: Session, scan_id: uuid.UUID, raw_alerts: list[dict[str, Any]]) -> int:
    """Persist raw OWASP ZAP alerts verbatim for Phase 5 normalization and deduplication."""
    # Ensure idempotency if a task retries
    db.execute(delete(ScanAlert).where(ScanAlert.scan_id == scan_id))
    count = 0
    for item in raw_alerts:
        if not isinstance(item, dict):
            continue
        title = str(item.get("name") or item.get("alert") or "Untitled Alert")[:500]
        record = ScanAlert(
            scan_id=scan_id,
            plugin_id=_opt_str(item.get("pluginId"), 64),
            alert_ref=_opt_str(item.get("alertRef"), 64),
            title=title,
            url=_opt_str(item.get("url"), 2048),
            method=_opt_str(item.get("method"), 16),
            param=_opt_str(item.get("param"), 255),
            risk=_opt_str(item.get("risk"), 32),
            confidence=_opt_str(item.get("confidence"), 32),
            cwe_id=_opt_str(item.get("cweid"), 32),
            wasc_id=_opt_str(item.get("wascid"), 32),
            description=_opt_str(item.get("description")),
            evidence=_opt_str(item.get("evidence")),
            solution=_opt_str(item.get("solution")),
            reference=_opt_str(item.get("reference")),
            raw_payload=item,
        )
        db.add(record)
        count += 1
    return count


def _opt_str(value: Any, max_len: int | None = None) -> str | None:
    if value is None:
        return None
    text = str(value)
    if text == "":
        return None
    return text[:max_len] if max_len is not None else text


def _is_cancelled(db: Session, scan_id: uuid.UUID) -> bool:
    db.expire_all()
    current_status = db.query(Scan.status).filter(Scan.id == scan_id).scalar()
    return current_status == ScanStatus.CANCELLED


def _update_scan(db: Session, scan: Scan, **fields: Any) -> None:
    for key, value in fields.items():
        setattr(scan, key, value)
    db.add(scan)
    db.commit()


def _check_deadline(started_mono: float, timeout_seconds: int) -> None:
    if (time.monotonic() - started_mono) > timeout_seconds:
        raise TimeoutError(f"Scan exceeded maximum allowed duration of {timeout_seconds} seconds.")


@celery_app.task(bind=True, name="vulntrack.run_scan_task")
def run_scan_task(self, scan_id_str: str) -> dict[str, Any]:
    """Execute a strictly scoped OWASP ZAP scan outside the FastAPI request lifecycle."""
    settings = get_settings()
    scan_id = uuid.UUID(scan_id_str)
    db = SessionLocal()
    zap = ZapClient(settings=settings)
    context_name: str | None = None
    spider_id: str | None = None
    ascan_id: str | None = None

    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.error("Scan id=%s not found; aborting worker task", scan_id_str)
            return {"status": "missing", "scan_id": scan_id_str}

        if scan.status == ScanStatus.CANCELLED:
            logger.info("Scan id=%s was cancelled before execution started", scan_id_str)
            return {"status": ScanStatus.CANCELLED.value, "scan_id": scan_id_str}

        asset = db.get(Asset, scan.asset_id)
        if asset is None:
            _update_scan(
                db,
                scan,
                status=ScanStatus.FAILED,
                completed_at=_utc_now(),
                error_message="Associated asset no longer exists.",
            )
            return {"status": ScanStatus.FAILED.value, "scan_id": scan_id_str}

        # Mandatory pre-scan revalidation (authorization, active state, allowlist, DNS rebinding)
        target = revalidate_target_before_scan(
            asset.target_url,
            is_authorized=(asset.authorization_status == AuthorizationStatus.AUTHORIZED),
            is_active=asset.is_active,
            settings=settings,
        )

        # Ensure snapshot still matches approved target
        if target.normalized_url != scan.target_url_snapshot:
            raise AppError(
                message="Asset target URL changed after scan was queued. Re-queue scan after re-authorization.",
                status_code=400,
                code="TARGET_CHANGED",
            )

        started_mono = time.monotonic()
        context_name = f"vulntrack-{scan.id.hex[:16]}"
        _update_scan(
            db,
            scan,
            status=ScanStatus.RUNNING,
            progress=5,
            started_at=_utc_now(),
            zap_context_name=context_name,
            error_message=None,
        )

        # Create isolated ZAP context and apply conservative lab safety limits
        context_id = zap.create_scoped_context(context_name, target.canonical_origin)
        zap.configure_safe_limits(
            rate_limit_rps=settings.scan_rate_limit_rps,
            max_children=settings.scan_max_children,
            max_rule_duration_mins=settings.scan_active_rule_duration_mins,
        )

        # Step 1: Seed target & bounded spider discovery inside scoped context
        zap.access_url(target.normalized_url)
        spider_id = zap.start_spider(
            target.normalized_url,
            context_name=context_name,
            max_children=settings.scan_max_children,
        )
        _update_scan(db, scan, zap_spider_id=spider_id, progress=10)

        spider_end_pct = 60 if scan.scan_type == ScanType.PASSIVE else 40
        while True:
            if _is_cancelled(db, scan_id):
                zap.stop_spider(spider_id)
                return {"status": ScanStatus.CANCELLED.value, "scan_id": scan_id_str}
            _check_deadline(started_mono, settings.scan_timeout_seconds)

            pct = zap.get_spider_status(spider_id)
            mapped_pct = 10 + int((pct / 100) * (spider_end_pct - 10))
            if mapped_pct != scan.progress:
                _update_scan(db, scan, progress=mapped_pct)
            if pct >= 100:
                break
            time.sleep(settings.scan_poll_interval_seconds)

        # Step 2: Wait for passive scanner queue to drain
        pscan_end_pct = 85 if scan.scan_type == ScanType.PASSIVE else 50
        _update_scan(db, scan, progress=spider_end_pct)
        initial_records = max(1, zap.get_passive_records_to_scan())
        while True:
            if _is_cancelled(db, scan_id):
                return {"status": ScanStatus.CANCELLED.value, "scan_id": scan_id_str}
            _check_deadline(started_mono, settings.scan_timeout_seconds)

            remaining = zap.get_passive_records_to_scan()
            if remaining == 0:
                break
            done_ratio = max(0.0, min(1.0, 1.0 - (remaining / initial_records)))
            mapped_pct = spider_end_pct + int(done_ratio * (pscan_end_pct - spider_end_pct))
            if mapped_pct != scan.progress:
                _update_scan(db, scan, progress=mapped_pct)
            time.sleep(settings.scan_poll_interval_seconds)

        # Step 3: Controlled active scan (ONLY when scan_type == ACTIVE on allowlisted lab target)
        if scan.scan_type == ScanType.ACTIVE:
            # Re-check authorization right before active probing starts
            db.refresh(asset)
            revalidate_target_before_scan(
                asset.target_url,
                is_authorized=(asset.authorization_status == AuthorizationStatus.AUTHORIZED),
                is_active=asset.is_active,
                settings=settings,
            )
            ascan_id = zap.start_active_scan(target.normalized_url, context_id=context_id)
            _update_scan(db, scan, zap_ascan_id=ascan_id, progress=52)

            while True:
                if _is_cancelled(db, scan_id):
                    zap.stop_active_scan(ascan_id)
                    return {"status": ScanStatus.CANCELLED.value, "scan_id": scan_id_str}
                _check_deadline(started_mono, settings.scan_timeout_seconds)

                pct = zap.get_active_scan_status(ascan_id)
                mapped_pct = 52 + int((pct / 100) * (90 - 52))
                if mapped_pct != scan.progress:
                    _update_scan(db, scan, progress=mapped_pct)
                if pct >= 100:
                    break
                time.sleep(settings.scan_poll_interval_seconds)

        # Step 4: Collect & persist raw ZAP alerts scoped to target origin
        if _is_cancelled(db, scan_id):
            return {"status": ScanStatus.CANCELLED.value, "scan_id": scan_id_str}

        _update_scan(db, scan, progress=92)
        raw_alerts = zap.get_alerts(target.canonical_origin)
        saved_count = save_scan_alerts(db, scan.id, raw_alerts)
        _update_scan(
            db,
            scan,
            status=ScanStatus.COMPLETED,
            progress=100,
            alerts_count=saved_count,
            completed_at=_utc_now(),
            error_message=None,
        )
        # Automatically process stored raw alerts into normalized, deduplicated vulnerabilities.
        # Isolated so processing errors never corrupt the COMPLETED scan or raw scan_alerts.
        try:
            process_scan_alerts(db, scan.id)
        except Exception:
            db.rollback()
            logger.exception("Vulnerability processing failed for completed scan id=%s", scan_id_str)

        logger.info("Scan id=%s completed cleanly (alerts=%d)", scan_id_str, saved_count)
        return {"status": ScanStatus.COMPLETED.value, "scan_id": scan_id_str, "alerts_count": saved_count}

    except (TimeoutError, SoftTimeLimitExceeded) as exc:
        logger.warning("Scan id=%s timed out: %s", scan_id_str, exc)
        if spider_id:
            zap.stop_spider(spider_id)
        if ascan_id:
            zap.stop_active_scan(ascan_id)
        scan = db.get(Scan, scan_id)
        if scan is not None and scan.status != ScanStatus.CANCELLED:
            _update_scan(
                db,
                scan,
                status=ScanStatus.TIMED_OUT,
                completed_at=_utc_now(),
                error_message="Scan exceeded the configured timeout limit and was stopped.",
            )
        return {"status": ScanStatus.TIMED_OUT.value, "scan_id": scan_id_str}

    except (ZapError, AppError) as exc:
        safe_msg = exc.message if isinstance(exc, AppError) else str(exc)
        logger.warning("Scan id=%s failed: %s", scan_id_str, safe_msg)
        scan = db.get(Scan, scan_id)
        if scan is not None and scan.status != ScanStatus.CANCELLED:
            _update_scan(
                db,
                scan,
                status=ScanStatus.FAILED,
                completed_at=_utc_now(),
                error_message=safe_msg,
            )
        return {"status": ScanStatus.FAILED.value, "scan_id": scan_id_str, "error": safe_msg}

    except Exception:
        logger.exception("Unexpected worker error while running scan id=%s", scan_id_str)
        scan = db.get(Scan, scan_id)
        if scan is not None and scan.status != ScanStatus.CANCELLED:
            _update_scan(
                db,
                scan,
                status=ScanStatus.FAILED,
                completed_at=_utc_now(),
                error_message="An unexpected scanner worker error occurred.",
            )
        return {"status": ScanStatus.FAILED.value, "scan_id": scan_id_str}

    finally:
        if context_name:
            zap.remove_context(context_name)
        db.close()
