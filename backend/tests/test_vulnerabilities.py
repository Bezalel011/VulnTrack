"""Comprehensive Phase 5 tests: parsing, classification, dedup, CVSS, priority, and API."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.asset import (
    Asset,
    AssetCriticality,
    AssetEnvironment,
    AssetType,
    AuthorizationStatus,
)
from app.models.scan import Scan, ScanAlert, ScanStatus, ScanType
from app.models.user import User, UserRole
from app.models.vulnerability import (
    AssessmentSource,
    RiskPriority,
    ScannerConfidence,
    VerificationStatus,
    Vulnerability,
    VulnerabilityAssessment,
    VulnerabilityCategory,
    VulnerabilityDetection,
    VulnerabilitySeverity,
)
from app.security.password import hash_password
from app.services.vuln_processing import (
    calculate_risk_priority,
    classify_vulnerability,
    compute_fingerprint,
    extract_scanner_cvss,
    normalize_confidence,
    normalize_endpoint,
    normalize_severity,
    parse_raw_alert,
    process_scan_alerts,
    validate_cvss_input,
)
from app.utils.exceptions import AppError

PASSWORD = "StrongPassword!123"


def _make_user(db: Session, client: TestClient, email: str, role: UserRole = UserRole.SECURITY_ANALYST):
    user = User(
        name=email.split("@")[0].title(),
        email=email,
        password_hash=hash_password(PASSWORD),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return user, {"Authorization": f"Bearer {tok}"}


def _make_asset(
    db: Session,
    owner: User,
    *,
    name: str = "Juice Shop",
    url: str = "http://juice-shop:3000",
    criticality: AssetCriticality = AssetCriticality.HIGH,
) -> Asset:
    asset = Asset(
        name=name,
        target_url=url,
        normalized_host=url.split("://", 1)[1].split(":", 1)[0],
        environment=AssetEnvironment.DEVELOPMENT,
        asset_type=AssetType.WEB_APPLICATION,
        criticality=criticality,
        owner_id=owner.id,
        authorization_status=AuthorizationStatus.AUTHORIZED,
        is_active=True,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def _make_scan(db: Session, asset: Asset, owner: User, *, completed_at: datetime | None = None) -> Scan:
    scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.PASSIVE,
        status=ScanStatus.COMPLETED,
        progress=100,
        target_url_snapshot=asset.target_url,
        completed_at=completed_at or datetime.now(timezone.utc),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def _add_alert(
    db: Session,
    scan: Scan,
    *,
    plugin_id: str | None = "10038",
    title: str = "Content Security Policy (CSP) Header Not Set",
    url: str = "http://juice-shop:3000/",
    method: str = "GET",
    param: str | None = None,
    risk: str = "Medium",
    confidence: str = "High",
    cwe_id: str | None = "693",
    evidence: str | None = "",
    created_at: datetime | None = None,
    extra_payload: dict | None = None,
) -> ScanAlert:
    payload = {
        "pluginId": plugin_id,
        "name": title,
        "url": url,
        "method": method,
        "param": param or "",
        "risk": risk,
        "confidence": confidence,
        "cweid": cwe_id or "-1",
        "description": "CSP missing.",
        "evidence": evidence or "",
        "solution": "Set CSP header.",
        "reference": "https://owasp.org/csp\nhttps://developer.mozilla.org/csp\nnot-a-link",
    }
    if extra_payload:
        payload.update(extra_payload)
    alert = ScanAlert(
        scan_id=scan.id,
        plugin_id=plugin_id,
        title=title,
        url=url,
        method=method,
        param=param,
        risk=risk,
        confidence=confidence,
        cwe_id=cwe_id,
        description="CSP missing.",
        evidence=evidence,
        solution="Set CSP header.",
        reference=payload["reference"],
        raw_payload=payload,
        created_at=created_at or datetime.now(timezone.utc),
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


# --- 1. Parsing & Normalization Tests ---

def test_parse_valid_missing_and_malformed_alerts() -> None:
    aid = uuid.uuid4()
    parsed = parse_raw_alert(
        asset_id=aid,
        fallback_url="http://juice-shop:3000",
        alert_fields={"title": "CSP Header Not Set", "plugin_id": "10038", "risk": "Medium", "confidence": "High", "cwe_id": "-1"},
        raw_payload={
            "url": "http://juice-shop:3000/home?a=1#frag",
            "method": "get",
            "reference": "https://example.com/1\nhttps://example.com/1\ninvalid\nhttps://example.com/2",
        },
    )
    assert parsed.severity == VulnerabilitySeverity.MEDIUM
    assert parsed.original_risk == "Medium"
    assert parsed.confidence == ScannerConfidence.HIGH
    assert parsed.original_confidence == "High"
    assert parsed.cwe_id is None  # '-1' normalized to None
    assert parsed.http_method == "GET"
    assert parsed.normalized_endpoint == "http://juice-shop:3000/home"
    assert parsed.reference_links == ["https://example.com/1", "https://example.com/2"]

    # Malformed non-dict raw_payload & missing fields must never crash
    malformed = parse_raw_alert(
        asset_id=aid,
        fallback_url="http://juice-shop:3000",
        alert_fields={},
        raw_payload="not-a-dict",
    )
    assert malformed.title == "Untitled Scanner Alert"
    assert malformed.category == VulnerabilityCategory.OTHER
    assert malformed.severity == VulnerabilitySeverity.INFORMATIONAL
    assert malformed.confidence == ScannerConfidence.UNKNOWN


def test_severity_and_confidence_remain_independent() -> None:
    sev, orig_sev = normalize_severity("High")
    conf, orig_conf = normalize_confidence("Low")
    assert sev == VulnerabilitySeverity.HIGH and orig_sev == "High"
    assert conf == ScannerConfidence.LOW and orig_conf == "Low"


def test_endpoint_normalization_strips_query_and_default_ports() -> None:
    assert normalize_endpoint("https://EXAMPLE.COM:443/api/items/?id=1#top") == "https://example.com/api/items"
    assert normalize_endpoint("http://example.com:80/") == "http://example.com"


# --- 2. Classification Tests ---

@pytest.mark.parametrize(
    "plugin_id,cwe_id,tags,expected",
    [
        ("40018", None, None, VulnerabilityCategory.SQL_INJECTION),
        ("40012", None, None, VulnerabilityCategory.XSS),
        ("10098", "264", None, VulnerabilityCategory.SECURITY_MISCONFIGURATION),
        ("10038", "693", None, VulnerabilityCategory.MISSING_SECURITY_HEADERS),
        ("10055", "693", None, VulnerabilityCategory.MISSING_SECURITY_HEADERS),
        ("10036", "200", None, VulnerabilityCategory.INFORMATION_DISCLOSURE),
        ("10010", "1004", None, VulnerabilityCategory.AUTHENTICATION),
        (None, "89", None, VulnerabilityCategory.SQL_INJECTION),  # CWE fallback
        (None, "-1", {"OWASP_2021_A05": "https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"}, VulnerabilityCategory.SECURITY_MISCONFIGURATION),
        ("99999", "-1", {}, VulnerabilityCategory.OTHER),  # Unknown never discarded
    ],
)
def test_classification_mapping(plugin_id, cwe_id, tags, expected) -> None:
    assert classify_vulnerability(plugin_id=plugin_id, cwe_id=cwe_id, tags=tags) == expected


# --- 3. Deduplication & Fingerprinting Tests ---

def test_fingerprinting_rules() -> None:
    a1 = uuid.uuid4()
    a2 = uuid.uuid4()
    base = compute_fingerprint(
        asset_id=a1, plugin_id="40018", title="SQLi", normalized_endpoint="http://a/search", http_method="GET", parameter="q"
    )
    same = compute_fingerprint(
        asset_id=a1, plugin_id="40018", title="Different wording", normalized_endpoint="http://a/search", http_method="get", parameter="q"
    )
    diff_endpoint = compute_fingerprint(
        asset_id=a1, plugin_id="40018", title="SQLi", normalized_endpoint="http://a/login", http_method="GET", parameter="q"
    )
    diff_param = compute_fingerprint(
        asset_id=a1, plugin_id="40018", title="SQLi", normalized_endpoint="http://a/search", http_method="GET", parameter="id"
    )
    diff_asset = compute_fingerprint(
        asset_id=a2, plugin_id="40018", title="SQLi", normalized_endpoint="http://a/search", http_method="GET", parameter="q"
    )
    assert base == same
    assert len({base, diff_endpoint, diff_param, diff_asset}) == 4


def test_dedup_across_scans_timestamps_and_idempotent_reprocessing(client: TestClient, db_session: Session) -> None:
    owner, _ = _make_user(db_session, client, "dedup@example.com")
    asset = _make_asset(db_session, owner)
    other_asset = _make_asset(db_session, owner, name="Other", url="http://webgoat:8080")

    t1 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)

    s1 = _make_scan(db_session, asset, owner, completed_at=t1)
    _add_alert(db_session, s1, url="http://juice-shop:3000/api/items?id=1", param="id", evidence="ev1", created_at=t1)
    _add_alert(db_session, s1, url="http://juice-shop:3000/api/items?id=2", param="name", evidence="ev2", created_at=t1)
    _add_alert(db_session, s1, url="http://juice-shop:3000/other", param="id", created_at=t1)

    res1 = process_scan_alerts(db_session, s1.id)
    assert res1.vulnerabilities_created == 3
    assert res1.detections_recorded == 3

    # Reprocessing same scan must be 100% idempotent
    res1_again = process_scan_alerts(db_session, s1.id)
    assert res1_again.vulnerabilities_created == 0
    assert res1_again.vulnerabilities_updated == 0
    assert res1_again.detections_recorded == 0
    assert res1_again.skipped_existing_detections == 3

    # Second scan detecting same endpoint+param updates last_detected_at while preserving first_detected_at
    s2 = _make_scan(db_session, asset, owner, completed_at=t2)
    _add_alert(db_session, s2, url="http://juice-shop:3000/api/items?id=99", param="id", evidence="ev-new", created_at=t2)
    res2 = process_scan_alerts(db_session, s2.id)
    assert res2.vulnerabilities_created == 0
    assert res2.vulnerabilities_updated == 1
    assert res2.detections_recorded == 1

    # Same endpoint on different asset creates separate vulnerability
    s3 = _make_scan(db_session, other_asset, owner, completed_at=t2)
    _add_alert(db_session, s3, url="http://juice-shop:3000/api/items?id=1", param="id", created_at=t2)
    res3 = process_scan_alerts(db_session, s3.id)
    assert res3.vulnerabilities_created == 1

    total_vulns = db_session.scalar(select(func.count(Vulnerability.id)))
    assert total_vulns == 4

    item_id_vuln = db_session.scalar(
        select(Vulnerability).where(
            Vulnerability.asset_id == asset.id,
            Vulnerability.normalized_endpoint == "http://juice-shop:3000/api/items",
            Vulnerability.parameter == "id",
        )
    )
    assert item_id_vuln is not None
    assert item_id_vuln.verification_status == VerificationStatus.UNVERIFIED
    assert item_id_vuln.first_detected_at.replace(tzinfo=timezone.utc) == t1
    assert item_id_vuln.last_detected_at.replace(tzinfo=timezone.utc) == t2
    dets = list(db_session.scalars(select(VulnerabilityDetection).where(VulnerabilityDetection.vulnerability_id == item_id_vuln.id)))
    assert len(dets) == 2


# --- 4. CVSS & Risk Prioritization Tests ---

def test_cvss_extraction_never_fabricates_and_validates_vectors() -> None:
    # Missing CVSS stays None (never fabricated!)
    empty = extract_scanner_cvss({"name": "CSP Missing", "risk": "Medium"})
    assert empty.score is None and empty.vector is None

    # Valid zero score (0.0) must be preserved, not treated as falsy/missing
    zero = extract_scanner_cvss({"cvss_score": 0.0})
    assert zero.score == 0.0 and zero.vector is None

    # Valid scanner vector extracts authoritative score
    vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    extracted = extract_scanner_cvss({"cvss_vector": vec})
    assert extracted.score == 9.8
    assert extracted.version == "3.1"

    # Manual vector validation
    score, clean_vec, version = validate_cvss_input(cvss_score=None, cvss_vector=vec)
    assert score == 9.8 and clean_vec == vec and version == "3.1"

    # Conflicting score vs vector rejected
    with pytest.raises(AppError) as exc_mismatch:
        validate_cvss_input(cvss_score=3.0, cvss_vector=vec)
    assert exc_mismatch.value.code == "CVSS_SCORE_VECTOR_MISMATCH"

    # Out of range score rejected
    with pytest.raises(AppError) as exc_range:
        validate_cvss_input(cvss_score=11.5, cvss_vector=None)
    assert exc_range.value.code == "INVALID_CVSS_SCORE"

    # Malformed vector rejected
    with pytest.raises(AppError) as exc_vec:
        validate_cvss_input(cvss_score=None, cvss_vector="CVSS:3.1/BAD")
    assert exc_vec.value.code == "INVALID_CVSS_VECTOR"


def test_risk_prioritization_explanation_factors() -> None:
    no_extras = calculate_risk_priority(
        severity=VulnerabilitySeverity.MEDIUM,
        cvss_score=None,
        cvss_source=None,
        asset_criticality=AssetCriticality.LOW,
    )
    assert "Unavailable" in no_extras.explanation
    assert "NOT an official CVSS score" in no_extras.explanation

    elevated = calculate_risk_priority(
        severity=VulnerabilitySeverity.HIGH,
        cvss_score=8.8,
        cvss_source="MANUAL",
        asset_criticality=AssetCriticality.CRITICAL,
        exploitability_info="Active exploit in the wild",
        business_impact="Critical customer PII breach",
    )
    assert elevated.priority == RiskPriority.CRITICAL
    assert elevated.priority_score > no_extras.priority_score
    assert "Active exploit" in elevated.explanation
    assert "Critical customer PII breach" in elevated.explanation

    # Negated phrasing must NOT falsely inflate exploitability/business-impact points
    negated = calculate_risk_priority(
        severity=VulnerabilitySeverity.MEDIUM,
        cvss_score=None,
        cvss_source=None,
        asset_criticality=AssetCriticality.LOW,
        exploitability_info="No active exploit; not high risk",
        business_impact="Not critical, minimal internal impact",
    )
    assert negated.priority_score < elevated.priority_score
    assert "Elevated" not in negated.explanation
    assert "High (" not in negated.explanation


def test_heartbleed_not_misclassified_as_authentication() -> None:
    assert classify_vulnerability(plugin_id="10034") == VulnerabilityCategory.OTHER


# --- 5. API, RBAC, Ownership, Verification & Manual Assessment Tests ---

def test_vulnerability_api_endpoints_rbac_verification_and_assessments(
    client: TestClient, db_session: Session
) -> None:
    owner, owner_h = _make_user(db_session, client, "v_owner@example.com")
    other, other_h = _make_user(db_session, client, "v_other@example.com")
    _, admin_h = _make_user(db_session, client, "v_admin@example.com", role=UserRole.ADMIN)

    asset = _make_asset(db_session, owner)
    scan = _make_scan(db_session, asset, owner)
    _add_alert(
        db_session,
        scan,
        plugin_id="40018",
        title="SQL Injection",
        risk="High",
        confidence="High",
        cwe_id="89",
        url="http://juice-shop:3000/rest/products/search",
        param="q",
        extra_payload={"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    )
    _add_alert(db_session, scan, plugin_id="10038", title="CSP Not Set", risk="Medium", url="http://juice-shop:3000/")

    # Trigger processing via API (idempotent)
    assert client.get("/api/v1/vulnerabilities").status_code == 401
    proc_resp = client.post(f"/api/v1/scans/{scan.id}/process", headers=owner_h)
    assert proc_resp.status_code == 200
    assert proc_resp.json()["vulnerabilities_created"] == 2

    # List with filtering, search & pagination
    list_resp = client.get(
        "/api/v1/vulnerabilities",
        params={"category": "SQL_INJECTION", "severity": "HIGH", "search": "SQL"},
        headers=owner_h,
    )
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1
    sqli = list_resp.json()["items"][0]
    sqli_id = sqli["id"]
    assert sqli["verification_status"] == "UNVERIFIED"
    assert sqli["cvss_score"] == 7.5
    assert sqli["cvss_source"] == "SCANNER"

    # Scan-scoped vulnerability listing
    scan_vulns = client.get(f"/api/v1/scans/{scan.id}/vulnerabilities", headers=owner_h)
    assert scan_vulns.status_code == 200 and scan_vulns.json()["total"] == 2

    # Ownership isolation: other user cannot see/modify/assess
    assert client.get("/api/v1/vulnerabilities", headers=other_h).json()["total"] == 0
    assert client.get(f"/api/v1/vulnerabilities/{sqli_id}", headers=other_h).status_code == 403
    assert client.patch(
        f"/api/v1/vulnerabilities/{sqli_id}/verification",
        json={"verification_status": "CONFIRMED"},
        headers=other_h,
    ).status_code == 403
    assert client.post(
        f"/api/v1/vulnerabilities/{sqli_id}/assessments",
        json={"cvss_score": 8.0},
        headers=other_h,
    ).status_code == 403

    # Verification update keeps original evidence & appends history
    ver_resp = client.patch(
        f"/api/v1/vulnerabilities/{sqli_id}/verification",
        json={"verification_status": "FALSE_POSITIVE", "notes": "Verified parameterized"},
        headers=owner_h,
    )
    assert ver_resp.status_code == 200
    assert ver_resp.json()["verification_status"] == "FALSE_POSITIVE"
    assert len(ver_resp.json()["verification_history"]) == 1
    assert ver_resp.json()["verification_history"][0]["previous_status"] == "UNVERIFIED"

    # Manual CVSS assessment NEVER overwrites scanner cvss_score, preserves history
    man_resp = client.post(
        f"/api/v1/vulnerabilities/{sqli_id}/assessments",
        json={
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "exploitability_notes": "Public PoC available",
            "business_impact_notes": "Critical PII exposure",
            "justification": "Adjusted after manual review",
        },
        headers=admin_h,
    )
    assert man_resp.status_code == 201
    assert man_resp.json()["source"] == "MANUAL"
    assert man_resp.json()["cvss_score"] == 9.8

    detail = client.get(f"/api/v1/vulnerabilities/{sqli_id}", headers=admin_h).json()
    assert detail["cvss_score"] == 7.5  # Scanner CVSS preserved untouched!
    assert detail["cvss_source"] == "SCANNER"
    assert len(detail["assessments"]) == 2  # SCANNER + MANUAL both stored!

    assessments = client.get(f"/api/v1/vulnerabilities/{sqli_id}/assessments", headers=admin_h)
    assert assessments.status_code == 200 and len(assessments.json()) == 2

    # Additional query filters, LIKE wildcard escaping, and error codes
    filtered = client.get(
        "/api/v1/vulnerabilities",
        params={
            "asset_id": str(asset.id),
            "confidence": "HIGH",
            "verification_status": "FALSE_POSITIVE",
        },
        headers=owner_h,
    )
    assert filtered.status_code == 200 and filtered.json()["total"] == 1

    wildcard = client.get("/api/v1/vulnerabilities", params={"search": "%"}, headers=owner_h)
    assert wildcard.status_code == 200 and wildcard.json()["total"] == 0

    assert client.get(f"/api/v1/vulnerabilities/{uuid.uuid4()}", headers=owner_h).status_code == 404
    assert client.get("/api/v1/vulnerabilities/not-a-uuid", headers=owner_h).status_code == 422

    # Reprocessing a non-COMPLETED scan returns 400
    queued_scan = Scan(
        asset_id=asset.id,
        initiated_by=owner.id,
        scan_type=ScanType.PASSIVE,
        status=ScanStatus.QUEUED,
        progress=0,
        target_url_snapshot=asset.target_url,
    )
    db_session.add(queued_scan)
    db_session.commit()
    db_session.refresh(queued_scan)
    bad_proc = client.post(f"/api/v1/scans/{queued_scan.id}/process", headers=owner_h)
    assert bad_proc.status_code == 400
    assert bad_proc.json()["error"]["code"] == "SCAN_NOT_COMPLETED"

    # Reprocessing preserves scanner CVSS and manual assessments without duplicating detections
    reproc = client.post(f"/api/v1/scans/{scan.id}/process", headers=owner_h)
    assert reproc.status_code == 200
    reproc_body = reproc.json()
    assert reproc_body["vulnerabilities_created"] == 0
    assert reproc_body["vulnerabilities_updated"] == 0
    assert reproc_body["detections_recorded"] == 0
    assert reproc_body["skipped_existing_detections"] == 2
