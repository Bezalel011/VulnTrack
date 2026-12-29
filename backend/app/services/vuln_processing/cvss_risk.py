"""CVSS extraction/validation and deterministic explainable risk prioritization engine.

CRITICAL INVARIANTS:
- Never fabricate CVSS scores when the scanner does not provide them.
- Custom priority scores (0-100) are explicitly labeled as internal risk prioritization,
  NOT official CVSS scores.
"""

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from cvss import CVSS3, CVSS3Error

from app.models.asset import AssetCriticality
from app.models.vulnerability import AssessmentSource, RiskPriority, VulnerabilitySeverity
from app.utils.exceptions import AppError

_SEVERITY_BASE_WEIGHT: dict[VulnerabilitySeverity, int] = {
    VulnerabilitySeverity.CRITICAL: 50,
    VulnerabilitySeverity.HIGH: 38,
    VulnerabilitySeverity.MEDIUM: 24,
    VulnerabilitySeverity.LOW: 12,
    VulnerabilitySeverity.INFORMATIONAL: 4,
}

_CRITICALITY_MULTIPLIER: dict[AssetCriticality, float] = {
    AssetCriticality.CRITICAL: 1.0,
    AssetCriticality.HIGH: 0.85,
    AssetCriticality.MEDIUM: 0.7,
    AssetCriticality.LOW: 0.55,
}

_EXPLOIT_HIGH_PATTERN = re.compile(
    r"\b(?:active(?:ly)?\s+exploit(?:ed)?|kev|public\s+exploit|poc\s+available|in\s+the\s+wild|high\s+exploitability)\b",
    re.IGNORECASE,
)
_EXPLOIT_MED_PATTERN = re.compile(
    r"\b(?:proof\s+of\s+concept|functional\s+exploit|medium\s+exploitability|possible\s+exploit)\b",
    re.IGNORECASE,
)
_EXPLOIT_NEGATED_PATTERN = re.compile(
    r"\b(?:no|not|without|unlikely|none)\s+(?:\w+\s+){0,2}(?:active(?:ly)?\s+)?(?:exploit|exploited|poc|kev|risk)\b",
    re.IGNORECASE,
)
_IMPACT_HIGH_PATTERN = re.compile(
    r"\b(?:critical|severe|revenue|pii|compliance|breach)\b",
    re.IGNORECASE,
)
_IMPACT_MED_PATTERN = re.compile(
    r"\b(?:moderate|partial|internal)\b",
    re.IGNORECASE,
)
_IMPACT_NEGATED_PATTERN = re.compile(
    r"\b(?:no|not|low|minimal|none)\s+(?:\w+\s+){0,1}(?:critical|severe|revenue|pii|compliance|breach)\b",
    re.IGNORECASE,
)


def to_utc(dt: datetime) -> datetime:
    """Ensure a datetime is timezone-aware in UTC for safe cross-dialect comparison."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _first_present(payload: dict[str, Any], keys: tuple[str, ...]) -> Any:
    """Return the first non-None, non-empty-string value (preserving numeric 0 / 0.0)."""
    for key in keys:
        value = payload.get(key)
        if value is not None and value != "":
            return value
    return None


def pick_effective_cvss(
    *,
    scanner_score: float | None,
    scanner_vector: str | None,
    scanner_source: AssessmentSource | None,
    assessments: Iterable[Any],
) -> tuple[float | None, str | None, str | None]:
    """Return (score, vector, source) preferring scanner CVSS else latest MANUAL assessment."""
    if scanner_score is not None:
        src = scanner_source.value if scanner_source is not None else AssessmentSource.SCANNER.value
        return scanner_score, scanner_vector, src

    manuals = [a for a in assessments if getattr(a, "source", None) == AssessmentSource.MANUAL]
    if manuals:
        latest = max(manuals, key=lambda a: to_utc(a.assessed_at))
        return latest.cvss_score, latest.cvss_vector, AssessmentSource.MANUAL.value
    return None, None, None


@dataclass(frozen=True)
class ScannerCvssResult:
    score: float | None
    vector: str | None
    version: str | None


@dataclass(frozen=True)
class RiskPriorityResult:
    priority: RiskPriority
    priority_score: int
    explanation: str


def _parse_valid_score(raw: Any) -> float | None:
    if raw is None or raw == "":
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    if 0.0 <= value <= 10.0:
        return round(value, 1)
    return None


def validate_cvss_input(
    *,
    cvss_score: float | None,
    cvss_vector: str | None,
) -> tuple[float, str | None, str | None]:
    """Validate manual CVSS score/vector input using the official cvss library.

    Returns (authoritative_score, normalized_vector, cvss_version).
    Raises AppError(400) on invalid scores, malformed vectors, or conflicting score+vector.
    """
    vector = cvss_vector.strip() if isinstance(cvss_vector, str) and cvss_vector.strip() else None

    if vector is not None:
        if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
            raise AppError(
                message="CVSS vector must be a valid CVSS:3.0/ or CVSS:3.1/ vector string.",
                status_code=400,
                code="INVALID_CVSS_VECTOR",
            )
        try:
            parsed = CVSS3(vector)
        except CVSS3Error as exc:
            raise AppError(
                message=f"Invalid CVSS vector: {exc}",
                status_code=400,
                code="INVALID_CVSS_VECTOR",
            ) from exc

        computed_score = round(float(parsed.scores()[0]), 1)
        version = "3.1" if vector.startswith("CVSS:3.1/") else "3.0"

        if cvss_score is not None:
            if not (0.0 <= cvss_score <= 10.0):
                raise AppError(
                    message="CVSS score must be between 0.0 and 10.0.",
                    status_code=400,
                    code="INVALID_CVSS_SCORE",
                )
            if abs(round(cvss_score, 1) - computed_score) > 0.1:
                raise AppError(
                    message=(
                        f"Provided CVSS score ({cvss_score:.1f}) does not match the score "
                        f"calculated from the vector ({computed_score:.1f})."
                    ),
                    status_code=400,
                    code="CVSS_SCORE_VECTOR_MISMATCH",
                )
        return computed_score, parsed.clean_vector(), version

    if cvss_score is None:
        raise AppError(
            message="Provide either a valid CVSS vector or a CVSS score between 0.0 and 10.0.",
            status_code=400,
            code="INVALID_CVSS_SCORE",
        )
    if not (0.0 <= cvss_score <= 10.0):
        raise AppError(
            message="CVSS score must be between 0.0 and 10.0.",
            status_code=400,
            code="INVALID_CVSS_SCORE",
        )
    return round(float(cvss_score), 1), None, None


def extract_scanner_cvss(raw_payload: dict[str, Any] | None) -> ScannerCvssResult:
    """Extract scanner-provided CVSS score/vector ONLY if genuinely present and valid.

    Never invents or estimates a CVSS score when the scanner omits it.
    """
    if not isinstance(raw_payload, dict):
        return ScannerCvssResult(score=None, vector=None, version=None)

    raw_vector = _first_present(
        raw_payload,
        ("cvss_vector", "cvssVector", "cvss3_vector"),
    )
    raw_score = _first_present(
        raw_payload,
        ("cvss_score", "cvssScore", "cvss3_score", "cvss"),
    )

    vector_str = str(raw_vector).strip() if raw_vector else None
    parsed_score = _parse_valid_score(raw_score)

    if vector_str and vector_str.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        try:
            cvss_obj = CVSS3(vector_str)
            computed = round(float(cvss_obj.scores()[0]), 1)
            version = "3.1" if vector_str.startswith("CVSS:3.1/") else "3.0"
            return ScannerCvssResult(score=computed, vector=cvss_obj.clean_vector(), version=version)
        except CVSS3Error:
            pass

    if parsed_score is not None:
        return ScannerCvssResult(score=parsed_score, vector=None, version=None)

    return ScannerCvssResult(score=None, vector=None, version=None)


def calculate_risk_priority(
    *,
    severity: VulnerabilitySeverity,
    cvss_score: float | None,
    cvss_source: str | None,
    asset_criticality: AssetCriticality,
    exploitability_info: str | None = None,
    business_impact: str | None = None,
) -> RiskPriorityResult:
    """Compute a deterministic, explainable internal priority (NOT an official CVSS score).

    Formula (max 100):
      - Severity component: 0–50 pts
      - CVSS component: 0–25 pts (uses official CVSS * 2.5 when available; 0 pts when unavailable)
      - Asset criticality component: 0–15 pts (based on AssetCriticality)
      - Exploitability component: 0–10 pts (only when exploitability info is available)
      - Scaled subtly only by explicit business impact notes if present (+0–5, capped at 100).
    """
    sev_pts = _SEVERITY_BASE_WEIGHT.get(severity, 4)

    if cvss_score is not None:
        cvss_pts = round(cvss_score * 2.5)
        cvss_label = f"{cvss_score:.1f} (source: {cvss_source or 'UNKNOWN'}, +{cvss_pts} pts)"
    else:
        cvss_pts = 0
        cvss_label = "Unavailable (+0 pts; no fabricated score)"

    crit_mult = _CRITICALITY_MULTIPLIER.get(asset_criticality, 0.7)
    crit_pts = round(15 * crit_mult)

    exploit_pts = 0
    if exploitability_info and exploitability_info.strip():
        text = exploitability_info.strip()
        if not _EXPLOIT_NEGATED_PATTERN.search(text) and _EXPLOIT_HIGH_PATTERN.search(text):
            exploit_pts = 10
            exploit_label = f"Elevated ({text[:80]}, +{exploit_pts} pts)"
        elif not _EXPLOIT_NEGATED_PATTERN.search(text) and _EXPLOIT_MED_PATTERN.search(text):
            exploit_pts = 5
            exploit_label = f"Moderate ({text[:80]}, +{exploit_pts} pts)"
        else:
            exploit_pts = 2
            exploit_label = f"Noted ({text[:80]}, +{exploit_pts} pts)"
    else:
        exploit_label = "Unavailable (+0 pts)"

    impact_pts = 0
    if business_impact and business_impact.strip():
        text = business_impact.strip()
        if not _IMPACT_NEGATED_PATTERN.search(text) and _IMPACT_HIGH_PATTERN.search(text):
            impact_pts = 5
            impact_label = f"High ({text[:80]}, +{impact_pts} pts)"
        elif _IMPACT_MED_PATTERN.search(text):
            impact_pts = 2
            impact_label = f"Moderate ({text[:80]}, +{impact_pts} pts)"
        else:
            impact_pts = 1
            impact_label = f"Low/Noted ({text[:80]}, +{impact_pts} pts)"
    else:
        impact_label = "Unavailable (+0 pts)"

    raw_total = sev_pts + cvss_pts + crit_pts + exploit_pts + impact_pts
    score = max(0, min(100, int(raw_total)))

    # Map deterministic internal score (NOT CVSS) to priority bucket
    if severity == VulnerabilitySeverity.INFORMATIONAL and cvss_score is None and exploit_pts == 0:
        priority = RiskPriority.INFO
    elif score >= 80:
        priority = RiskPriority.CRITICAL
    elif score >= 60:
        priority = RiskPriority.HIGH
    elif score >= 36:
        priority = RiskPriority.MEDIUM
    elif score >= 15:
        priority = RiskPriority.LOW
    else:
        priority = RiskPriority.INFO

    explanation = (
        f"Internal priority: {priority.value} (ranking score {score}/100 — NOT an official CVSS score). "
        f"Severity={severity.value} (+{sev_pts} pts); "
        f"CVSS={cvss_label}; "
        f"Asset Criticality={asset_criticality.value} (+{crit_pts} pts); "
        f"Exploitability={exploit_label}; "
        f"Business Impact={impact_label}."
    )
    return RiskPriorityResult(priority=priority, priority_score=score, explanation=explanation)
