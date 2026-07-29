"""Baseline and scan-result comparison helpers for Sentinel SAST.

The comparison layer deliberately uses a stable tracking key when it is present
instead of the UI finding id.  Finding ids include line numbers and file hashes
for exact evidence fingerprints, while baseline comparison needs to survive
ordinary line drift between two revisions of the same project.
"""

from __future__ import annotations

import hashlib
import time
from collections import Counter
from typing import Dict, Iterable, List, Tuple


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_WEIGHTS = {"critical": 18, "high": 9, "medium": 3, "low": 1}
SEVERITIES = ("critical", "high", "medium", "low")


def _text(value, default: str = "") -> str:
    if value is None:
        return default
    return str(value).replace("\x00", "")


def _normalise_evidence(value) -> str:
    return " ".join(_text(value).lower().split())[:500]


def finding_tracking_key(item: dict) -> str:
    """Return the best available stable key for a finding.

    Newer Sentinel results contain ``trackingKey``.  For imported/legacy JSON we
    derive a deterministic key from vulnerability identity fields instead of
    depending only on the volatile finding id.
    """

    if isinstance(item, dict):
        tracking_key = _text(item.get("trackingKey")).strip()
        if tracking_key:
            return tracking_key
        cves = item.get("cves") if isinstance(item.get("cves"), list) else []
        if item.get("ruleId") and item.get("file"):
            parts = [
                _text(item.get("type"), "sast").lower(),
                _text(item.get("ruleId")).lower(),
                _text(item.get("file")).replace("\\", "/").lower(),
                _text(item.get("cwe")).lower(),
                ",".join(_text(value).upper() for value in cves),
                _normalise_evidence(item.get("evidence")),
            ]
            return "derived:" + hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:20]
        finding_id = _text(item.get("id")).strip()
        if finding_id:
            return "legacy-id:" + finding_id
    return "invalid:" + hashlib.sha1(repr(item).encode("utf-8", "replace")).hexdigest()[:20]


def _keyed_findings(result: dict) -> Dict[str, dict]:
    findings = result.get("findings", []) if isinstance(result, dict) else []
    keyed: Dict[str, dict] = {}
    duplicates = Counter()
    for item in findings:
        if not isinstance(item, dict):
            continue
        base_key = finding_tracking_key(item)
        index = duplicates[base_key]
        duplicates[base_key] += 1
        key = base_key if index == 0 else "%s#%d" % (base_key, index + 1)
        copy = dict(item)
        copy["comparisonKey"] = key
        keyed[key] = copy
    return keyed


def _severity(item: dict) -> str:
    severity = _text(item.get("severity"), "high").lower()
    return severity if severity in SEVERITY_ORDER else "high"


def _severity_counts(items: Iterable[dict]) -> dict:
    counter = Counter(_severity(item) for item in items)
    return {severity: counter.get(severity, 0) for severity in SEVERITIES}


def _risk_weight(items: Iterable[dict]) -> int:
    return sum(SEVERITY_WEIGHTS.get(_severity(item), 0) for item in items)


def _sort_findings(items: Iterable[dict]) -> List[dict]:
    return sorted(
        items,
        key=lambda item: (
            SEVERITY_ORDER.get(_severity(item), 9),
            _text(item.get("file")).lower(),
            int(item.get("line", 0) or 0) if str(item.get("line", "")).isdigit() else 0,
            _text(item.get("ruleId")),
        ),
    )


def _scan_summary(result: dict) -> dict:
    summary = result.get("summary", {}) if isinstance(result, dict) else {}
    return summary if isinstance(summary, dict) else {}


def _status(new_findings: List[dict], resolved_findings: List[dict], severity_changed: List[dict]) -> str:
    high_risk_new = sum(1 for item in new_findings if _severity(item) in {"critical", "high"})
    escalated = sum(
        1
        for item in severity_changed
        if SEVERITY_ORDER.get(item.get("to"), 9) < SEVERITY_ORDER.get(item.get("from"), 9)
    )
    if high_risk_new or escalated:
        return "regressed"
    if resolved_findings and not new_findings and not severity_changed:
        return "improved"
    if new_findings or resolved_findings or severity_changed:
        return "changed"
    return "unchanged"


def compare_results(current: dict, baseline: dict) -> dict:
    """Compare two complete Sentinel scan-result payloads."""

    if not isinstance(current, dict) or not isinstance(baseline, dict):
        raise ValueError("current 和 baseline 必须都是扫描结果 JSON 对象")
    current_findings = _keyed_findings(current)
    baseline_findings = _keyed_findings(baseline)

    current_keys = set(current_findings)
    baseline_keys = set(baseline_findings)
    new_findings = _sort_findings(current_findings[key] for key in current_keys - baseline_keys)
    resolved_findings = _sort_findings(baseline_findings[key] for key in baseline_keys - current_keys)
    unchanged_findings = _sort_findings(current_findings[key] for key in current_keys & baseline_keys)

    severity_changed = []
    for key in sorted(current_keys & baseline_keys):
        before = _severity(baseline_findings[key])
        after = _severity(current_findings[key])
        if before != after:
            severity_changed.append({
                "comparisonKey": key,
                "from": before,
                "to": after,
                "finding": current_findings[key],
            })

    current_summary = _scan_summary(current)
    baseline_summary = _scan_summary(baseline)
    score_delta = None
    if isinstance(current.get("score"), (int, float)) and isinstance(baseline.get("score"), (int, float)):
        score_delta = current.get("score") - baseline.get("score")

    summary = {
        "status": _status(new_findings, resolved_findings, severity_changed),
        "currentFindings": len(current_findings),
        "baselineFindings": len(baseline_findings),
        "new": len(new_findings),
        "resolved": len(resolved_findings),
        "unchanged": len(unchanged_findings),
        "severityChanged": len(severity_changed),
        "newBySeverity": _severity_counts(new_findings),
        "resolvedBySeverity": _severity_counts(resolved_findings),
        "currentBySeverity": {
            severity: int(current_summary.get(severity, 0) or 0) for severity in SEVERITIES
        },
        "baselineBySeverity": {
            severity: int(baseline_summary.get(severity, 0) or 0) for severity in SEVERITIES
        },
        "riskWeightDelta": _risk_weight(current_findings.values()) - _risk_weight(baseline_findings.values()),
        "scoreDelta": score_delta,
    }
    return {
        "createdAt": time.strftime("%Y-%m-%d %H:%M:%S"),
        "currentScanId": _text(current.get("scanId"), "current"),
        "baselineScanId": _text(baseline.get("scanId"), "baseline"),
        "summary": summary,
        "newFindings": new_findings,
        "resolvedFindings": resolved_findings,
        "unchangedFindings": unchanged_findings,
        "severityChanged": severity_changed,
    }


__all__ = ["compare_results", "finding_tracking_key"]
