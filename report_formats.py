"""Standard report serializers for Sentinel scan results."""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Dict, List


MAX_REPORT_FINDINGS = 50000
MAX_TEXT_LENGTH = 20000
SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}
SECURITY_SEVERITIES = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
}


def _text(value, default="", limit=MAX_TEXT_LENGTH) -> str:
    result = str(value if value is not None else default).replace("\x00", "")
    return result[:limit]


def validate_report_payload(payload) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("报告内容必须是 JSON 对象")
    data = dict(payload)
    findings = data.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError("findings 必须是数组")
    if len(findings) > MAX_REPORT_FINDINGS:
        raise ValueError("报告漏洞数量超过平台限制")
    if any(not isinstance(item, dict) for item in findings):
        raise ValueError("findings 中的每一项都必须是对象")
    for key in ("summary", "engine", "ingestion"):
        value = data.get(key, {})
        if not isinstance(value, dict):
            raise ValueError("%s 必须是对象" % key)
        data[key] = value
    data["findings"] = findings
    return data


def report_filename(data: dict, extension: str) -> str:
    scan_id = re.sub(r"[^A-Za-z0-9._-]+", "-", _text(data.get("scanId"), "audit", 80)).strip(".-")
    return "sentinel-%s.%s" % (scan_id or "audit", extension.lstrip("."))


def render_json_report(data: dict) -> str:
    return json.dumps(validate_report_payload(data), ensure_ascii=False, indent=2) + "\n"


def _sarif_uri(path) -> str:
    normalized = _text(path, "unknown", 4000).replace("\\", "/").lstrip("/")
    return urllib.parse.quote(normalized or "unknown", safe="/:@-._~")


def _rule_tags(item: dict) -> List[str]:
    tags = [item.get("cwe"), item.get("type"), item.get("language")]
    if item.get("knownExploited"):
        tags.append("CISA-KEV")
    return [_text(value, limit=200) for value in tags if value]


def _rule_from_finding(item: dict) -> dict:
    severity = _text(item.get("severity"), "high", 20).lower()
    references = item.get("references") if isinstance(item.get("references"), list) else []
    rule = {
        "id": _text(item.get("ruleId"), "SENTINEL-UNKNOWN", 200),
        "name": _text(item.get("title"), "Sentinel security finding", 500),
        "shortDescription": {"text": _text(item.get("title"), "Sentinel security finding", 1000)},
        "fullDescription": {"text": _text(item.get("description"), "Security-sensitive code pattern detected.")},
        "help": {"text": _text(item.get("remediation"), "Review the finding and apply an appropriate security fix.")},
        "properties": {
            "tags": _rule_tags(item),
            "security-severity": SECURITY_SEVERITIES.get(severity, "8.0"),
            "precision": _text(item.get("confidence"), "medium", 40),
        },
    }
    if references:
        first = _text(references[0], limit=4000)
        if first.startswith(("http://", "https://")):
            rule["helpUri"] = first
    return rule


def _snippet_text(item: dict) -> str:
    snippet = item.get("snippet") if isinstance(item.get("snippet"), dict) else {}
    lines = snippet.get("lines") if isinstance(snippet.get("lines"), list) else []
    values = [_text(line.get("text"), limit=4000) for line in lines if isinstance(line, dict)]
    return "\n".join(values)[:16000]


def _sarif_result(item: dict) -> dict:
    severity = _text(item.get("severity"), "high", 20).lower()
    try:
        line = max(1, int(item.get("line", 1)))
    except (TypeError, ValueError):
        line = 1
    region = {"startLine": line}
    snippet = _snippet_text(item)
    if snippet:
        region["snippet"] = {"text": snippet}
    exploit = item.get("exploit") if isinstance(item.get("exploit"), dict) else {}
    finding_id = _text(item.get("id"), limit=500)
    tracking_key = _text(item.get("trackingKey"), limit=500)
    result = {
        "ruleId": _text(item.get("ruleId"), "SENTINEL-UNKNOWN", 200),
        "level": SARIF_LEVELS.get(severity, "warning"),
        "message": {
            "text": "%s\n\n%s" % (
                _text(item.get("title"), "Sentinel security finding", 1000),
                _text(item.get("description"), "Security-sensitive code pattern detected."),
            )
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _sarif_uri(item.get("file"))},
                "region": region,
            }
        }],
        "properties": {
            "severity": severity,
            "confidence": _text(item.get("confidence"), "medium", 40),
            "cwe": _text(item.get("cwe"), limit=100),
            "findingType": _text(item.get("type"), "sast", 100),
            "knownExploited": bool(item.get("knownExploited")),
            "cves": [_text(value, limit=100) for value in item.get("cves", []) if value]
            if isinstance(item.get("cves"), list) else [],
            "exploitability": _text(exploit.get("exploitability"), limit=1000),
            "exploitPoint": _text(exploit.get("exploitPoint"), limit=4000),
        },
    }
    fingerprints = {}
    if finding_id:
        fingerprints["sentinelFindingId/v1"] = finding_id
    if tracking_key:
        fingerprints["sentinelTrackingKey/v1"] = tracking_key
    if fingerprints:
        result["partialFingerprints"] = fingerprints
    return result


def build_sarif_report(payload: dict) -> dict:
    data = validate_report_payload(payload)
    findings = data["findings"]
    rules: Dict[str, dict] = {}
    for item in findings:
        rule_id = _text(item.get("ruleId"), "SENTINEL-UNKNOWN", 200)
        if rule_id not in rules:
            rules[rule_id] = _rule_from_finding(item)
    engine = data.get("engine", {})
    scan_id = _text(data.get("scanId"), "audit", 200)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Sentinel SAST",
                "fullName": "Sentinel Static Application Security Testing",
                "informationUri": "https://github.com/xxl050425/Sentinel-SAST",
                "version": _text(engine.get("version"), "unknown", 100),
                "rules": list(rules.values()),
            }},
            "automationDetails": {"id": "sentinel/%s" % scan_id},
            "invocations": [{"executionSuccessful": True}],
            "results": [_sarif_result(item) for item in findings],
            "properties": {
                "scanId": scan_id,
                "createdAt": _text(data.get("createdAt"), limit=200),
                "score": data.get("score"),
                "summary": data.get("summary", {}),
                "baselineComparison": data.get("baselineComparison", {}),
            },
        }],
    }


def render_sarif_report(data: dict) -> str:
    return json.dumps(build_sarif_report(data), ensure_ascii=False, indent=2) + "\n"


__all__ = [
    "build_sarif_report",
    "render_json_report",
    "render_sarif_report",
    "report_filename",
    "validate_report_payload",
]
