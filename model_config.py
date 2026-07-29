"""Local model/API configuration and optional AI-assisted review helpers.

The platform remains a deterministic local SAST scanner by default.  This
module only calls a user-configured OpenAI-compatible endpoint when the user
explicitly enables the model integration and selects the corresponding usage
flags.  API keys are stored in the ignored ``instance/`` directory and are
never returned by public status endpoints.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, Iterable, Optional

from network_utils import secure_urlopen


SECRET_MASK = "********"
MAX_MODEL_RESPONSE_BYTES = int(os.environ.get("SENTINEL_MODEL_MAX_RESPONSE_BYTES", str(512 * 1024)))

DEFAULT_CONFIG = {
    "version": 1,
    "enabled": False,
    "provider": "openai-compatible",
    "baseUrl": "",
    "apiKey": "",
    "model": "",
    "timeoutSeconds": 30,
    "temperature": 0.1,
    "allowPrivateEndpoint": False,
    "useForCodeAudit": False,
    "useForPentestReview": False,
    "sendSourceEvidence": False,
}

BOOL_FIELDS = {"enabled", "allowPrivateEndpoint", "useForCodeAudit", "useForPentestReview", "sendSourceEvidence"}
TEXT_FIELDS = {"provider", "baseUrl", "model"}


class ModelConfigError(ValueError):
    """Raised when model/API configuration is invalid."""


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def _coerce_bool(value, field: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "y", "on"}:
            return True
        if normalized in {"0", "false", "no", "n", "off", ""}:
            return False
    raise ModelConfigError("%s 必须是布尔值" % field)


def _mask_secret(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 8:
        return SECRET_MASK
    return "%s%s" % (SECRET_MASK, secret[-4:])


def _normalise_base_url(value: str) -> str:
    value = (value or "").strip().rstrip("/")
    if not value:
        return ""
    parts = urllib.parse.urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ModelConfigError("API 地址必须是 HTTP/HTTPS URL")
    return value


def _chat_completions_url(base_url: str) -> str:
    base_url = _normalise_base_url(base_url)
    path = urllib.parse.urlsplit(base_url).path.rstrip("/")
    if path.endswith("/chat/completions"):
        return base_url
    return base_url + "/chat/completions"


def _env_config() -> dict:
    config = {}
    if os.environ.get("SENTINEL_MODEL_PROVIDER"):
        config["provider"] = os.environ["SENTINEL_MODEL_PROVIDER"]
    if os.environ.get("SENTINEL_MODEL_BASE_URL"):
        config["baseUrl"] = os.environ["SENTINEL_MODEL_BASE_URL"]
    if os.environ.get("SENTINEL_MODEL_API_KEY"):
        config["apiKey"] = os.environ["SENTINEL_MODEL_API_KEY"]
    if os.environ.get("SENTINEL_MODEL_NAME"):
        config["model"] = os.environ["SENTINEL_MODEL_NAME"]
    if os.environ.get("SENTINEL_MODEL_ENABLED") is not None:
        config["enabled"] = _env_bool("SENTINEL_MODEL_ENABLED")
    if os.environ.get("SENTINEL_MODEL_ALLOW_PRIVATE") is not None:
        config["allowPrivateEndpoint"] = _env_bool("SENTINEL_MODEL_ALLOW_PRIVATE")
    if os.environ.get("SENTINEL_MODEL_CODE_AUDIT") is not None:
        config["useForCodeAudit"] = _env_bool("SENTINEL_MODEL_CODE_AUDIT")
    if os.environ.get("SENTINEL_MODEL_PENTEST") is not None:
        config["useForPentestReview"] = _env_bool("SENTINEL_MODEL_PENTEST")
    return config


def public_config(config: dict) -> dict:
    public = {key: value for key, value in config.items() if key != "apiKey"}
    secret = str(config.get("apiKey") or "")
    public["hasApiKey"] = bool(secret)
    public["apiKeyPreview"] = _mask_secret(secret)
    public["configured"] = bool(str(config.get("baseUrl") or "").strip() and str(config.get("model") or "").strip())
    public["chatCompletionsUrl"] = _chat_completions_url(config["baseUrl"]) if public["configured"] else ""
    return public


class ModelConfigStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def load(self, include_secret: bool = False) -> dict:
        config = dict(DEFAULT_CONFIG)
        config.update(_env_config())
        if self.path.exists():
            try:
                payload = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(payload, dict):
                    config.update({key: value for key, value in payload.items() if key in DEFAULT_CONFIG})
            except (OSError, ValueError, TypeError):
                pass
        config = self._normalise(config)
        return config if include_secret else public_config(config)

    def _normalise(self, config: dict) -> dict:
        normalised = dict(DEFAULT_CONFIG)
        normalised.update({key: config.get(key, DEFAULT_CONFIG[key]) for key in DEFAULT_CONFIG})
        for field in BOOL_FIELDS:
            normalised[field] = _coerce_bool(normalised.get(field), field)
        normalised["provider"] = str(normalised.get("provider") or "openai-compatible").strip()[:80]
        normalised["baseUrl"] = _normalise_base_url(str(normalised.get("baseUrl") or "")) if normalised.get("baseUrl") else ""
        normalised["apiKey"] = str(normalised.get("apiKey") or "")
        normalised["model"] = str(normalised.get("model") or "").strip()[:160]
        try:
            normalised["timeoutSeconds"] = max(1, min(120, int(normalised.get("timeoutSeconds", 30))))
        except (TypeError, ValueError):
            raise ModelConfigError("timeoutSeconds 必须是 1 到 120 的整数")
        try:
            normalised["temperature"] = max(0.0, min(2.0, float(normalised.get("temperature", 0.1))))
        except (TypeError, ValueError):
            raise ModelConfigError("temperature 必须是 0 到 2 的数字")
        return normalised

    def merge(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ModelConfigError("配置请求体必须是 JSON 对象")
        config = self.load(include_secret=True)
        for field in TEXT_FIELDS:
            if field in payload:
                config[field] = str(payload.get(field) or "")
        for field in BOOL_FIELDS:
            if field in payload:
                config[field] = _coerce_bool(payload.get(field), field)
        if "timeoutSeconds" in payload:
            config["timeoutSeconds"] = payload.get("timeoutSeconds")
        if "temperature" in payload:
            config["temperature"] = payload.get("temperature")
        if "apiKey" in payload:
            api_key = str(payload.get("apiKey") or "")
            if not api_key.startswith(SECRET_MASK):
                config["apiKey"] = api_key
        config = self._normalise(config)
        if config["enabled"] and not (config.get("baseUrl") and config.get("model")):
            raise ModelConfigError("启用模型接入前必须填写 API 地址和模型名")
        return config

    def save(self, payload: dict) -> dict:
        config = self.merge(payload)
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(str(temporary), str(self.path))
        return public_config(config)


def call_chat_completion(config: dict, messages: Iterable[dict], max_tokens: int = 512) -> dict:
    config = dict(config or {})
    if not config.get("enabled"):
        raise ModelConfigError("模型接入未启用")
    if not config.get("baseUrl") or not config.get("model"):
        raise ModelConfigError("模型 API 地址或模型名未配置")

    body = json.dumps({
        "model": config["model"],
        "messages": list(messages),
        "temperature": float(config.get("temperature", 0.1)),
        "max_tokens": int(max_tokens),
        "stream": False,
    }, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Sentinel-SAST/2.2 model-probe",
    }
    if config.get("apiKey"):
        headers["Authorization"] = "Bearer %s" % config["apiKey"]
    request = urllib.request.Request(_chat_completions_url(config["baseUrl"]), data=body, headers=headers, method="POST")
    with secure_urlopen(
        request,
        timeout=int(config.get("timeoutSeconds", 30)),
        allow_private=bool(config.get("allowPrivateEndpoint")),
    ) as response:
        raw = response.read(MAX_MODEL_RESPONSE_BYTES + 1)
        if len(raw) > MAX_MODEL_RESPONSE_BYTES:
            raise ModelConfigError("模型响应超过大小限制")
    payload = json.loads(raw.decode("utf-8", "replace"))
    choices = payload.get("choices") if isinstance(payload, dict) else None
    if not choices:
        raise ModelConfigError("模型响应缺少 choices")
    first = choices[0] or {}
    content = ((first.get("message") or {}).get("content") or first.get("text") or "").strip()
    if not content:
        raise ModelConfigError("模型响应为空")
    return {"content": content, "rawUsage": payload.get("usage") if isinstance(payload, dict) else None}


def probe_model_config(config: dict) -> dict:
    started = time.perf_counter()
    result = call_chat_completion(
        config,
        [
            {"role": "system", "content": "你是 Sentinel SAST 的模型连通性检查器，只回复 OK。"},
            {"role": "user", "content": "请回复 OK，确认模型 API 可用。"},
        ],
        max_tokens=12,
    )
    return {
        "ok": True,
        "model": public_config(config),
        "reply": result["content"][:200],
        "durationMs": int((time.perf_counter() - started) * 1000),
    }


def _compact_finding(item: dict, include_evidence: bool = False) -> dict:
    compact = {
        "id": item.get("id"),
        "ruleId": item.get("ruleId"),
        "title": item.get("title"),
        "severity": item.get("severity"),
        "cwe": item.get("cwe"),
        "file": item.get("file"),
        "line": item.get("line"),
        "confidence": item.get("confidence"),
        "description": item.get("description"),
    }
    exploit = item.get("exploit") if isinstance(item.get("exploit"), dict) else {}
    if exploit:
        compact["exploitability"] = exploit.get("exploitability")
        compact["entryPoint"] = exploit.get("entryPoint")
        compact["sink"] = exploit.get("sink")
        compact["missingEvidence"] = exploit.get("missingEvidence")
    if include_evidence:
        snippet = item.get("snippet") if isinstance(item.get("snippet"), dict) else {}
        compact["snippet"] = snippet.get("lines", [])[:8]
    return compact


def maybe_review_scan(config: dict, scan_result: dict) -> Optional[dict]:
    if not config.get("enabled") or not config.get("useForCodeAudit"):
        return None
    findings = sorted(
        scan_result.get("findings", []),
        key=lambda item: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item.get("severity"), 9),
    )[:10]
    prompt_payload = {
        "scanId": scan_result.get("scanId"),
        "summary": scan_result.get("summary", {}),
        "topFindings": [_compact_finding(item, bool(config.get("sendSourceEvidence"))) for item in findings],
    }
    messages = [
        {
            "role": "system",
            "content": (
                "你是代码审计复核助手。只基于输入的静态扫描结果给出优先级、误报线索和修复顺序；"
                "不要生成 webshell、木马、病毒或会读取系统数据/影响业务的利用步骤。"
            ),
        },
        {
            "role": "user",
            "content": "请用中文输出审计复核摘要和下一步人工核验重点：\n%s" % json.dumps(prompt_payload, ensure_ascii=False),
        },
    ]
    return _safe_model_review(config, "codeAudit", messages, max_tokens=700)


def maybe_review_pentest(config: dict, scan_result: dict, review: dict) -> Optional[dict]:
    if not config.get("enabled") or not config.get("useForPentestReview"):
        return None
    finding_id = review.get("finding", {}).get("id") if isinstance(review.get("finding"), dict) else review.get("findingId")
    finding = next((item for item in scan_result.get("findings", []) if item.get("id") == finding_id), {})
    prompt_payload = {
        "finding": _compact_finding(finding, bool(config.get("sendSourceEvidence"))),
        "staticReview": review.get("staticReview", {}),
        "dynamicReview": review.get("dynamicReview", {}),
        "conclusion": review.get("conclusion", {}),
        "safePolicy": review.get("policy", {}),
    }
    messages = [
        {
            "role": "system",
            "content": (
                "你是授权渗透复核的二次审计助手。只能给出非侵入式核验建议和误报判断依据；"
                "禁止建议上传恶意程序、利用漏洞获取系统数据、影响业务或保留厂商数据。"
            ),
        },
        {
            "role": "user",
            "content": "请判断该漏洞点复核结论是否充分，并列出安全的人工确认点：\n%s" % json.dumps(prompt_payload, ensure_ascii=False),
        },
    ]
    return _safe_model_review(config, "pentestReview", messages, max_tokens=700)


def _safe_model_review(config: dict, purpose: str, messages: Iterable[dict], max_tokens: int) -> dict:
    public = public_config(config)
    payload = {
        "enabled": True,
        "purpose": purpose,
        "provider": public.get("provider"),
        "model": public.get("model"),
        "status": "not_started",
        "createdAt": _now(),
    }
    try:
        result = call_chat_completion(config, messages, max_tokens=max_tokens)
        payload.update({"status": "completed", "summary": result["content"], "usage": result.get("rawUsage")})
    except Exception as exc:
        payload.update({"status": "failed", "error": str(exc)[:500]})
    return payload


__all__ = [
    "ModelConfigError",
    "ModelConfigStore",
    "call_chat_completion",
    "maybe_review_pentest",
    "maybe_review_scan",
    "probe_model_config",
    "public_config",
]
