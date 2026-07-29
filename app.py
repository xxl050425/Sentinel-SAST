import base64
import hmac
import io
import os
import shutil
import tempfile
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from advanced_engine import CHUNK_SIZE, ENGINE_VERSION, EXTRA_RULES, MAX_FILES, MAX_UPLOAD_BYTES, scan_demo, scan_remote_url, scan_uploads
from audit_engine import RULES
from baseline_compare import compare_results
from cve_catalog import CVE_CATALOG
from model_config import ModelConfigError, ModelConfigStore, maybe_review_pentest, maybe_review_scan, probe_model_config
from pentest_review import PentestReviewError, pentest_terms, review_finding
from report_formats import render_json_report, render_sarif_report, report_filename, validate_report_payload
from scan_jobs import JobCapacityError, ScanJobStore
from vulnerability_db import VULNERABILITY_DB
from vulnerability_sources import known_source_summary
from web_crawler import scan_website


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
app.config["JSON_AS_ASCII"] = False
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

log_dir = Path(__file__).resolve().parent / "instance"
log_dir.mkdir(exist_ok=True)
file_handler = RotatingFileHandler(str(log_dir / "sentinel.log"), maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
file_handler.setFormatter(app.logger.handlers[0].formatter if app.logger.handlers else None)
app.logger.addHandler(file_handler)
app.logger.setLevel("INFO")

SCAN_JOBS = ScanJobStore(log_dir / "scan_jobs")
MODEL_CONFIG = ModelConfigStore(log_dir / "model_config.json")
job_input_dir = log_dir / "job_inputs"
job_input_dir.mkdir(exist_ok=True)

# Feed refresh is best-effort and never blocks application startup.  OSV
# dependency enrichment happens during a scan and is cached for offline reuse.
if os.environ.get("SENTINEL_OFFLINE", "0") != "1":
    VULNERABILITY_DB.maybe_update_async()
    if os.environ.get("SENTINEL_AUTO_CVE_SYNC", "1") == "1":
        CVE_CATALOG.start_sync(full=False)


class _LazyStagedStream:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.handle = None

    def read(self, size=-1):
        if self.handle is None:
            self.handle = self.path.open("rb")
        data = self.handle.read(size)
        if not data:
            self.close()
        return data

    def close(self) -> None:
        if self.handle is not None:
            self.handle.close()
            self.handle = None


class _StagedUpload:
    def __init__(self, filename: str, path: Path) -> None:
        self.filename = filename
        self.stream = _LazyStagedStream(path)


class _MemoryUpload:
    def __init__(self, filename: str, data: bytes) -> None:
        self.filename = filename
        self.stream = io.BytesIO(data)


def _api_error(message: str, status: int = 400):
    return jsonify({"ok": False, "error": message}), status


def _check_api_auth():
    token = os.environ.get("SENTINEL_API_TOKEN", "").strip()
    if not token:
        return None
    provided = request.headers.get("X-Sentinel-Token", "").strip()
    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        provided = auth.split(None, 1)[1].strip()
    if not hmac.compare_digest(provided, token):
        return _api_error("API token 无效或缺失", 401)
    return None


def _bool_from_json(value, default: bool) -> bool:
    if value is None:
        return default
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
    raise ValueError("布尔参数必须是 true/false、1/0 或 yes/no")


def _api_job_response(job: dict):
    return jsonify({
        "ok": True,
        "job": job,
        "jobId": job.get("jobId"),
        "statusUrl": "/api/v1/jobs/%s" % job.get("jobId"),
        "resultUrl": "/api/v1/jobs/%s/result" % job.get("jobId"),
        "cancelUrl": "/api/v1/jobs/%s/cancel" % job.get("jobId"),
    }), 202


def _inline_sources_from_payload(data: dict):
    files = data.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("inline 审计需要提供 files 数组")
    if len(files) > MAX_FILES:
        raise ValueError("API 提交文件数量超过平台上限 %d" % MAX_FILES)
    prepared = []
    total = 0
    for index, item in enumerate(files):
        if not isinstance(item, dict):
            raise ValueError("files[%d] 必须是对象" % index)
        filename = str(item.get("filename") or item.get("name") or "source-%d.txt" % index)
        content = item.get("content", "")
        if item.get("base64") is True or str(item.get("encoding", "")).lower() == "base64":
            if not isinstance(content, str):
                raise ValueError("%s 的 content 必须是 base64 字符串" % filename)
            try:
                payload = base64.b64decode(content.encode("ascii"), validate=True)
            except (ValueError, TypeError) as exc:
                raise ValueError("%s 的 base64 内容无效" % filename) from exc
        else:
            if not isinstance(content, str):
                raise ValueError("%s 的 content 必须是字符串" % filename)
            charset = item.get("charset") or "utf-8"
            if not isinstance(charset, str):
                raise ValueError("%s 的 charset 必须是字符串" % filename)
            try:
                payload = content.encode(charset)
            except (LookupError, UnicodeError) as exc:
                raise ValueError("%s 的 charset 无效或内容无法编码" % filename) from exc
        total += len(payload)
        if total > MAX_UPLOAD_BYTES:
            raise ValueError("API 提交源码超过平台大小限制")
        prepared.append((filename, payload))
    return prepared


def _uploads_from_memory(prepared):
    return [_MemoryUpload(filename, payload) for filename, payload in prepared]


def _unwrap_api_scan_result(candidate):
    if isinstance(candidate, dict) and isinstance(candidate.get("result"), dict) and not isinstance(candidate.get("findings"), list):
        return candidate["result"]
    return candidate


def _with_model_audit_review(result: dict) -> dict:
    if not isinstance(result, dict) or app.config.get("TESTING"):
        return result
    model_review = maybe_review_scan(MODEL_CONFIG.load(include_secret=True), result)
    if model_review:
        result["modelReview"] = model_review
    return result


def _with_model_pentest_review(scan_result: dict, review: dict) -> dict:
    if not isinstance(review, dict) or app.config.get("TESTING"):
        return review
    model_review = maybe_review_pentest(MODEL_CONFIG.load(include_secret=True), scan_result, review)
    if model_review:
        review["modelReview"] = model_review
    return review


def _engine_status() -> dict:
    dynamic_rules = int(VULNERABILITY_DB.status().get("dynamicRules", 0) or 0)
    built_in_rules = len(RULES) + len(EXTRA_RULES)
    return {
        "name": "Sentinel SAST",
        "version": ENGINE_VERSION,
        "rules": built_in_rules + dynamic_rules,
        "builtInRules": built_in_rules,
        "dynamicRules": dynamic_rules,
    }


def _remove_tree(path: Path) -> None:
    shutil.rmtree(str(path), ignore_errors=True)


for _staged_dir in job_input_dir.iterdir():
    try:
        if _staged_dir.is_dir() and time.time() - _staged_dir.stat().st_mtime > 24 * 60 * 60:
            _remove_tree(_staged_dir)
    except OSError:
        pass


def _stage_uploads(uploaded) -> tuple:
    root = Path(tempfile.mkdtemp(prefix="upload-", dir=str(job_input_dir)))
    staged = []
    total = 0
    try:
        for index, storage in enumerate(uploaded):
            filename = getattr(storage, "filename", "") or "source-%d.txt" % index
            path = root / ("%06d.bin" % index)
            with path.open("wb") as output:
                while True:
                    chunk = storage.stream.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        raise ValueError("上传内容总大小超过平台限制")
                    output.write(chunk)
            staged.append((filename, path))
        return root, staged
    except Exception:
        _remove_tree(root)
        raise


def _upload_job_runner(root: Path, staged, online: bool):
    def run(progress, cancelled):
        uploads = [_StagedUpload(filename, path) for filename, path in staged]
        try:
            return _with_model_audit_review(scan_uploads(uploads, online=online, progress=progress, cancelled=cancelled))
        finally:
            for upload in uploads:
                upload.stream.close()
    return run


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "Sentinel SAST",
        "version": ENGINE_VERSION,
        "engine": _engine_status(),
        "vulnerabilityDb": VULNERABILITY_DB.status(),
        "cveCatalog": CVE_CATALOG.status(),
        "modelConfig": MODEL_CONFIG.load(include_secret=False),
    })


@app.route("/favicon.ico", methods=["GET"])
def favicon():
    return Response(status=204)


@app.route("/api/jobs", methods=["GET"])
def scan_job_list():
    return jsonify({"items": SCAN_JOBS.list(request.args.get("limit", 50))})


@app.route("/api/jobs/<job_id>", methods=["GET"])
def scan_job_status(job_id):
    job = SCAN_JOBS.get(job_id)
    if not job:
        return jsonify({"error": "扫描任务不存在"}), 404
    return jsonify(job)


@app.route("/api/jobs/<job_id>/result", methods=["GET"])
def scan_job_result(job_id):
    job = SCAN_JOBS.get(job_id)
    if not job:
        return jsonify({"error": "扫描任务不存在"}), 404
    if job.get("status") != "completed":
        return jsonify({"error": "扫描结果尚未生成", "job": job}), 409
    result = SCAN_JOBS.result(job_id)
    if result is None:
        return jsonify({"error": "扫描结果文件不可用"}), 410
    result["jobId"] = job["jobId"]
    return jsonify(result)


@app.route("/api/jobs/<job_id>/cancel", methods=["POST"])
def scan_job_cancel(job_id):
    job = SCAN_JOBS.cancel(job_id)
    if not job:
        return jsonify({"error": "扫描任务不存在"}), 404
    return jsonify(job), 202 if job.get("status") == "cancelling" else 200


@app.route("/api/jobs/<job_id>", methods=["DELETE"])
def scan_job_delete(job_id):
    try:
        job = SCAN_JOBS.delete(job_id)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 409
    if not job:
        return jsonify({"error": "扫描任务不存在"}), 404
    return jsonify({"deleted": True, "jobId": job["jobId"]})


@app.route("/api/jobs/scan", methods=["POST"])
def start_upload_scan_job():
    uploaded = request.files.getlist("files")
    if not uploaded:
        return jsonify({"error": "请选择源代码文件、目录或压缩包"}), 400
    root = None
    try:
        root, staged = _stage_uploads(uploaded)
        online = _bool_from_json(request.form.get("online"), True)
        label = uploaded[0].filename or "本地源码"
        if len(uploaded) > 1:
            label = "%s 等 %d 个文件" % (label, len(uploaded))
        job = SCAN_JOBS.submit(
            "upload", label, _upload_job_runner(root, staged, online),
            cleanup=lambda: _remove_tree(root),
        )
        return jsonify(job), 202
    except JobCapacityError as exc:
        if root:
            _remove_tree(root)
        return jsonify({"error": str(exc)}), 429
    except ValueError as exc:
        if root:
            _remove_tree(root)
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        if root:
            _remove_tree(root)
        app.logger.exception("upload job submission failed")
        return jsonify({"error": "无法创建扫描任务：%s" % exc}), 500


@app.route("/api/jobs/scan-url", methods=["POST"])
def start_remote_scan_job():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "请求体必须是 JSON 对象"}), 400
    url = data.get("url", "")
    branch = data.get("branch")
    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "请输入源码仓库或源码压缩包网址"}), 400
    if branch is not None and not isinstance(branch, str):
        return jsonify({"error": "分支或标签必须是字符串"}), 400
    try:
        online = _bool_from_json(data.get("online"), True)
        job = SCAN_JOBS.submit(
            "remote", url,
            lambda progress, cancelled: _with_model_audit_review(scan_remote_url(
                url, branch=branch, online=online,
                progress=progress, cancelled=cancelled,
            )),
        )
        return jsonify(job), 202
    except JobCapacityError as exc:
        return jsonify({"error": str(exc)}), 429
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/jobs/scan-web", methods=["POST"])
def start_website_scan_job():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "请求体必须是 JSON 对象"}), 400
    url = data.get("url", "")
    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "请输入需要深度采集的网站网址"}), 400
    try:
        max_pages = int(data.get("maxPages", 30))
        include_third_party = _bool_from_json(data.get("includeThirdParty"), True)
        online = _bool_from_json(data.get("online"), True)
    except (TypeError, ValueError):
        return jsonify({"error": "最多页面必须是 1 到 100 的整数，布尔参数必须使用 true/false"}), 400
    try:
        job = SCAN_JOBS.submit(
            "website", url,
            lambda progress, cancelled: _with_model_audit_review(scan_website(
                url, max_pages=max_pages,
                include_third_party=include_third_party,
                online=online,
                progress=progress, cancelled=cancelled,
            )),
        )
        return jsonify(job), 202
    except JobCapacityError as exc:
        return jsonify({"error": str(exc)}), 429


@app.route("/api/jobs/demo", methods=["POST"])
def start_demo_scan_job():
    try:
        job = SCAN_JOBS.submit(
            "demo", "内置漏洞样例",
            lambda progress, cancelled: _with_model_audit_review(scan_demo(progress=progress, cancelled=cancelled)),
        )
        return jsonify(job), 202
    except JobCapacityError as exc:
        return jsonify({"error": str(exc)}), 429


@app.route("/api/scan", methods=["POST"])
def scan():
    try:
        uploaded = request.files.getlist("files")
        if not uploaded:
            raise ValueError("请选择源码文件、目录或压缩包")
        online = _bool_from_json(request.form.get("online"), True)
        return jsonify(_with_model_audit_review(scan_uploads(uploaded, online=online)))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("scan failed")
        return jsonify({"error": "扫描失败：%s" % exc}), 500


@app.route("/api/demo-scan", methods=["POST"])
def demo_scan():
    return jsonify(_with_model_audit_review(scan_demo()))


@app.route("/api/scan-url", methods=["POST"])
def scan_url():
    try:
        data = request.get_json(silent=True) or {}
        return jsonify(_with_model_audit_review(scan_remote_url(
            data.get("url", ""),
            branch=data.get("branch"),
            online=_bool_from_json(data.get("online"), True),
        )))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("remote scan failed")
        return jsonify({"error": "远程源码扫描失败：%s" % exc}), 500


@app.route("/api/scan-web", methods=["POST"])
def scan_web():
    try:
        data = request.get_json(silent=True) or {}
        return jsonify(_with_model_audit_review(scan_website(
            data.get("url", ""),
            max_pages=int(data.get("maxPages", 30)),
            include_third_party=_bool_from_json(data.get("includeThirdParty"), True),
            online=_bool_from_json(data.get("online"), True),
        )))
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("website crawl scan failed")
        return jsonify({"error": "网站深度采集失败：%s" % exc}), 500


@app.route("/api/vulndb/status", methods=["GET"])
def vulnerability_db_status():
    return jsonify(VULNERABILITY_DB.status())


@app.route("/api/vulndb/sources", methods=["GET"])
def vulnerability_db_sources():
    return jsonify(known_source_summary(VULNERABILITY_DB.configured_feeds()))


@app.route("/api/vulndb/update", methods=["POST"])
def vulnerability_db_update():
    try:
        status = VULNERABILITY_DB.update_rule_feeds(force=True)
        status["cveCatalog"] = CVE_CATALOG.start_sync(full=False)
        return jsonify(status)
    except Exception as exc:
        app.logger.exception("vulnerability db update failed")
        return jsonify({"error": "漏洞库更新失败：%s" % exc}), 502


@app.route("/api/cve/status", methods=["GET"])
def cve_status():
    return jsonify(CVE_CATALOG.status())


@app.route("/api/cve/search", methods=["GET"])
def cve_search():
    return jsonify({"items": CVE_CATALOG.search(request.args.get("q", ""), request.args.get("limit", 50))})


@app.route("/api/cve/sync", methods=["POST"])
def cve_sync():
    data = request.get_json(silent=True) or {}
    return jsonify(CVE_CATALOG.start_sync(full=data.get("mode") == "full")), 202


@app.route("/api/model-config", methods=["GET"])
def model_config_status():
    return jsonify({"ok": True, "config": MODEL_CONFIG.load(include_secret=False)})


@app.route("/api/model-config", methods=["POST"])
def model_config_save():
    try:
        config = MODEL_CONFIG.save(request.get_json(silent=True) or {})
        return jsonify({"ok": True, "config": config})
    except ModelConfigError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("model config save failed")
        return jsonify({"ok": False, "error": "模型配置保存失败：%s" % exc}), 500


@app.route("/api/model-config/test", methods=["POST"])
def model_config_test():
    try:
        return jsonify(probe_model_config(MODEL_CONFIG.load(include_secret=True)))
    except ModelConfigError as exc:
        return jsonify({"ok": False, "error": str(exc), "config": MODEL_CONFIG.load(include_secret=False)}), 400
    except Exception as exc:
        app.logger.exception("model config probe failed")
        return jsonify({"ok": False, "error": "模型 API 连通性检查失败：%s" % exc, "config": MODEL_CONFIG.load(include_secret=False)}), 502


@app.route("/api/v1/capabilities", methods=["GET"])
def api_v1_capabilities():
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    return jsonify({
        "ok": True,
        "service": "Sentinel SAST",
        "version": ENGINE_VERSION,
        "auth": {
            "required": bool(os.environ.get("SENTINEL_API_TOKEN", "").strip()),
            "headers": ["Authorization: Bearer <token>", "X-Sentinel-Token: <token>"],
        },
        "auditModes": ["inline", "url", "website", "demo"],
        "vulnerabilitySources": known_source_summary(VULNERABILITY_DB.configured_feeds()),
        "modelApi": MODEL_CONFIG.load(include_secret=False),
        "pentestReview": {
            "safeOnly": True,
            "terms": pentest_terms(),
            "dynamicProbe": "HEAD only; no exploit payload; no response body retention",
        },
        "limits": {
            "maxUploadBytes": MAX_UPLOAD_BYTES,
            "maxInlineFiles": MAX_FILES,
        },
        "endpoints": {
            "audit": "/api/v1/audit",
            "jobStatus": "/api/v1/jobs/<jobId>",
            "jobResult": "/api/v1/jobs/<jobId>/result",
            "jobCancel": "/api/v1/jobs/<jobId>/cancel",
            "vulnerabilitySources": "/api/v1/vulndb/sources",
            "modelConfig": "/api/v1/model-config",
            "modelConfigTest": "/api/v1/model-config/test",
            "pentestReview": "/api/v1/pentest/review",
        },
    })


@app.route("/api/v1/vulndb/sources", methods=["GET"])
def api_v1_vulndb_sources():
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    return jsonify({"ok": True, "sources": known_source_summary(VULNERABILITY_DB.configured_feeds())})


@app.route("/api/v1/model-config", methods=["GET", "POST"])
def api_v1_model_config():
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    if request.method == "GET":
        return jsonify({"ok": True, "config": MODEL_CONFIG.load(include_secret=False)})
    try:
        return jsonify({"ok": True, "config": MODEL_CONFIG.save(request.get_json(silent=True) or {})})
    except ModelConfigError as exc:
        return _api_error(str(exc), 400)
    except Exception as exc:
        app.logger.exception("api v1 model config save failed")
        return _api_error("模型配置保存失败：%s" % exc, 500)


@app.route("/api/v1/model-config/test", methods=["POST"])
def api_v1_model_config_test():
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    try:
        return jsonify(probe_model_config(MODEL_CONFIG.load(include_secret=True)))
    except ModelConfigError as exc:
        return _api_error(str(exc), 400)
    except Exception as exc:
        app.logger.exception("api v1 model config probe failed")
        return _api_error("模型 API 连通性检查失败：%s" % exc, 502)


@app.route("/api/v1/audit", methods=["POST"])
def api_v1_audit():
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return _api_error("请求体必须是 JSON 对象")
    try:
        mode = str(data.get("mode") or "inline").lower()
        async_requested = _bool_from_json(data.get("async"), True)
        online = _bool_from_json(data.get("online"), os.environ.get("SENTINEL_OFFLINE", "0") != "1")
        if mode == "inline":
            prepared = _inline_sources_from_payload(data)
            label = str(data.get("label") or prepared[0][0] or "API inline audit")[:240]
            if async_requested:
                job = SCAN_JOBS.submit(
                    "api-inline",
                    label,
                    lambda progress, cancelled: _with_model_audit_review(scan_uploads(
                        _uploads_from_memory(prepared), online=online, progress=progress, cancelled=cancelled,
                    )),
                )
                return _api_job_response(job)
            result = _with_model_audit_review(scan_uploads(_uploads_from_memory(prepared), online=online))
            return jsonify({"ok": True, "result": result})
        if mode == "url":
            url = str(data.get("url") or "")
            branch = data.get("branch")
            if async_requested:
                job = SCAN_JOBS.submit(
                    "api-url",
                    url,
                    lambda progress, cancelled: _with_model_audit_review(scan_remote_url(
                        url, branch=branch, online=online, progress=progress, cancelled=cancelled,
                    )),
                )
                return _api_job_response(job)
            return jsonify({"ok": True, "result": _with_model_audit_review(scan_remote_url(url, branch=branch, online=online))})
        if mode == "website":
            url = str(data.get("url") or "")
            max_pages = int(data.get("maxPages", 30))
            include_third_party = _bool_from_json(data.get("includeThirdParty"), True)
            if async_requested:
                job = SCAN_JOBS.submit(
                    "api-website",
                    url,
                    lambda progress, cancelled: _with_model_audit_review(scan_website(
                        url,
                        max_pages=max_pages,
                        include_third_party=include_third_party,
                        online=online,
                        progress=progress,
                        cancelled=cancelled,
                    )),
                )
                return _api_job_response(job)
            return jsonify({"ok": True, "result": _with_model_audit_review(scan_website(
                url, max_pages=max_pages, include_third_party=include_third_party, online=online,
            ))})
        if mode == "demo":
            if async_requested:
                job = SCAN_JOBS.submit(
                    "api-demo",
                    "API demo scan",
                    lambda progress, cancelled: _with_model_audit_review(scan_demo(progress=progress, cancelled=cancelled)),
                )
                return _api_job_response(job)
            return jsonify({"ok": True, "result": _with_model_audit_review(scan_demo())})
        return _api_error("未知审计模式：%s" % mode)
    except JobCapacityError as exc:
        return _api_error(str(exc), 429)
    except (ValueError, TypeError) as exc:
        return _api_error(str(exc), 400)
    except Exception as exc:
        app.logger.exception("api v1 audit failed")
        return _api_error("API 审计失败：%s" % exc, 500)


@app.route("/api/v1/jobs/<job_id>", methods=["GET"])
def api_v1_job_status(job_id):
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    job = SCAN_JOBS.get(job_id)
    if not job:
        return _api_error("扫描任务不存在", 404)
    return jsonify({"ok": True, "job": job})


@app.route("/api/v1/jobs/<job_id>/result", methods=["GET"])
def api_v1_job_result(job_id):
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    job = SCAN_JOBS.get(job_id)
    if not job:
        return _api_error("扫描任务不存在", 404)
    if job.get("status") != "completed":
        return jsonify({"ok": False, "error": "扫描尚未完成", "job": job}), 409
    result = SCAN_JOBS.result(job_id)
    if result is None:
        return _api_error("扫描结果不可用", 410)
    return jsonify({"ok": True, "result": result})


@app.route("/api/v1/jobs/<job_id>/cancel", methods=["POST"])
def api_v1_job_cancel(job_id):
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    job = SCAN_JOBS.cancel(job_id)
    if not job:
        return _api_error("扫描任务不存在", 404)
    status = 202 if job.get("status") == "cancelling" else 200
    return jsonify({"ok": True, "job": job}), status


def _result_from_compare_payload(data: dict, payload_key: str, job_key: str):
    payload = data.get(payload_key)
    if isinstance(payload, dict):
        return payload, None
    job_id = data.get(job_key)
    if isinstance(job_id, str) and job_id.strip():
        result = SCAN_JOBS.result(job_id)
        if result is None:
            return None, (jsonify({"error": "%s 对应的扫描结果不可用" % job_key}), 404)
        return result, None
    return None, (jsonify({"error": "请提供 %s 或 %s" % (payload_key, job_key)}), 400)


@app.route("/api/compare", methods=["POST"])
def compare_scan_results():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "请求体必须是 JSON 对象"}), 400
    current, error = _result_from_compare_payload(data, "current", "currentJobId")
    if error:
        return error
    baseline, error = _result_from_compare_payload(data, "baseline", "baselineJobId")
    if error:
        return error
    try:
        return jsonify(compare_results(current, baseline))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/pentest/terms", methods=["GET"])
def pentest_review_terms():
    return jsonify(pentest_terms())


@app.route("/api/pentest/review", methods=["POST"])
def pentest_review():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "请求体必须是 JSON 对象"}), 400
    scan_result = data.get("scan")
    if not isinstance(scan_result, dict):
        job_id = data.get("jobId")
        if isinstance(job_id, str) and job_id.strip():
            scan_result = SCAN_JOBS.result(job_id)
            if scan_result is None:
                return jsonify({"error": "jobId 对应的扫描结果不可用"}), 404
        else:
            return jsonify({"error": "请提供 scan 扫描结果或 jobId"}), 400
    try:
        review = review_finding(
            scan_result,
            data.get("findingId", ""),
            data.get("attestation", {}),
            target_url=data.get("targetUrl") or None,
        )
        return jsonify(_with_model_pentest_review(scan_result, review))
    except PentestReviewError as exc:
        return jsonify({"error": str(exc)}), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("safe pentest review failed")
        return jsonify({"error": "安全渗透复核失败：%s" % exc}), 502


@app.route("/api/v1/pentest/review", methods=["POST"])
def api_v1_pentest_review():
    auth_error = _check_api_auth()
    if auth_error:
        return auth_error
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return _api_error("请求体必须是 JSON 对象")
    scan_result = _unwrap_api_scan_result(data.get("scan") or data.get("auditResult"))
    if not isinstance(scan_result, dict):
        job_id = data.get("jobId")
        if isinstance(job_id, str) and job_id.strip():
            scan_result = SCAN_JOBS.result(job_id)
            if scan_result is None:
                return _api_error("jobId 对应的扫描结果不可用", 404)
        else:
            return _api_error("请提供 scan/auditResult 扫描结果或 jobId")
    try:
        review = review_finding(
                scan_result,
                data.get("findingId", ""),
                data.get("attestation", {}),
                target_url=data.get("targetUrl") or None,
            )
        return jsonify({"ok": True, "review": _with_model_pentest_review(scan_result, review)})
    except PentestReviewError as exc:
        return _api_error(str(exc), 400)
    except ValueError as exc:
        return _api_error(str(exc), 400)
    except Exception as exc:
        app.logger.exception("api v1 safe pentest review failed")
        return _api_error("安全渗透复核失败：%s" % exc, 502)


@app.route("/api/report", methods=["POST"])
def report():
    try:
        data = validate_report_payload(request.get_json(silent=True))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    summary = data.get("summary", {})
    findings = data.get("findings", [])
    ingestion = data.get("ingestion", {})
    engine = data.get("engine", {})
    lines = [
        "# Sentinel SAST 代码审计报告",
        "",
        "- 扫描编号：`%s`" % data.get("scanId", "N/A"),
        "- 扫描时间：%s" % data.get("createdAt", "N/A"),
        "- 安全评分：**%s / 100**" % data.get("score", "N/A"),
        "- 文件 / 代码行：%s / %s" % (summary.get("files", 0), summary.get("lines", 0)),
        "- 依赖项 / 依赖漏洞：%s / %s" % (summary.get("dependencies", 0), summary.get("dependencyFindings", 0)),
        "- 潜在代码漏洞 / 已知 CVE / CISA KEV：%s / %s / %s" % (
            summary.get("potentialFindings", 0), summary.get("knownCveFindings", 0), summary.get("kevFindings", 0)),
        "- 漏洞总数：%s（严重 %s，高危 %s，中危 %s，低危 %s）" % (
            summary.get("findings", 0), summary.get("critical", 0), summary.get("high", 0),
            summary.get("medium", 0), summary.get("low", 0)),
        "- 扫描器：%s" % ", ".join(engine.get("scanners", [])),
        "- 输入 / 解压字节：%s / %s" % (ingestion.get("inputBytes", 0), ingestion.get("extractedBytes", 0)),
        "",
        "> 说明：报告列出的是潜在漏洞与可验证利用点。是否真实可利用仍取决于输入可控性、调用链可达性、运行配置和部署权限。",
        "",
    ]
    baseline = data.get("baselineComparison")
    if isinstance(baseline, dict) and isinstance(baseline.get("summary"), dict):
        baseline_summary = baseline["summary"]
        lines.extend([
            "## 基线对比",
            "",
            "- 当前扫描：`%s`" % baseline.get("currentScanId", data.get("scanId", "N/A")),
            "- 基线扫描：`%s`" % baseline.get("baselineScanId", "N/A"),
            "- 对比结论：%s" % baseline_summary.get("status", "unknown"),
            "- 新增 / 已修复 / 未变化：%s / %s / %s" % (
                baseline_summary.get("new", 0),
                baseline_summary.get("resolved", 0),
                baseline_summary.get("unchanged", 0),
            ),
            "- 严重级别变化：%s，风险权重变化：%s，评分变化：%s" % (
                baseline_summary.get("severityChanged", 0),
                baseline_summary.get("riskWeightDelta", "N/A"),
                baseline_summary.get("scoreDelta", "N/A"),
            ),
            "",
        ])
    lines.extend([
        "## 漏洞明细",
        "",
    ])
    for index, item in enumerate(findings, 1):
        exploit = item.get("exploit", {})
        kev = item.get("kev") or {}
        lines.extend([
            "### %d. [%s] %s" % (index, item.get("severity", "unknown").upper(), item.get("title", "")),
            "",
            "- 类型 / 规则：`%s` / `%s` / %s" % (item.get("type", "sast"), item.get("ruleId", ""), item.get("cwe", "")),
            "- 位置：`%s:%s`" % (item.get("file", ""), item.get("line", "")),
            "- 置信度：%s" % item.get("confidence", ""),
            "- 风险：%s" % item.get("description", ""),
            "- 修复：%s" % item.get("remediation", ""),
            "- 证据：`%s`" % str(item.get("evidence", "")).replace("`", "\\`"),
            "- CVE / CVSS：%s / %s" % (", ".join(item.get("cves", [])) or "N/A", item.get("cvss", "N/A")),
            "- CISA 已知在野利用：%s" % ("是" if item.get("knownExploited") else "否"),
            "",
            "#### 利用点与验证",
            "",
            "- 漏洞类型：%s" % exploit.get("vulnerabilityType", "%s / %s" % (item.get("title", ""), item.get("cwe", ""))),
            "- 可利用性状态：%s" % exploit.get("exploitability", "历史结果，需重新扫描确认"),
            "- 利用点：%s" % exploit.get("exploitPoint", "需人工确认"),
            "- 输入入口：`%s`" % str(exploit.get("entryPoint", "需人工确认")).replace("`", "\\`"),
            "- 敏感汇点：`%s`" % str(exploit.get("sink", "")).replace("`", "\\`"),
            "- 攻击路径：%s" % " → ".join(exploit.get("attackPath", [])),
            "- 前置条件：%s" % exploit.get("preconditions", ""),
            "- 无害验证载荷：`%s`" % str(exploit.get("validationPayload", "")).replace("`", "\\`"),
            "- 潜在影响：%s" % exploit.get("impact", ""),
            "- 验证方法：%s" % exploit.get("verification", ""),
            "",
        ])
        chain = exploit.get("exploitChain", [])
        if chain:
            lines.extend(["#### 完整复现链路", ""])
            for step in chain:
                lines.extend([
                    "%s. **%s**" % (step.get("step", ""), step.get("title", "")),
                    "   - 操作：%s" % step.get("action", ""),
                    "   - 成功判据：%s" % step.get("expected", ""),
                ])
            lines.append("")
        review = item.get("pentestReview") if isinstance(item.get("pentestReview"), dict) else {}
        if review:
            conclusion = review.get("conclusion", {}) if isinstance(review.get("conclusion"), dict) else {}
            static_review = review.get("staticReview", {}) if isinstance(review.get("staticReview"), dict) else {}
            dynamic_review = review.get("dynamicReview", {}) if isinstance(review.get("dynamicReview"), dict) else {}
            lines.extend([
                "#### 安全渗透复核",
                "",
                "- 复核编号：`%s`" % review.get("reviewId", "N/A"),
                "- 结论 / 置信度：%s / %s" % (conclusion.get("verdict", "N/A"), conclusion.get("confidence", "N/A")),
                "- 二次审计评分：%s" % static_review.get("score", "N/A"),
                "- 动态动作：%s；发送利用载荷：%s；保留响应正文：%s" % (
                    dynamic_review.get("mode", "not_requested"),
                    "是" if dynamic_review.get("payloadSent") else "否",
                    "是" if dynamic_review.get("bodyRetained") else "否",
                ),
                "- 说明：%s" % conclusion.get("summary", ""),
                "",
            ])
        for title, key in (
            ("确认成功判据", "successIndicators"),
            ("当前尚缺证据", "missingEvidence"),
            ("扩大影响 / 完整接管条件", "escalationConditions"),
        ):
            values = exploit.get(key, [])
            if values:
                lines.extend(["#### %s" % title, ""] + ["- %s" % value for value in values] + [""])
        if exploit.get("boundary"):
            lines.extend(["#### 结论边界", "", exploit["boundary"], ""])
        if kev:
            lines.extend([
                "- CISA KEV 产品：%s / %s" % (kev.get("vendor", ""), kev.get("product", "")),
                "- 要求措施：%s" % kev.get("requiredAction", ""),
                "- 整改期限：%s" % kev.get("dueDate", ""),
                "- 勒索软件利用：%s" % kev.get("ransomware", "未知"),
                "",
            ])
        references = item.get("references", [])
        if references:
            lines.extend(["- 公告参考：%s" % ", ".join(references), ""])
    payload = "\n".join(lines)
    return Response(payload, mimetype="text/markdown; charset=utf-8", headers={
        "Content-Disposition": "attachment; filename=%s" % report_filename(data, "md")
    })


@app.route("/api/report/sarif", methods=["POST"])
def report_sarif():
    try:
        data = validate_report_payload(request.get_json(silent=True))
        payload = render_sarif_report(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return Response(payload, mimetype="application/sarif+json", headers={
        "Content-Disposition": "attachment; filename=%s" % report_filename(data, "sarif")
    })


@app.route("/api/report/json", methods=["POST"])
def report_json():
    try:
        data = validate_report_payload(request.get_json(silent=True))
        payload = render_json_report(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return Response(payload, mimetype="application/json", headers={
        "Content-Disposition": "attachment; filename=%s" % report_filename(data, "json")
    })


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "上传内容超过平台配置上限，可通过 SENTINEL_MAX_UPLOAD_BYTES 调整"}), 413


if __name__ == "__main__":
    app.run(
        host=os.environ.get("SENTINEL_HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8765")),
        debug=False,
        threaded=True,
    )
