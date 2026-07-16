import os
import shutil
import tempfile
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from advanced_engine import CHUNK_SIZE, ENGINE_VERSION, MAX_UPLOAD_BYTES, scan_demo, scan_remote_url, scan_uploads
from cve_catalog import CVE_CATALOG
from report_formats import render_json_report, render_sarif_report, report_filename, validate_report_payload
from scan_jobs import JobCapacityError, ScanJobStore
from vulnerability_db import VULNERABILITY_DB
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
            return scan_uploads(uploads, online=online, progress=progress, cancelled=cancelled)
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
        "vulnerabilityDb": VULNERABILITY_DB.status(),
        "cveCatalog": CVE_CATALOG.status(),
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
        online = request.form.get("online", "1") != "0"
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
        job = SCAN_JOBS.submit(
            "remote", url,
            lambda progress, cancelled: scan_remote_url(
                url, branch=branch, online=data.get("online", True) is not False,
                progress=progress, cancelled=cancelled,
            ),
        )
        return jsonify(job), 202
    except JobCapacityError as exc:
        return jsonify({"error": str(exc)}), 429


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
    except (TypeError, ValueError):
        return jsonify({"error": "最多页面必须是 1 到 100 的整数"}), 400
    try:
        job = SCAN_JOBS.submit(
            "website", url,
            lambda progress, cancelled: scan_website(
                url, max_pages=max_pages,
                include_third_party=data.get("includeThirdParty", True) is not False,
                online=data.get("online", True) is not False,
                progress=progress, cancelled=cancelled,
            ),
        )
        return jsonify(job), 202
    except JobCapacityError as exc:
        return jsonify({"error": str(exc)}), 429


@app.route("/api/jobs/demo", methods=["POST"])
def start_demo_scan_job():
    try:
        job = SCAN_JOBS.submit(
            "demo", "内置漏洞样例",
            lambda progress, cancelled: scan_demo(progress=progress, cancelled=cancelled),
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
        online = request.form.get("online", "1") != "0"
        return jsonify(scan_uploads(uploaded, online=online))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("scan failed")
        return jsonify({"error": "扫描失败：%s" % exc}), 500


@app.route("/api/demo-scan", methods=["POST"])
def demo_scan():
    return jsonify(scan_demo())


@app.route("/api/scan-url", methods=["POST"])
def scan_url():
    try:
        data = request.get_json(silent=True) or {}
        return jsonify(scan_remote_url(
            data.get("url", ""),
            branch=data.get("branch"),
            online=data.get("online", True) is not False,
        ))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("remote scan failed")
        return jsonify({"error": "远程源码扫描失败：%s" % exc}), 500


@app.route("/api/scan-web", methods=["POST"])
def scan_web():
    try:
        data = request.get_json(silent=True) or {}
        return jsonify(scan_website(
            data.get("url", ""),
            max_pages=int(data.get("maxPages", 30)),
            include_third_party=data.get("includeThirdParty", True) is not False,
            online=data.get("online", True) is not False,
        ))
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("website crawl scan failed")
        return jsonify({"error": "网站深度采集失败：%s" % exc}), 500


@app.route("/api/vulndb/status", methods=["GET"])
def vulnerability_db_status():
    return jsonify(VULNERABILITY_DB.status())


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
        "## 漏洞明细",
        "",
    ]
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
